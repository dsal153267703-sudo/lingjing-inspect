import { createHmac, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { request as httpsRequest, type IncomingHttpHeaders } from "node:https";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { WebSocket } from "ws";
import { parseServerConfig } from "../src/config.js";
import { openDatabase } from "../src/db.js";
import { createInspectionStore } from "../src/inspection-store.js";
import { createInventoryStore } from "../src/inventory-store.js";
import { createManagerServer, type ManagerInstance } from "../src/server.js";

const repoRoot = resolve(fileURLToPath(new URL("../../../", import.meta.url)));
const fixtures: Array<{ dir: string; manager: ManagerInstance }> = [];

function cookiePair(headers: IncomingHttpHeaders): string {
	const setCookie = headers["set-cookie"];
	if (!setCookie) return "";
	return (Array.isArray(setCookie) ? setCookie : [setCookie]).map((line) => line.split(";")[0] ?? "").join("; ");
}

async function request(
	origin: string,
	method: string,
	path: string,
	options: { cookie?: string; body?: unknown } = {},
): Promise<{ status: number; headers: IncomingHttpHeaders; body: unknown; raw: Buffer }> {
	const base = new URL(origin);
	const payload = options.body === undefined ? undefined : Buffer.from(JSON.stringify(options.body));
	return await new Promise((done, reject) => {
		const headers: Record<string, string> = {};
		if (options.cookie) headers.cookie = options.cookie;
		if (payload) {
			headers["content-type"] = "application/json";
			headers["content-length"] = String(payload.length);
		}
		const req = httpsRequest(
			{
				hostname: base.hostname,
				port: base.port,
				path,
				method,
				rejectUnauthorized: false,
				headers,
			},
			(res) => {
				const chunks: Buffer[] = [];
				res.on("data", (chunk: Buffer) => chunks.push(chunk));
				res.on("end", () => {
					const raw = Buffer.concat(chunks);
					let body: unknown = raw.toString("utf8");
					if (String(res.headers["content-type"] ?? "").includes("application/json")) {
						try {
							body = JSON.parse(raw.toString("utf8")) as unknown;
						} catch {
							// Preserve malformed response text so the assertion reports it.
						}
					}
					done({ status: res.statusCode ?? 0, headers: res.headers, body, raw });
				});
			},
		);
		req.on("error", reject);
		if (payload) req.write(payload);
		req.end();
	});
}

function slowJsonRequest(
	origin: string,
	path: string,
	cookie: string,
	body: object,
	method: "POST" | "PATCH" | "PUT" = "POST",
): { finish(): void; response: Promise<number> } {
	const base = new URL(origin);
	const payload = Buffer.from(JSON.stringify(body));
	let finish = (): void => undefined;
	const response = new Promise<number>((done, reject) => {
		const req = httpsRequest(
			{
				hostname: base.hostname,
				port: base.port,
				path,
				method,
				rejectUnauthorized: false,
				headers: {
					cookie,
					"content-type": "application/json",
					"content-length": String(payload.length),
				},
			},
			(res) => {
				res.resume();
				res.on("end", () => done(res.statusCode ?? 0));
			},
		);
		req.on("error", reject);
		req.write(payload.subarray(0, 1));
		finish = () => req.end(payload.subarray(1));
	});
	return { finish, response };
}

function record(value: unknown): Record<string, unknown> {
	if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Expected JSON object");
	return value as Record<string, unknown>;
}
function string(value: unknown): string {
	if (typeof value !== "string") throw new Error("Expected string");
	return value;
}

async function openSocket(origin: string, path: string, headers: Record<string, string>): Promise<WebSocket> {
	const socket = new WebSocket(`${origin.replace(/^https:/, "wss:")}${path}`, {
		rejectUnauthorized: false,
		headers,
	});
	await new Promise<void>((done, reject) => {
		socket.once("open", done);
		socket.once("error", reject);
	});
	return socket;
}

async function eventually(predicate: () => boolean): Promise<void> {
	for (let tries = 0; tries < 100; tries += 1) {
		if (predicate()) return;
		await new Promise((done) => setTimeout(done, 10));
	}
	throw new Error("Expected WebSocket event was not received within one second");
}

async function fixture(): Promise<{ manager: ManagerInstance; origin: string; dir: string }> {
	const dir = mkdtempSync(join(repoRoot, ".shared-agent-scope-"));
	let manager: ManagerInstance | undefined;
	try {
		const config = parseServerConfig(["--no-gate"], { SENTINEL_DATA_DIR: dir });
		config.host = "127.0.0.1";
		config.port = 0;
		config.webuiDist = join(dir, "webui");
		mkdirSync(config.webuiDist, { recursive: true });
		writeFileSync(join(config.webuiDist, "index.html"), "<!doctype html><title>Test</title>");
		writeFileSync(join(config.webuiDist, "fill.html"), "<!doctype html><title>Fill</title>");
		manager = createManagerServer(config);
		const { port } = await manager.listen();
		fixtures.push({ dir, manager });
		return { dir, manager, origin: `https://127.0.0.1:${port}` };
	} catch (error) {
		await manager?.close();
		if (existsSync(dir)) rmSync(dir, { recursive: true, force: true });
		throw error;
	}
}

afterEach(async () => {
	while (fixtures.length > 0) {
		const current = fixtures.pop();
		if (!current) continue;
		await current.manager.close();
		if (!existsSync(current.dir)) continue;
		const actual = realpathSync(current.dir);
		if (!actual.startsWith(`${realpathSync(repoRoot)}${sep}`)) throw new Error("Refusing external test cleanup");
		rmSync(actual, { recursive: true, force: true });
	}
});

describe("shared Agent object authorization", () => {
	it("returns 403 without persisting retest output when a user's assignment is revoked during a pending probe", async () => {
		const f = await fixture();
		const setup = await request(f.origin, "POST", "/api/auth/setup", {
			body: { username: "retest_admin", password: "RetestAdminPassword!2026" },
		});
		expect(setup.status).toBe(201);
		const adminCookie = cookiePair(setup.headers);
		const db = openDatabase(join(f.dir, "sentinel.db"));
		let systemId = "";
		let taskId = "";
		let agentId = "";
		try {
			const inventory = createInventoryStore(db);
			const inspection = createInspectionStore(db);
			const system = inventory.createSystem({ code: "RETEST_SCOPE_A", name: "Retest Scope A", department: "QA" });
			systemId = system.id;
			const owner = inventory.createOwner({
				systemId,
				name: "Retest Owner",
				role: "primary",
				imChannel: "feishu",
				imUserId: "retest_owner",
			});
			const token = f.manager.store.createToken({ label: "retest", plainToken: randomBytes(32).toString("base64url") });
			agentId = `retest-agent-${randomBytes(6).toString("hex")}`;
			f.manager.store.createAgent({
				id: agentId,
				hostname: "retest-host",
				displayName: "retest-host",
				osType: "linux",
				osDistro: "test",
				osArch: "amd64",
				agentVersion: "qa",
				tokenId: token.id,
				deviceSecret: randomBytes(32),
			});
			inventory.createAsset({ systemId, agentId, hostname: "retest-host", hostIp: "10.0.0.8" });
			const now = Date.now();
			const campaign = inspection.campaigns.create({
				id: "retest-campaign",
				notice_id: null,
				title: "Retest campaign",
				risk_type: "component",
				scope_summary: "QA",
				deadline_at: now + 86_400_000,
				status: "triage",
				created_by: "retest_admin",
				created_at: now,
				updated_at: now,
			});
			const item = inspection.checklistItems.create({
				id: "retest-item",
				campaign_id: campaign.id,
				seq: 1,
				category: "software",
				title: "Version",
				requirement: "Version 2",
				fill_guide: "Check version",
				mapped_rule_id: null,
				probe_key: "service_version",
				probe_params_json: JSON.stringify({ service: "os" }),
				required_evidence: "command_output",
			});
			const dispatch = inspection.dispatches.create({
				id: "retest-dispatch",
				campaign_id: campaign.id,
				system_id: systemId,
				owner_id: owner.id,
				agent_id: agentId,
				fill_token_hash: "a".repeat(64),
				dispatch_channel: "im_and_agent",
				im_status: "sent",
				im_error: null,
				agent_job_status: "done",
				fill_status: "submitted",
				sent_at: now,
				submitted_at: now,
				deadline_at: campaign.deadline_at,
			});
			const result = inspection.results.create({
				id: "retest-result",
				campaign_id: campaign.id,
				dispatch_id: dispatch.id,
				system_id: systemId,
				checklist_item_id: item.id,
				source_type: "merged",
				verdict: "hit",
				evidence_text: "Version 1",
				evidence_files: "[]",
				ai_triage_flag: "verified",
				ai_triage_reason: "Version 1",
				ai_triage_confidence: 0.9,
				human_verdict: "hit",
				human_reviewer: "retest_admin",
				created_at: now,
				updated_at: now,
			});
			taskId = inspection.remediationTasks.create({
				id: "retest-task",
				campaign_id: campaign.id,
				result_id: result.id,
				system_id: systemId,
				owner_id: owner.id,
				title: "Upgrade",
				severity: "high",
				status: "pending_verify",
				dispute_reason: null,
				remediation_note: "Upgraded",
				due_at: now + 86_400_000,
				remind_count: 0,
				last_reminded_at: null,
				verified_by: null,
				closed_at: null,
				created_at: now,
				updated_at: now,
			}).id;
		} finally {
			db.close();
		}
		const user = await request(f.origin, "POST", "/api/users", {
			cookie: adminCookie,
			body: {
				username: "retest_user",
				password: "RetestUserPassword!2026",
				role: "user",
				permissions: ["remediation:read", "remediation:retest"],
				assignedSystemIds: [systemId],
			},
		});
		expect(user.status).toBe(201);
		const userId = string(record(record(user.body).user).id);
		const login = await request(f.origin, "POST", "/api/auth/login", {
			body: { username: "retest_user", password: "RetestUserPassword!2026" },
		});
		expect(login.status).toBe(200);
		const userCookie = cookiePair(login.headers);
		expect((await request(f.origin, "GET", `/api/remediation/${taskId}`, { cookie: userCookie })).status).toBe(200);
		let finishProbe: ((value: { ok: true; data: Buffer }) => void) | undefined;
		let signalProbe: (() => void) | undefined;
		const started = new Promise<void>((resolve) => {
			signalProbe = resolve;
		});
		const probe = new Promise<{ ok: true; data: Buffer }>((resolve) => {
			finishProbe = resolve;
		});
		vi.spyOn(f.manager.gateway, "online").mockReturnValue(true);
		const execute = vi.spyOn(f.manager.gateway, "executeReadOnly").mockImplementation(() => {
			signalProbe?.();
			return probe;
		});
		const running = request(f.origin, "POST", `/api/remediation/${taskId}/retest`, { cookie: userCookie });
		await started;
		const revoked = await request(f.origin, "PATCH", `/api/users/${userId}`, {
			cookie: adminCookie,
			body: { assignedSystemIds: [] },
		});
		expect(revoked.status).toBe(200);
		finishProbe?.({ ok: true, data: Buffer.from("version 2") });
		expect((await running).status).toBe(403);
		expect(execute).toHaveBeenCalledTimes(1);
		const verifyDb = openDatabase(join(f.dir, "sentinel.db"));
		try {
			const inspection = createInspectionStore(verifyDb);
			expect(inspection.listRemediationLogs(taskId).map((entry) => entry.action)).not.toContain("retest_evidence");
		} finally {
			verifyDb.close();
		}
		const movedSystem = await request(f.origin, "POST", "/api/inventory/systems", {
			cookie: adminCookie,
			body: { code: "RETEST_SCOPE_C", name: "Retest Scope C" },
		});
		expect(movedSystem.status).toBe(201);
		const systemC = string(record(movedSystem.body).id);
		expect(
			(
				await request(f.origin, "PATCH", `/api/users/${userId}`, {
					cookie: adminCookie,
					body: { assignedSystemIds: [systemId, systemC] },
				})
			).status,
		).toBe(200);
		const freshLogin = await request(f.origin, "POST", "/api/auth/login", {
			body: { username: "retest_user", password: "RetestUserPassword!2026" },
		});
		expect(freshLogin.status).toBe(200);
		let finishReboundProbe: ((value: { ok: true; data: Buffer }) => void) | undefined;
		let signalReboundProbe: (() => void) | undefined;
		const reboundStarted = new Promise<void>((resolve) => {
			signalReboundProbe = resolve;
		});
		const reboundProbe = new Promise<{ ok: true; data: Buffer }>((resolve) => {
			finishReboundProbe = resolve;
		});
		execute.mockImplementationOnce(() => {
			signalReboundProbe?.();
			return reboundProbe;
		});
		const reboundRun = request(f.origin, "POST", `/api/remediation/${taskId}/retest`, {
			cookie: cookiePair(freshLogin.headers),
		});
		await reboundStarted;
		const assets = await request(f.origin, "GET", `/api/inventory/systems/${systemId}/assets`, {
			cookie: adminCookie,
		});
		expect(assets.status).toBe(200);
		const boundAsset = (record(assets.body).assets as Array<{ id: string; agentId: string }>).find(
			(asset) => asset.agentId === agentId,
		);
		expect(boundAsset).toBeDefined();
		expect(
			(await request(f.origin, "DELETE", `/api/inventory/assets/${boundAsset?.id}`, { cookie: adminCookie })).status,
		).toBe(200);
		expect(
			(
				await request(f.origin, "POST", `/api/inventory/systems/${systemC}/assets`, {
					cookie: adminCookie,
					body: { agentId, hostname: "retest-host" },
				})
			).status,
		).toBe(201);
		finishReboundProbe?.({ ok: true, data: Buffer.from("version 2 after rebind") });
		expect((await reboundRun).status).toBe(403);
		expect(execute).toHaveBeenCalledTimes(2);
		const reboundDb = openDatabase(join(f.dir, "sentinel.db"));
		try {
			expect(
				createInspectionStore(reboundDb)
					.listRemediationLogs(taskId)
					.map((entry) => entry.action),
			).not.toContain("retest_evidence");
		} finally {
			reboundDb.close();
		}
	});
	it("rejects a disabled secondary admin's in-flight user, Guard, exit and IM writes", async () => {
		const f = await fixture();
		const primary = await request(f.origin, "POST", "/api/auth/setup", {
			body: { username: "primary_revoke", password: "PrimaryRevokePassword!2026" },
		});
		expect(primary.status).toBe(201);
		const primaryCookie = cookiePair(primary.headers);
		const secondary = await request(f.origin, "POST", "/api/users", {
			cookie: primaryCookie,
			body: {
				username: "secondary_revoke",
				password: "SecondaryRevokePassword!2026",
				role: "admin",
			},
		});
		expect(secondary.status).toBe(201);
		const secondaryId = string(record(record(secondary.body).user).id);
		const target = await request(f.origin, "POST", "/api/users", {
			cookie: primaryCookie,
			body: {
				username: "target_revoke",
				password: "TargetRevokePassword!2026",
				role: "user",
				displayName: "Before revocation",
			},
		});
		expect(target.status).toBe(201);
		const targetId = string(record(record(target.body).user).id);
		const login = await request(f.origin, "POST", "/api/auth/login", {
			body: { username: "secondary_revoke", password: "SecondaryRevokePassword!2026" },
		});
		expect(login.status).toBe(200);
		const secondaryCookie = cookiePair(login.headers);
		const imBefore = await request(f.origin, "PUT", "/api/settings/im", {
			cookie: primaryCookie,
			body: {
				webhooks: [{ id: "existing", channel: "feishu", enabled: false, webhook: "" }],
				apps: [],
			},
		});
		expect(imBefore.status).toBe(200);
		const agentId = `admin-revoke-agent-${randomBytes(6).toString("hex")}`;
		const token = f.manager.store.createToken({
			label: "admin revoke fixture",
			plainToken: randomBytes(32).toString("base64url"),
		});
		const deviceSecret = randomBytes(32);
		const onlineDeviceSecret = randomBytes(32);
		let onlineSocket: WebSocket | undefined;
		try {
			f.manager.store.createAgent({
				id: agentId,
				hostname: "admin-revoke-host",
				displayName: "admin-revoke-host",
				osType: "linux",
				osDistro: "test",
				osArch: "amd64",
				agentVersion: "qa",
				tokenId: token.id,
				deviceSecret,
			});
			const onlineAgentId = `online-admin-revoke-${randomBytes(6).toString("hex")}`;
			const onlineAgentToken = randomBytes(32).toString("base64url");
			const onlineIssued = f.manager.store.createToken({ label: "online admin revoke", plainToken: onlineAgentToken });
			f.manager.store.createAgent({
				id: onlineAgentId,
				hostname: "online-admin-revoke-host",
				displayName: "online-admin-revoke-host",
				osType: "linux",
				osDistro: "test",
				osArch: "amd64",
				agentVersion: "qa",
				tokenId: onlineIssued.id,
				deviceSecret: onlineDeviceSecret,
			});
			onlineSocket = await openSocket(f.origin, "/ws/agent", { Authorization: `Bearer ${onlineAgentToken}` });
			const onlineFrames: Array<Record<string, unknown>> = [];
			onlineSocket.on("message", (bytes: Buffer) => onlineFrames.push(record(JSON.parse(bytes.toString()) as unknown)));
			const ts = Date.now();
			const nonce = randomBytes(16).toString("hex");
			const bootId = "online-admin-revoke-boot";
			const sig = createHmac("sha256", onlineDeviceSecret)
				.update(`SENTINEL-HELLO-v2|${onlineAgentId}|${bootId}|${ts}|${nonce}|0|`)
				.digest("hex");
			onlineSocket.send(
				JSON.stringify({
					t: "hello",
					agentId: onlineAgentId,
					hostname: "online-admin-revoke-host",
					osType: "linux",
					osDistro: "test",
					osArch: "amd64",
					ipAddrs: [],
					agentVersion: "qa",
					guardEnabled: true,
					bootId,
					pendingAudits: [],
					syncVersion: 2,
					walTip: { sequence: 0, signature: "" },
					authProof: { ts, nonce, sig },
				}),
			);
			await eventually(() => onlineFrames.some((frame) => frame.t === "welcome"));
			onlineFrames.length = 0;
			const lateUsername = `late_admin_user_${randomBytes(4).toString("hex")}`;
			const writes = [
				slowJsonRequest(f.origin, "/api/users", secondaryCookie, {
					username: lateUsername,
					password: "LateAdminUserPassword!2026",
					role: "user",
				}),
				slowJsonRequest(
					f.origin,
					`/api/users/${targetId}`,
					secondaryCookie,
					{ displayName: "Changed after revocation" },
					"PATCH",
				),
				slowJsonRequest(f.origin, `/api/agents/${agentId}/guard-key-provision`, secondaryCookie, {
					guardSecret: randomBytes(32).toString("base64"),
					reason: "QA guard provisioning",
				}),
				slowJsonRequest(f.origin, `/api/agents/${agentId}/offline-code`, secondaryCookie, {
					challenge: "ABC123",
					reason: "QA offline code",
				}),
				slowJsonRequest(f.origin, `/api/agents/${onlineAgentId}/exit-approve`, secondaryCookie, {
					reason: "QA online approval",
				}),
				slowJsonRequest(f.origin, "/api/settings/im", secondaryCookie, { webhooks: [], apps: [] }, "PUT"),
				slowJsonRequest(
					f.origin,
					"/api/models",
					secondaryCookie,
					{ models: [], roles: { extractor: null, matcher: null, triage: null, reporter: null } },
					"PUT",
				),
			];
			await new Promise((done) => setTimeout(done, 150));
			const disabled = await request(f.origin, "PATCH", `/api/users/${secondaryId}`, {
				cookie: primaryCookie,
				body: { enabled: false },
			});
			expect(disabled.status).toBe(200);
			for (const write of writes) write.finish();
			expect(await Promise.all(writes.map((write) => write.response))).toEqual([403, 403, 403, 403, 403, 403, 403]);
			await new Promise((done) => setTimeout(done, 100));
			expect(onlineFrames.some((frame) => frame.t === "exit_grant_notice")).toBe(false);
			const users = await request(f.origin, "GET", "/api/users", { cookie: primaryCookie });
			expect(users.status).toBe(200);
			const allUsers = record(users.body).users as Array<{ username: string; displayName: string }>;
			expect(allUsers.some((user) => user.username === lateUsername)).toBe(false);
			expect(allUsers.find((user) => user.username === "target_revoke")?.displayName).toBe("Before revocation");
			expect(f.manager.store.decryptGuardSecret(agentId)).toBeNull();
			expect(f.manager.store.listExitAuthorizations(agentId)).toEqual([]);
			expect(f.manager.store.listExitAuthorizations(onlineAgentId)).toEqual([]);
			const imAfter = await request(f.origin, "GET", "/api/settings/im", { cookie: primaryCookie });
			expect(imAfter.status).toBe(200);
			expect((record(imAfter.body).webhooks as Array<{ id: string }>).map((entry) => entry.id)).toEqual(["existing"]);
		} finally {
			onlineSocket?.terminate();
			deviceSecret.fill(0);
			onlineDeviceSecret.fill(0);
		}
	});
	it("rejects ordinary inventory writes when permission and assignment are revoked during the request body", async () => {
		const f = await fixture();
		const admin = await request(f.origin, "POST", "/api/auth/setup", {
			body: { username: "inventory_revoke_admin", password: "InventoryRevokeAdminPassword!2026" },
		});
		expect(admin.status).toBe(201);
		const adminCookie = cookiePair(admin.headers);
		const sys = await request(f.origin, "POST", "/api/inventory/systems", {
			cookie: adminCookie,
			body: { code: "INV_REVOKE_A", name: "System Before Revocation" },
		});
		expect(sys.status).toBe(201);
		const systemId = string(record(sys.body).id);
		const created = await request(f.origin, "POST", "/api/users", {
			cookie: adminCookie,
			body: {
				username: "inventory_revoke_user",
				password: "InventoryRevokeUserPassword!2026",
				role: "user",
				permissions: ["inventory:write"],
				assignedSystemIds: [systemId],
			},
		});
		expect(created.status).toBe(201);
		const userId = string(record(record(created.body).user).id);
		const login = await request(f.origin, "POST", "/api/auth/login", {
			body: { username: "inventory_revoke_user", password: "InventoryRevokeUserPassword!2026" },
		});
		expect(login.status).toBe(200);
		const userCookie = cookiePair(login.headers);
		const writes = [
			slowJsonRequest(f.origin, "/api/inventory/systems", userCookie, {
				code: "INV_REVOKE_NEW",
				name: "Must not be created",
			}),
			slowJsonRequest(
				f.origin,
				`/api/inventory/systems/${systemId}`,
				userCookie,
				{ name: "Must not be patched" },
				"PATCH",
			),
		];
		await new Promise((done) => setTimeout(done, 150));
		const revoked = await request(f.origin, "PATCH", `/api/users/${userId}`, {
			cookie: adminCookie,
			body: { permissions: [], assignedSystemIds: [] },
		});
		expect(revoked.status).toBe(200);
		for (const write of writes) write.finish();
		expect(await Promise.all(writes.map((write) => write.response))).toEqual([403, 403]);
		const systems = await request(f.origin, "GET", "/api/inventory/systems", { cookie: adminCookie });
		expect(systems.status).toBe(200);
		const rows = record(systems.body).systems as Array<{ code: string; name: string }>;
		expect(rows.some((row) => row.code === "INV_REVOKE_NEW")).toBe(false);
		expect(rows.find((row) => row.code === "INV_REVOKE_A")?.name).toBe("System Before Revocation");
	});
	it.each([
		{ label: "system assignment revoked", patch: { assignedSystemIds: [] } },
		{ label: "Agent permission revoked", patch: { permissions: ["agents:read"] } },
		{ label: "account disabled", patch: { enabled: false } },
	])("does not issue a Token or enroll a new Agent after $label during body upload", async ({ patch }) => {
		const f = await fixture();
		const admin = await request(f.origin, "POST", "/api/auth/setup", {
			body: { username: "enroll_admin", password: "EnrollAdminPassword!2026" },
		});
		expect(admin.status).toBe(201);
		const adminCookie = cookiePair(admin.headers);
		const createdSystem = await request(f.origin, "POST", "/api/inventory/systems", {
			cookie: adminCookie,
			body: { code: "ENROLL-A", name: "Enrollment system A" },
		});
		expect(createdSystem.status).toBe(201);
		const systemA = string(record(createdSystem.body).id);
		const createdUser = await request(f.origin, "POST", "/api/users", {
			cookie: adminCookie,
			body: {
				username: "enroll_user",
				password: "EnrollUserPassword!2026",
				role: "user",
				permissions: ["agents:read", "agents:manage"],
				assignedSystemIds: [systemA],
			},
		});
		expect(createdUser.status).toBe(201);
		const userId = string(record(record(createdUser.body).user).id);
		const login = await request(f.origin, "POST", "/api/auth/login", {
			body: { username: "enroll_user", password: "EnrollUserPassword!2026" },
		});
		expect(login.status).toBe(200);
		const userCookie = cookiePair(login.headers);
		const newAgentId = `late-enroll-${randomBytes(6).toString("hex")}`;
		const tokenLabel = `late-token-${randomBytes(6).toString("hex")}`;
		const token = slowJsonRequest(f.origin, "/api/agents/tokens", userCookie, {
			label: tokenLabel,
			defaultSystemId: systemA,
		});
		const enroll = slowJsonRequest(f.origin, "/api/agents/enroll", userCookie, {
			agentId: newAgentId,
			label: "Late enrollment",
			hostname: "late-host",
			osType: "linux",
			osDistro: "test",
			osArch: "amd64",
			agentVersion: "qa",
			systemId: systemA,
		});
		await new Promise((done) => setTimeout(done, 150));
		const revoked = await request(f.origin, "PATCH", `/api/users/${userId}`, {
			cookie: adminCookie,
			body: patch,
		});
		expect(revoked.status).toBe(200);
		token.finish();
		enroll.finish();
		expect(await Promise.all([token.response, enroll.response])).toEqual([403, 403]);
		const tokenList = await request(f.origin, "GET", "/api/agents/tokens", { cookie: adminCookie });
		expect(tokenList.status).toBe(200);
		expect((record(tokenList.body).tokens as Array<{ label: string }>).some((item) => item.label === tokenLabel)).toBe(
			false,
		);
		expect(f.manager.store.getAgent(newAgentId)).toBeNull();
	});
	it.each([
		{ label: "system assignment revoked", patch: { assignedSystemIds: [] } },
		{ label: "Agent permission revoked", patch: { permissions: ["agents:read"] } },
		{ label: "account disabled", patch: { enabled: false } },
	])("rejects in-flight Agent commands after $label", async ({ patch }) => {
		const f = await fixture();
		const admin = await request(f.origin, "POST", "/api/auth/setup", {
			body: { username: "revocation_admin", password: "RevocationAdminPassword!2026" },
		});
		expect(admin.status).toBe(201);
		const adminCookie = cookiePair(admin.headers);
		const createdSystem = await request(f.origin, "POST", "/api/inventory/systems", {
			cookie: adminCookie,
			body: { code: "REVOKE-A", name: "Revocation system A" },
		});
		expect(createdSystem.status).toBe(201);
		const systemA = string(record(createdSystem.body).id);
		const agentId = `revoke-agent-${randomBytes(6).toString("hex")}`;
		const enrolled = await request(f.origin, "POST", "/api/agents/enroll", {
			cookie: adminCookie,
			body: {
				agentId,
				label: "Revocation fixture",
				hostname: "revoke-host",
				osType: "linux",
				osDistro: "test",
				osArch: "amd64",
				agentVersion: "qa",
				systemId: systemA,
			},
		});
		expect(enrolled.status).toBe(201);
		const token = string(record(enrolled.body).token);
		const secret = Buffer.from(string(record(enrolled.body).deviceSecret), "base64");
		const user = await request(f.origin, "POST", "/api/users", {
			cookie: adminCookie,
			body: {
				username: "revocation_user",
				password: "RevocationUserPassword!2026",
				role: "user",
				permissions: ["agents:read", "agents:manage"],
				assignedSystemIds: [systemA],
			},
		});
		expect(user.status).toBe(201);
		const userId = string(record(record(user.body).user).id);
		const login = await request(f.origin, "POST", "/api/auth/login", {
			body: { username: "revocation_user", password: "RevocationUserPassword!2026" },
		});
		expect(login.status).toBe(200);
		const userCookie = cookiePair(login.headers);
		const socket = await openSocket(f.origin, "/ws/agent", { Authorization: `Bearer ${token}` });
		try {
			const frames: Array<Record<string, unknown>> = [];
			socket.on("message", (bytes: Buffer) => frames.push(record(JSON.parse(bytes.toString()) as unknown)));
			const ts = Date.now();
			const nonce = randomBytes(16).toString("hex");
			const bootId = "revocation-boot";
			const sig = createHmac("sha256", secret)
				.update(`SENTINEL-HELLO-v2|${agentId}|${bootId}|${ts}|${nonce}|0|`)
				.digest("hex");
			socket.send(
				JSON.stringify({
					t: "hello",
					agentId,
					hostname: "revoke-host",
					osType: "linux",
					osDistro: "test",
					osArch: "amd64",
					ipAddrs: [],
					agentVersion: "qa",
					guardEnabled: true,
					bootId,
					pendingAudits: [],
					syncVersion: 2,
					walTip: { sequence: 0, signature: "" },
					authProof: { ts, nonce, sig },
				}),
			);
			await eventually(() => frames.some((frame) => frame.t === "welcome"));
			frames.length = 0;
			const probe = slowJsonRequest(f.origin, `/api/agents/${agentId}/readonly-probe`, userCookie, {
				probeKey: "service_version",
				params: { service: "sshd" },
				timeoutMs: 100,
			});
			const sbom = slowJsonRequest(f.origin, `/api/agents/${agentId}/sbom`, userCookie, {
				scopes: ["os_pkg"],
				timeoutMs: 100,
			});
			await new Promise((done) => setTimeout(done, 150));
			const revoked = await request(f.origin, "PATCH", `/api/users/${userId}`, {
				cookie: adminCookie,
				body: patch,
			});
			expect(revoked.status).toBe(200);
			probe.finish();
			sbom.finish();
			expect(await Promise.all([probe.response, sbom.response])).toEqual([403, 403]);
			await new Promise((done) => setTimeout(done, 100));
			expect(frames.some((frame) => frame.t === "readonly_probe" || frame.t === "sbom_collect")).toBe(false);
		} finally {
			socket.terminate();
			secret.fill(0);
		}
	});
	it("rechecks complete host scope after a slow request body before dispatching either Agent task", async () => {
		const f = await fixture();
		const admin = await request(f.origin, "POST", "/api/auth/setup", {
			body: { username: "slow_scope_admin", password: "SlowScopeAdminPassword!2026" },
		});
		expect(admin.status).toBe(201);
		const adminCookie = cookiePair(admin.headers);
		const systemA = string(
			record(
				(
					await request(f.origin, "POST", "/api/inventory/systems", {
						cookie: adminCookie,
						body: { code: "SLOW-A", name: "Slow request system A" },
					})
				).body,
			).id,
		);
		const systemB = string(
			record(
				(
					await request(f.origin, "POST", "/api/inventory/systems", {
						cookie: adminCookie,
						body: { code: "SLOW-B", name: "Slow request system B" },
					})
				).body,
			).id,
		);
		const agentId = `slow-agent-${randomBytes(6).toString("hex")}`;
		const enrolled = await request(f.origin, "POST", "/api/agents/enroll", {
			cookie: adminCookie,
			body: {
				agentId,
				label: "Slow body Agent",
				hostname: "slow-host",
				osType: "linux",
				osDistro: "test",
				osArch: "amd64",
				agentVersion: "qa",
				systemId: systemA,
			},
		});
		expect(enrolled.status).toBe(201);
		const token = string(record(enrolled.body).token);
		const secret = Buffer.from(string(record(enrolled.body).deviceSecret), "base64");
		const created = await request(f.origin, "POST", "/api/users", {
			cookie: adminCookie,
			body: {
				username: "slow_user_a",
				password: "SlowUserPassword!2026",
				role: "user",
				permissions: ["agents:read", "agents:manage"],
				assignedSystemIds: [systemA],
			},
		});
		expect(created.status).toBe(201);
		const login = await request(f.origin, "POST", "/api/auth/login", {
			body: { username: "slow_user_a", password: "SlowUserPassword!2026" },
		});
		expect(login.status).toBe(200);
		const userCookie = cookiePair(login.headers);
		expect((await request(f.origin, "GET", `/api/agents/${agentId}`, { cookie: userCookie })).status).toBe(200);
		const socket = await openSocket(f.origin, "/ws/agent", { Authorization: `Bearer ${token}` });
		try {
			const frames: Array<Record<string, unknown>> = [];
			socket.on("message", (bytes: Buffer) => frames.push(record(JSON.parse(bytes.toString()) as unknown)));
			const ts = Date.now();
			const nonce = randomBytes(16).toString("hex");
			const bootId = "slow-scope-boot";
			const sig = createHmac("sha256", secret)
				.update(`SENTINEL-HELLO-v2|${agentId}|${bootId}|${ts}|${nonce}|0|`)
				.digest("hex");
			socket.send(
				JSON.stringify({
					t: "hello",
					agentId,
					hostname: "slow-host",
					osType: "linux",
					osDistro: "test",
					osArch: "amd64",
					ipAddrs: [],
					agentVersion: "qa",
					guardEnabled: true,
					bootId,
					pendingAudits: [],
					syncVersion: 2,
					walTip: { sequence: 0, signature: "" },
					authProof: { ts, nonce, sig },
				}),
			);
			await eventually(() => frames.some((frame) => frame.t === "welcome"));
			frames.length = 0;
			const probe = slowJsonRequest(f.origin, `/api/agents/${agentId}/readonly-probe`, userCookie, {
				probeKey: "service_version",
				params: { service: "sshd" },
				timeoutMs: 100,
			});
			const sbom = slowJsonRequest(f.origin, `/api/agents/${agentId}/sbom`, userCookie, {
				scopes: ["os_pkg"],
				timeoutMs: 100,
			});
			await new Promise((done) => setTimeout(done, 150));
			const added = await request(f.origin, "POST", `/api/inventory/systems/${systemB}/assets`, {
				cookie: adminCookie,
				body: { agentId, hostname: "slow-host" },
			});
			expect(added.status).toBe(201);
			probe.finish();
			sbom.finish();
			expect(await Promise.all([probe.response, sbom.response])).toEqual([403, 403]);
			await new Promise((done) => setTimeout(done, 100));
			expect(frames.some((frame) => frame.t === "readonly_probe" || frame.t === "sbom_collect")).toBe(false);
		} finally {
			socket.terminate();
			secret.fill(0);
		}
	});
	it.each(["sbom", "readonly-probe"] as const)(
		"does not disclose an in-flight %s Agent response after the ordinary user's scope is revoked",
		{ timeout: 15_000 },
		async (action) => {
			const f = await fixture();
			const admin = await request(f.origin, "POST", "/api/auth/setup", {
				body: { username: "response_admin", password: "ResponseAdminPassword!2026" },
			});
			expect(admin.status).toBe(201);
			const adminCookie = cookiePair(admin.headers);
			const system = await request(f.origin, "POST", "/api/inventory/systems", {
				cookie: adminCookie,
				body: { code: "RESPONSE-A", name: "Response system A" },
			});
			expect(system.status).toBe(201);
			const systemId = string(record(system.body).id);
			const agentId = `response-agent-${randomBytes(6).toString("hex")}`;
			const enrolled = await request(f.origin, "POST", "/api/agents/enroll", {
				cookie: adminCookie,
				body: {
					agentId,
					label: "Response fixture",
					hostname: "response-host",
					osType: "linux",
					osDistro: "test",
					osArch: "amd64",
					agentVersion: "qa",
					systemId,
				},
			});
			expect(enrolled.status).toBe(201);
			const token = string(record(enrolled.body).token);
			const secret = Buffer.from(string(record(enrolled.body).deviceSecret), "base64");
			const user = await request(f.origin, "POST", "/api/users", {
				cookie: adminCookie,
				body: {
					username: "response_user",
					password: "ResponseUserPassword!2026",
					role: "user",
					permissions: ["agents:manage"],
					assignedSystemIds: [systemId],
				},
			});
			expect(user.status).toBe(201);
			const userId = string(record(record(user.body).user).id);
			const login = await request(f.origin, "POST", "/api/auth/login", {
				body: { username: "response_user", password: "ResponseUserPassword!2026" },
			});
			expect(login.status).toBe(200);
			const userCookie = cookiePair(login.headers);
			const socket = await openSocket(f.origin, "/ws/agent", { Authorization: `Bearer ${token}` });
			try {
				const frames: Array<Record<string, unknown>> = [];
				socket.on("message", (bytes: Buffer) => frames.push(record(JSON.parse(bytes.toString()) as unknown)));
				const ts = Date.now();
				const nonce = randomBytes(16).toString("hex");
				const bootId = "response-boot";
				const sig = createHmac("sha256", secret)
					.update(`SENTINEL-HELLO-v2|${agentId}|${bootId}|${ts}|${nonce}|0|`)
					.digest("hex");
				socket.send(
					JSON.stringify({
						t: "hello",
						agentId,
						hostname: "response-host",
						osType: "linux",
						osDistro: "test",
						osArch: "amd64",
						ipAddrs: [],
						agentVersion: "qa",
						guardEnabled: true,
						bootId,
						pendingAudits: [],
						syncVersion: 2,
						walTip: { sequence: 0, signature: "" },
						authProof: { ts, nonce, sig },
					}),
				);
				await eventually(() => frames.some((frame) => frame.t === "welcome"));
				const submitted = await request(f.origin, "POST", `/api/agents/${agentId}/${action}`, {
					cookie: userCookie,
					body:
						action === "sbom"
							? { scopes: ["os_pkg"], timeoutMs: 5_000 }
							: { probeKey: "service_version", params: { service: "sshd" }, timeoutMs: 5_000 },
				});
				expect(submitted.status).toBe(202);
				const reqId = string(record(submitted.body).reqId);
				expect(reqId).toMatch(/^[a-f0-9-]{36}$/);
				expect(submitted.raw.toString("utf8")).not.toContain("QA_RESPONSE_SHOULD_NOT_LEAK");
				const command = action === "sbom" ? "sbom_collect" : "readonly_probe";
				await eventually(() => frames.some((frame) => frame.t === command));
				const dispatched = frames.find((frame) => frame.t === command);
				expect(dispatched).toBeDefined();
				expect(dispatched?.reqId).toBe(reqId);
				expect(
					(
						await request(f.origin, "PATCH", `/api/users/${userId}`, {
							cookie: adminCookie,
							body: { assignedSystemIds: [] },
						})
					).status,
				).toBe(200);
				socket.send(
					JSON.stringify({
						t: "result",
						reqId,
						ok: false,
						error: "QA_RESPONSE_SHOULD_NOT_LEAK",
					}),
				);
				await vi.waitFor(
					async () => {
						const adminDetail = await request(f.origin, "GET", `/api/agents/${agentId}/jobs/${reqId}`, {
							cookie: adminCookie,
						});
						expect(adminDetail.status).toBe(200);
						expect(record(record(adminDetail.body).job).status).toBe("cancelled_revoked");
						expect(record(adminDetail.body).output).toBeNull();
					},
					{ timeout: 5_000 },
				);
				const revokedRead = await request(f.origin, "GET", `/api/agents/${agentId}/jobs/${reqId}`, {
					cookie: userCookie,
				});
				expect([401, 403]).toContain(revokedRead.status);
				expect(revokedRead.raw.toString("utf8")).not.toContain("QA_RESPONSE_SHOULD_NOT_LEAK");
				const revokedEvidence = await request(f.origin, "GET", `/api/agents/${agentId}/jobs/${reqId}/evidence`, {
					cookie: userCookie,
				});
				expect([401, 403]).toContain(revokedEvidence.status);
				expect(revokedEvidence.raw.toString("utf8")).not.toContain("QA_RESPONSE_SHOULD_NOT_LEAK");
			} finally {
				socket.terminate();
				secret.fill(0);
			}
		},
	);
	it("denies both single-system users every host-level surface when one Agent is mapped to A and B", async () => {
		const f = await fixture();
		const admin = await request(f.origin, "POST", "/api/auth/setup", {
			body: { username: "scope_admin", password: "ScopeAdminPassword!2026" },
		});
		expect(admin.status).toBe(201);
		const adminCookie = cookiePair(admin.headers);
		const a = await request(f.origin, "POST", "/api/inventory/systems", {
			cookie: adminCookie,
			body: { code: "SHARED-A", name: "Shared Agent System A" },
		});
		const b = await request(f.origin, "POST", "/api/inventory/systems", {
			cookie: adminCookie,
			body: { code: "SHARED-B", name: "Shared Agent System B" },
		});
		expect([a.status, b.status]).toEqual([201, 201]);
		const systemA = string(record(a.body).id);
		const systemB = string(record(b.body).id);
		const agentId = `shared-agent-${randomBytes(6).toString("hex")}`;
		const enrollment = await request(f.origin, "POST", "/api/agents/enroll", {
			cookie: adminCookie,
			body: {
				agentId,
				label: "Shared Agent fixture",
				hostname: "shared-host",
				osType: "linux",
				osDistro: "test",
				osArch: "amd64",
				agentVersion: "qa",
				systemId: systemA,
			},
		});
		expect(enrollment.status).toBe(201);
		const enrollmentBody = record(enrollment.body);
		const sharedTokenId = string(record(enrollmentBody.agent).tokenId);
		const sharedToken = string(enrollmentBody.token);
		const deviceSecret = Buffer.from(string(enrollmentBody.deviceSecret), "base64");
		const secondBinding = await request(f.origin, "POST", `/api/inventory/systems/${systemB}/assets`, {
			cookie: adminCookie,
			body: { agentId, hostname: "shared-host" },
		});
		expect(secondBinding.status).toBe(201);
		f.manager.store.appendAudit({
			agentId,
			hostname: "shared-host",
			eventType: "abnormal_exit_attempt",
			severity: "high",
			detailJson: JSON.stringify({ signalOrAction: "test" }),
			occurredAt: Date.now(),
		});
		const permissions = [
			"dashboard:view",
			"inventory:read",
			"inventory:write",
			"campaigns:manage",
			"agents:read",
			"agents:manage",
			"exit_audit:read",
		];
		let aCookie = "";
		let bCookie = "";
		for (const [username, systemId] of [
			["scope_user_a", systemA],
			["scope_user_b", systemB],
		] as const) {
			const created = await request(f.origin, "POST", "/api/users", {
				cookie: adminCookie,
				body: {
					username,
					displayName: username,
					password: "ScopeUserPassword!2026",
					role: "user",
					permissions,
					assignedSystemIds: [systemId],
				},
			});
			expect(created.status).toBe(201);
			const login = await request(f.origin, "POST", "/api/auth/login", {
				body: { username, password: "ScopeUserPassword!2026" },
			});
			expect(login.status).toBe(200);
			const cookie = cookiePair(login.headers);
			if (username === "scope_user_a") aCookie = cookie;
			if (username === "scope_user_b") bCookie = cookie;
			const list = await request(f.origin, "GET", "/api/agents", { cookie });
			expect(list.status).toBe(200);
			expect(record(list.body).agents).toEqual([]);
			expect((await request(f.origin, "GET", `/api/agents/${agentId}`, { cookie })).status).toBe(403);
			expect((await request(f.origin, "GET", `/api/agents/audits?agentId=${agentId}`, { cookie })).status).toBe(403);
			expect((await request(f.origin, "GET", `/api/agents/audits/export?agentId=${agentId}`, { cookie })).status).toBe(
				403,
			);
			const audits = await request(f.origin, "GET", "/api/agents/audits", { cookie });
			expect(audits.status).toBe(200);
			expect(record(audits.body).audits).toEqual([]);
			const auditExport = await request(f.origin, "GET", "/api/agents/audits/export", { cookie });
			expect(auditExport.status).toBe(200);
			expect(auditExport.raw.toString("utf8")).not.toContain(agentId);
			const dashboard = await request(f.origin, "GET", "/api/dashboard/summary", { cookie });
			expect(dashboard.status).toBe(200);
			expect(record(dashboard.body).agents).toEqual([]);
			expect(record(dashboard.body).audits).toEqual([]);
			expect(
				(await request(f.origin, "POST", `/api/agents/${agentId}/sbom`, { cookie, body: { scopes: ["os_pkg"] } }))
					.status,
			).toBe(403);
			expect(
				(
					await request(f.origin, "POST", `/api/agents/${agentId}/readonly-probe`, {
						cookie,
						body: { probeKey: "service_version", params: { service: "sshd" } },
					})
				).status,
			).toBe(403);
			expect(
				(
					await request(f.origin, "POST", `/api/inventory/systems/${systemId}/sbom/collect`, {
						cookie,
						body: { agentId },
					})
				).status,
			).toBe(403);
		}
		const tokens = await request(f.origin, "GET", "/api/agents/tokens", { cookie: aCookie });
		expect(tokens.status).toBe(200);
		expect((record(tokens.body).tokens as Array<{ id: string }>).some((item) => item.id === sharedTokenId)).toBe(false);
		expect(
			(await request(f.origin, "POST", `/api/agents/tokens/${sharedTokenId}/revoke`, { cookie: aCookie })).status,
		).toBe(403);
		const ownToken = await request(f.origin, "POST", "/api/agents/tokens", {
			cookie: aCookie,
			body: { label: "A-only unused token", defaultSystemId: systemA },
		});
		expect(ownToken.status).toBe(201);
		const ownTokenId = string(record(record(ownToken.body).tokenView).id);
		const visibleTokens = await request(f.origin, "GET", "/api/agents/tokens", { cookie: aCookie });
		expect((record(visibleTokens.body).tokens as Array<{ id: string }>).some((item) => item.id === ownTokenId)).toBe(
			true,
		);
		expect(
			(await request(f.origin, "POST", `/api/agents/tokens/${ownTokenId}/revoke`, { cookie: aCookie })).status,
		).toBe(200);
		const adminList = await request(f.origin, "GET", "/api/agents", { cookie: adminCookie });
		expect(adminList.status).toBe(200);
		expect((record(adminList.body).agents as Array<{ id: string }>).some((item) => item.id === agentId)).toBe(true);
		expect((await request(f.origin, "GET", `/api/agents/${agentId}`, { cookie: adminCookie })).status).toBe(200);
		const ordinarySocket = await openSocket(f.origin, "/ws/console", { origin: f.origin, cookie: aCookie });
		const adminSocket = await openSocket(f.origin, "/ws/console", { origin: f.origin, cookie: adminCookie });
		const ordinaryFrames: Array<Record<string, unknown>> = [];
		const adminFrames: Array<Record<string, unknown>> = [];
		ordinarySocket.on("message", (bytes: Buffer) =>
			ordinaryFrames.push(record(JSON.parse(bytes.toString()) as unknown)),
		);
		adminSocket.on("message", (bytes: Buffer) => adminFrames.push(record(JSON.parse(bytes.toString()) as unknown)));
		const endpointSocket = await openSocket(f.origin, "/ws/agent", { Authorization: `Bearer ${sharedToken}` });
		const ts = Date.now();
		const nonce = randomBytes(16).toString("hex");
		const bootId = "shared-agent-scope-boot";
		const sig = createHmac("sha256", deviceSecret)
			.update(`SENTINEL-HELLO-v2|${agentId}|${bootId}|${ts}|${nonce}|0|`)
			.digest("hex");
		endpointSocket.send(
			JSON.stringify({
				t: "hello",
				agentId,
				hostname: "shared-host",
				osType: "linux",
				osDistro: "test",
				osArch: "amd64",
				ipAddrs: [],
				agentVersion: "qa",
				guardEnabled: true,
				bootId,
				pendingAudits: [],
				syncVersion: 2,
				walTip: { sequence: 0, signature: "" },
				authProof: { ts, nonce, sig },
			}),
		);
		await eventually(() => adminFrames.some((frame) => frame.t === "agent_presence"));
		await new Promise((done) => setTimeout(done, 1_000));
		expect(ordinaryFrames.some((frame) => frame.t === "agent_presence")).toBe(false);
		endpointSocket.terminate();
		ordinarySocket.terminate();
		adminSocket.terminate();
		const soleAgentId = `sole-agent-${randomBytes(6).toString("hex")}`;
		const soleEnrollment = await request(f.origin, "POST", "/api/agents/enroll", {
			cookie: adminCookie,
			body: {
				agentId: soleAgentId,
				label: "A-only Agent fixture",
				hostname: "sole-host",
				osType: "linux",
				osDistro: "test",
				osArch: "amd64",
				agentVersion: "qa",
				systemId: systemA,
			},
		});
		expect(soleEnrollment.status).toBe(201);
		expect((await request(f.origin, "GET", `/api/agents/${soleAgentId}`, { cookie: aCookie })).status).toBe(200);
		expect((await request(f.origin, "GET", `/api/agents/${soleAgentId}`, { cookie: bCookie })).status).toBe(403);
	}, 20_000);
});
