import { createHash, createHmac, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { request as httpsRequest, type IncomingHttpHeaders } from "node:https";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { WebSocket } from "ws";
import { parseServerConfig } from "../src/config.js";
import { openDatabase } from "../src/db.js";
import { createInspectionStore } from "../src/inspection-store.js";
import { createManagerServer, type ManagerInstance } from "../src/server.js";

const repoRoot = resolve(fileURLToPath(new URL("../../../", import.meta.url)));
const fixtures: Array<{ dir: string; manager: ManagerInstance }> = [];

interface Reply {
	status: number;
	headers: IncomingHttpHeaders;
	body: unknown;
}
function object(value: unknown): Record<string, unknown> {
	if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Expected object");
	return value as Record<string, unknown>;
}
function string(value: unknown): string {
	if (typeof value !== "string") throw new Error("Expected string");
	return value;
}
function cookie(headers: IncomingHttpHeaders): string {
	const lines = headers["set-cookie"];
	return (Array.isArray(lines) ? lines : lines ? [lines] : []).map((line) => line.split(";")[0] ?? "").join("; ");
}
function reply(res: {
	statusCode?: number;
	headers: IncomingHttpHeaders;
	on: (event: string, cb: (chunk?: Buffer) => void) => void;
}): Promise<Reply> {
	return new Promise((done) => {
		const chunks: Buffer[] = [];
		res.on("data", (chunk) => {
			if (chunk) chunks.push(chunk);
		});
		res.on("end", () => {
			const raw = Buffer.concat(chunks).toString("utf8");
			let body: unknown = raw;
			if (String(res.headers["content-type"] ?? "").includes("application/json")) {
				try {
					body = JSON.parse(raw) as unknown;
				} catch {
					// Keep raw text for diagnostic assertion failures.
				}
			}
			done({ status: res.statusCode ?? 0, headers: res.headers, body });
		});
	});
}
async function api(origin: string, method: string, path: string, body?: unknown, session?: string): Promise<Reply> {
	const base = new URL(origin);
	const bytes = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
	return await new Promise<Reply>((done, reject) => {
		const headers: Record<string, string> = {};
		if (session) headers.cookie = session;
		if (bytes) {
			headers["content-type"] = "application/json";
			headers["content-length"] = String(bytes.length);
		}
		const request = httpsRequest(
			{ hostname: base.hostname, port: base.port, path, method, headers, rejectUnauthorized: false },
			(res) => void reply(res).then(done, reject),
		);
		request.on("error", reject);
		if (bytes) request.write(bytes);
		request.end();
	});
}
async function openAgent(
	origin: string,
	token: string,
	secret: Buffer,
	agentId: string,
	holdSbom = false,
): Promise<{ ws: WebSocket; frames: Array<Record<string, unknown>> }> {
	const ws = new WebSocket(`${origin.replace(/^https:/, "wss:")}/ws/agent`, {
		rejectUnauthorized: false,
		headers: { Authorization: `Bearer ${token}` },
	});
	await new Promise<void>((done, reject) => {
		ws.once("open", done);
		ws.once("error", reject);
	});
	const frames: Array<Record<string, unknown>> = [];
	ws.on("message", (raw: Buffer) => {
		const frame = object(JSON.parse(raw.toString()) as unknown);
		frames.push(frame);
		if (frame.t === "readonly_probe" || (frame.t === "sbom_collect" && !holdSbom)) {
			ws.send(JSON.stringify({ t: "result", reqId: frame.reqId, ok: false, error: "QA no-exec response" }));
		}
	});
	const bootId = "revoke-race-boot";
	const ts = Date.now();
	const nonce = randomBytes(16).toString("hex");
	const sig = createHmac("sha256", secret)
		.update(`SENTINEL-HELLO-v2|${agentId}|${bootId}|${ts}|${nonce}|0|`)
		.digest("hex");
	ws.send(
		JSON.stringify({
			t: "hello",
			agentId,
			hostname: "qa-host",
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
	for (let attempt = 0; attempt < 100; attempt += 1) {
		if (frames.some((frame) => frame.t === "welcome")) return { ws, frames };
		await new Promise((done) => setTimeout(done, 10));
	}
	ws.terminate();
	throw new Error("Agent did not receive welcome");
}
async function fixture() {
	const dir = mkdtempSync(join(repoRoot, ".auto-inspect-revoke-"));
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
		return { origin: `https://127.0.0.1:${port}`, manager };
	} catch (error) {
		await manager?.close();
		if (existsSync(dir)) rmSync(dir, { recursive: true, force: true });
		throw error;
	}
}

afterEach(async () => {
	while (fixtures.length) {
		const f = fixtures.pop();
		if (!f) continue;
		await f.manager.close();
		if (!existsSync(f.dir)) continue;
		const real = realpathSync(f.dir);
		if (!real.startsWith(`${realpathSync(repoRoot)}${sep}`)) throw new Error("Unsafe test cleanup");
		rmSync(real, { recursive: true, force: true });
	}
});

/** Send half of a valid JSON body, wait for a concurrent admin mutation, then finish it. */
async function beginSlowAutoInspect(origin: string, campaignId: string, systemId: string, session: string) {
	const base = new URL(origin);
	const bytes = Buffer.from(JSON.stringify({ systemIds: [systemId], refreshInventory: false }));
	let complete = (): void => {
		throw new Error("Slow request was not initialized");
	};
	const response = new Promise<Reply>((done, reject) => {
		const request = httpsRequest(
			{
				hostname: base.hostname,
				port: base.port,
				path: `/api/campaigns/${campaignId}/auto-inspect`,
				method: "POST",
				rejectUnauthorized: false,
				headers: { cookie: session, "content-type": "application/json", "content-length": String(bytes.length) },
			},
			(res) => void reply(res).then(done, reject),
		);
		request.on("error", reject);
		const split = Math.max(1, Math.floor(bytes.length / 2));
		request.write(bytes.subarray(0, split));
		complete = () => request.end(bytes.subarray(split));
	});
	// Node's HTTP server has entered the body iterator while the request is incomplete.
	await new Promise((done) => setTimeout(done, 40));
	return { complete, response };
}

describe("auto-inspect in-flight revocation", () => {
	it(
		"cancels HTTP dispatch after an IM gateway pause and never sends a later Agent probe",
		{ timeout: 15_000 },
		async () => {
			const f = await fixture();
			let imRequests = 0;
			let imBody = "";
			let finishIm = (): void => undefined;
			const im = createHttpServer((request, response) => {
				const chunks: Buffer[] = [];
				request.on("data", (chunk: Buffer) => chunks.push(chunk));
				request.on("end", () => {
					imBody = Buffer.concat(chunks).toString("utf8");
					imRequests += 1;
					finishIm = () => {
						if (response.writableEnded) return;
						response.writeHead(200, { "content-type": "application/json" });
						response.end('{"code":0}');
					};
				});
			});
			await new Promise<void>((done) => im.listen(0, "127.0.0.1", done));
			let agent: Awaited<ReturnType<typeof openAgent>> | undefined;
			try {
				const address = im.address();
				if (!address || typeof address === "string") throw new Error("IM fixture listener has no TCP port");
				const admin = await api(f.origin, "POST", "/api/auth/setup", {
					username: "im_revocation_admin",
					password: "ImRevocationAdminPassword!2026",
				});
				expect(admin.status).toBe(201);
				const adminCookie = cookie(admin.headers);
				expect(
					(
						await api(
							f.origin,
							"PUT",
							"/api/settings/im",
							{
								webhooks: [
									{ id: "qa-im", channel: "feishu", enabled: true, webhook: `http://127.0.0.1:${address.port}/hook` },
								],
								apps: [],
							},
							adminCookie,
						)
					).status,
				).toBe(200);
				const sys = await api(
					f.origin,
					"POST",
					"/api/inventory/systems",
					{ code: "DISPATCH-REVOKE", name: "Dispatch Revocation System" },
					adminCookie,
				);
				expect(sys.status).toBe(201);
				const systemId = string(object(sys.body).id);
				expect(
					(
						await api(
							f.origin,
							"POST",
							`/api/inventory/systems/${systemId}/owners`,
							{ name: "QA owner", imChannel: "feishu", imUserId: "ou_qa" },
							adminCookie,
						)
					).status,
				).toBe(201);
				const agentId = `dispatch-revoke-agent-${randomBytes(6).toString("hex")}`;
				const enrolled = await api(
					f.origin,
					"POST",
					"/api/agents/enroll",
					{
						agentId,
						label: "dispatch revoke agent",
						hostname: "qa-host",
						osType: "linux",
						osDistro: "test",
						osArch: "amd64",
						agentVersion: "qa",
						systemId,
					},
					adminCookie,
				);
				expect(enrolled.status).toBe(201);
				const enrollment = object(enrolled.body);
				agent = await openAgent(
					f.origin,
					string(enrollment.token),
					Buffer.from(string(enrollment.deviceSecret), "base64"),
					agentId,
				);
				const createdUser = await api(
					f.origin,
					"POST",
					"/api/users",
					{
						username: "im_revocation_user",
						password: "ImRevocationUserPassword!2026",
						role: "user",
						permissions: ["campaigns:manage"],
						assignedSystemIds: [systemId],
					},
					adminCookie,
				);
				expect(createdUser.status).toBe(201);
				const userId = string(object(object(createdUser.body).user).id);
				const login = await api(f.origin, "POST", "/api/auth/login", {
					username: "im_revocation_user",
					password: "ImRevocationUserPassword!2026",
				});
				expect(login.status).toBe(200);
				const userCookie = cookie(login.headers);
				const camp = await api(
					f.origin,
					"POST",
					"/api/campaigns",
					{
						title: "IM Revocation Campaign",
						riskType: "baseline",
						scopeSummary: "Authorized system only",
						deadlineAt: Date.now() + 86_400_000,
						checklistItems: [
							{
								title: "Check SSH",
								category: "baseline",
								requirement: "Check sshd version",
								fillGuide: "Record version",
								probeKey: "service_version",
								probeParams: { service: "sshd" },
								requiredEvidence: "command_output",
							},
						],
					},
					userCookie,
				);
				expect(camp.status).toBe(201);
				const campaignId = string(object(object(camp.body).campaign).id);
				const db = openDatabase(join(f.manager.config.dataDir, "sentinel.db"));
				try {
					createInspectionStore(db).impactMatches.create({
						id: `dispatch-match-${randomBytes(6).toString("hex")}`,
						campaign_id: campaignId,
						system_id: systemId,
						match_mode: "manual",
						confidence: 1,
						matched_components: "[]",
						reason: "QA authorized scope",
						operator_decision: "confirmed_in",
						updated_at: Date.now(),
					});
				} finally {
					db.close();
				}
				const pending = api(
					f.origin,
					"POST",
					`/api/campaigns/${campaignId}/dispatch`,
					{ systemId, agentId },
					userCookie,
				);
				for (let attempt = 0; attempt < 100 && imRequests === 0; attempt += 1) {
					await new Promise((done) => setTimeout(done, 10));
				}
				expect(imRequests).toBe(1);
				expect(
					(await api(f.origin, "PATCH", `/api/users/${userId}`, { assignedSystemIds: [] }, adminCookie)).status,
				).toBe(200);
				finishIm();
				const dispatchReply = await pending;
				expect(agent.frames.filter((frame) => frame.t === "readonly_probe")).toEqual([]);
				expect(dispatchReply.status).toBe(403);
				const dispatches = await api(
					f.origin,
					"GET",
					`/api/campaigns/${campaignId}/dispatches`,
					undefined,
					adminCookie,
				);
				expect(dispatches.status).toBe(200);
				expect(object(dispatches.body).dispatches).toMatchObject([
					{
						fill_status: "cancelled_revoked",
						agent_job_status: "cancelled_revoked",
					},
				]);
				const token = /\/fill\/([A-Za-z0-9_-]{43})/.exec(imBody)?.[1];
				expect(token).toBeDefined();
				expect((await api(f.origin, "GET", `/api/fill/${token}`)).status).toBe(404);
			} finally {
				finishIm();
				agent?.ws.terminate();
				await new Promise<void>((done) => im.close(() => done()));
			}
		},
	);
	it(
		"does not issue a later readonly probe after access is revoked while SBOM is pending",
		{ timeout: 15_000 },
		async () => {
			const f = await fixture();
			const admin = await api(f.origin, "POST", "/api/auth/setup", {
				username: "midflight_admin",
				password: "MidflightAdminPassword!2026",
			});
			expect(admin.status).toBe(201);
			const adminCookie = cookie(admin.headers);
			const sys = await api(
				f.origin,
				"POST",
				"/api/inventory/systems",
				{ code: "MIDFLIGHT-SYS", name: "Midflight System" },
				adminCookie,
			);
			expect(sys.status).toBe(201);
			const systemId = string(object(sys.body).id);
			const agentId = `midflight-agent-${randomBytes(6).toString("hex")}`;
			const enrolled = await api(
				f.origin,
				"POST",
				"/api/agents/enroll",
				{
					agentId,
					label: "midflight agent",
					hostname: "qa-host",
					osType: "linux",
					osDistro: "test",
					osArch: "amd64",
					agentVersion: "qa",
					systemId,
				},
				adminCookie,
			);
			expect(enrolled.status).toBe(201);
			const enrollment = object(enrolled.body);
			const agent = await openAgent(
				f.origin,
				string(enrollment.token),
				Buffer.from(string(enrollment.deviceSecret), "base64"),
				agentId,
				true,
			);
			try {
				const createdUser = await api(
					f.origin,
					"POST",
					"/api/users",
					{
						username: "midflight_user",
						password: "MidflightUserPassword!2026",
						role: "user",
						permissions: ["campaigns:manage", "agents:manage"],
						assignedSystemIds: [systemId],
					},
					adminCookie,
				);
				expect(createdUser.status).toBe(201);
				const userId = string(object(object(createdUser.body).user).id);
				const login = await api(f.origin, "POST", "/api/auth/login", {
					username: "midflight_user",
					password: "MidflightUserPassword!2026",
				});
				expect(login.status).toBe(200);
				const userCookie = cookie(login.headers);
				const camp = await api(
					f.origin,
					"POST",
					"/api/campaigns",
					{
						title: "Midflight Campaign",
						riskType: "baseline",
						scopeSummary: "Authorized system only",
						deadlineAt: Date.now() + 86_400_000,
						checklistItems: [
							{
								title: "Check SSH",
								category: "baseline",
								requirement: "Check sshd version",
								fillGuide: "Record version",
								probeKey: "service_version",
								probeParams: { service: "sshd" },
								requiredEvidence: "command_output",
							},
						],
					},
					userCookie,
				);
				expect(camp.status).toBe(201);
				const campaignId = string(object(object(camp.body).campaign).id);
				const pending = api(
					f.origin,
					"POST",
					`/api/campaigns/${campaignId}/auto-inspect`,
					{ systemIds: [systemId], refreshInventory: true },
					userCookie,
				);
				for (
					let attempt = 0;
					attempt < 100 && !agent.frames.some((frame) => frame.t === "sbom_collect");
					attempt += 1
				) {
					await new Promise((done) => setTimeout(done, 10));
				}
				const sbom = agent.frames.find((frame) => frame.t === "sbom_collect");
				expect(sbom).toBeDefined();
				const revoked = await api(f.origin, "PATCH", `/api/users/${userId}`, { assignedSystemIds: [] }, adminCookie);
				expect(revoked.status).toBe(200);
				agent.ws.send(JSON.stringify({ t: "result", reqId: sbom?.reqId, ok: false, error: "QA paused response" }));
				const result = await pending;
				expect(agent.frames.filter((frame) => frame.t === "readonly_probe")).toEqual([]);
				expect(result.status).toBe(403);
				const results = await api(f.origin, "GET", `/api/campaigns/${campaignId}/results`, undefined, adminCookie);
				expect(results.status).toBe(200);
				expect(object(results.body).results).toEqual([]);
				const cancelled = await api(f.origin, "GET", `/api/campaigns/${campaignId}/dispatches`, undefined, adminCookie);
				expect(cancelled.status).toBe(200);
				expect(object(cancelled.body).dispatches).toMatchObject([{ agent_job_status: "cancelled_revoked" }]);

				const sbomUser = await api(
					f.origin,
					"POST",
					"/api/users",
					{
						username: "midflight_sbom_user",
						password: "MidflightSbomUserPassword!2026",
						role: "user",
						permissions: ["inventory:write"],
						assignedSystemIds: [systemId],
					},
					adminCookie,
				);
				expect(sbomUser.status).toBe(201);
				const sbomUserId = string(object(object(sbomUser.body).user).id);
				const sbomLogin = await api(f.origin, "POST", "/api/auth/login", {
					username: "midflight_sbom_user",
					password: "MidflightSbomUserPassword!2026",
				});
				expect(sbomLogin.status).toBe(200);
				const beforeCollect = agent.frames.length;
				const collect = api(
					f.origin,
					"POST",
					`/api/inventory/systems/${systemId}/sbom/collect`,
					{ agentId, scopes: ["os_pkg"] },
					cookie(sbomLogin.headers),
				);
				for (
					let attempt = 0;
					attempt < 100 && !agent.frames.slice(beforeCollect).some((frame) => frame.t === "sbom_collect");
					attempt += 1
				) {
					await new Promise((done) => setTimeout(done, 10));
				}
				const directSbom = agent.frames.slice(beforeCollect).find((frame) => frame.t === "sbom_collect");
				expect(directSbom).toBeDefined();
				expect(
					(await api(f.origin, "PATCH", `/api/users/${sbomUserId}`, { assignedSystemIds: [] }, adminCookie)).status,
				).toBe(200);
				const sbomBytes = Buffer.from("[]");
				agent.ws.send(JSON.stringify({ t: "sbom_report", reqId: directSbom?.reqId, totalBytes: sbomBytes.length }));
				agent.ws.send(
					JSON.stringify({
						t: "data",
						reqId: directSbom?.reqId,
						seq: 0,
						b64: sbomBytes.toString("base64"),
						done: true,
					}),
				);
				agent.ws.send(
					JSON.stringify({
						t: "result",
						reqId: directSbom?.reqId,
						ok: true,
						jobKind: "sbom",
						sha256: createHash("sha256").update(sbomBytes).digest("hex"),
					}),
				);
				const accepted = await collect;
				expect(accepted.status).toBe(202);
				const reqId = string(object(accepted.body).reqId);
				for (let attempt = 0; attempt < 100; attempt += 1) {
					const status = await api(f.origin, "GET", `/api/agent-jobs/${reqId}`, undefined, adminCookie);
					if (object(object(status.body).job).status === "cancelled_revoked") break;
					await new Promise((done) => setTimeout(done, 10));
				}
				const cancelledJob = await api(f.origin, "GET", `/api/agent-jobs/${reqId}`, undefined, adminCookie);
				expect(object(object(cancelledJob.body).job).status).toBe("cancelled_revoked");
				expect(
					(await api(f.origin, "GET", `/api/agent-jobs/${reqId}`, undefined, cookie(sbomLogin.headers))).status,
				).toBe(403);
				const sbomView = await api(f.origin, "GET", `/api/inventory/systems/${systemId}/sbom`, undefined, adminCookie);
				expect(sbomView.status).toBe(200);
				expect(object(sbomView.body).components).toEqual([]);

				// The same user still owns both systems after A -> C rebinding. Whole-host
				// access alone must not authorize a stale system-A campaign command.
				const movedSystem = await api(
					f.origin,
					"POST",
					"/api/inventory/systems",
					{ code: "MIDFLIGHT-MOVED", name: "Rebound system C" },
					adminCookie,
				);
				expect(movedSystem.status).toBe(201);
				const systemC = string(object(movedSystem.body).id);
				expect(
					(
						await api(
							f.origin,
							"PATCH",
							`/api/users/${userId}`,
							{ assignedSystemIds: [systemId, systemC] },
							adminCookie,
						)
					).status,
				).toBe(200);
				const freshLogin = await api(f.origin, "POST", "/api/auth/login", {
					username: "midflight_user",
					password: "MidflightUserPassword!2026",
				});
				expect(freshLogin.status).toBe(200);
				const beforeMove = agent.frames.length;
				const rebindingRun = api(
					f.origin,
					"POST",
					`/api/campaigns/${campaignId}/auto-inspect`,
					{ systemIds: [systemId], refreshInventory: true },
					cookie(freshLogin.headers),
				);
				for (
					let attempt = 0;
					attempt < 100 && !agent.frames.slice(beforeMove).some((frame) => frame.t === "sbom_collect");
					attempt += 1
				) {
					await new Promise((done) => setTimeout(done, 10));
				}
				const secondSbom = agent.frames.slice(beforeMove).find((frame) => frame.t === "sbom_collect");
				expect(secondSbom).toBeDefined();
				const existingAssets = await api(
					f.origin,
					"GET",
					`/api/inventory/systems/${systemId}/assets`,
					undefined,
					adminCookie,
				);
				expect(existingAssets.status).toBe(200);
				const asset = (object(existingAssets.body).assets as Array<{ id: string; agentId: string }>).find(
					(row) => row.agentId === agentId,
				);
				expect(asset).toBeDefined();
				expect(
					(await api(f.origin, "DELETE", `/api/inventory/assets/${asset?.id}`, undefined, adminCookie)).status,
				).toBe(200);
				expect(
					(
						await api(
							f.origin,
							"POST",
							`/api/inventory/systems/${systemC}/assets`,
							{ agentId, hostname: "qa-host" },
							adminCookie,
						)
					).status,
				).toBe(201);
				expect(
					(await api(f.origin, "GET", `/api/agents/${agentId}`, undefined, cookie(freshLogin.headers))).status,
				).toBe(200);
				agent.ws.send(JSON.stringify({ t: "result", reqId: secondSbom?.reqId, ok: false, error: "QA held SBOM" }));
				expect((await rebindingRun).status).toBe(403);
				expect(agent.frames.slice(beforeMove).filter((frame) => frame.t === "readonly_probe")).toEqual([]);
				expect(
					object((await api(f.origin, "GET", `/api/campaigns/${campaignId}/results`, undefined, adminCookie)).body)
						.results,
				).toEqual([]);
				const rebound = await api(f.origin, "GET", `/api/campaigns/${campaignId}/dispatches`, undefined, adminCookie);
				expect(rebound.status).toBe(200);
				expect(object(rebound.body).dispatches).toMatchObject([{ agent_job_status: "cancelled_revoked" }]);
			} finally {
				agent.ws.terminate();
			}
		},
	);
	it.each(["system", "permission", "disabled", "none"] as const)(
		"rechecks %s change before dispatching Agent instructions",
		{ timeout: 15_000 },
		async (kind) => {
			const f = await fixture();
			const admin = await api(f.origin, "POST", "/api/auth/setup", {
				username: "race_admin",
				password: "RaceAdminPassword!2026",
			});
			expect(admin.status).toBe(201);
			const adminCookie = cookie(admin.headers);
			const sys = await api(
				f.origin,
				"POST",
				"/api/inventory/systems",
				{
					code: "RACE-SYS",
					name: "Race System",
				},
				adminCookie,
			);
			expect(sys.status).toBe(201);
			const systemId = string(object(sys.body).id);
			const agentId = `race-agent-${randomBytes(6).toString("hex")}`;
			const enrolled = await api(
				f.origin,
				"POST",
				"/api/agents/enroll",
				{
					agentId,
					label: "race agent",
					hostname: "qa-host",
					osType: "linux",
					osDistro: "test",
					osArch: "amd64",
					agentVersion: "qa",
					systemId,
				},
				adminCookie,
			);
			expect(enrolled.status).toBe(201);
			const enrollment = object(enrolled.body);
			const agent = await openAgent(
				f.origin,
				string(enrollment.token),
				Buffer.from(string(enrollment.deviceSecret), "base64"),
				agentId,
			);
			const createdUser = await api(
				f.origin,
				"POST",
				"/api/users",
				{
					username: "race_user",
					displayName: "Race User",
					password: "RaceUserPassword!2026",
					role: "user",
					permissions: ["campaigns:manage", "agents:manage"],
					assignedSystemIds: [systemId],
				},
				adminCookie,
			);
			expect(createdUser.status).toBe(201);
			const userId = string(object(object(createdUser.body).user).id);
			const login = await api(f.origin, "POST", "/api/auth/login", {
				username: "race_user",
				password: "RaceUserPassword!2026",
			});
			expect(login.status).toBe(200);
			const userCookie = cookie(login.headers);
			const camp = await api(
				f.origin,
				"POST",
				"/api/campaigns",
				{
					title: "Race Campaign",
					riskType: "baseline",
					scopeSummary: "Authorized system only",
					deadlineAt: Date.now() + 86_400_000,
					checklistItems: [
						{
							title: "Check SSH",
							category: "baseline",
							requirement: "Check sshd version",
							fillGuide: "Record version",
							probeKey: "service_version",
							probeParams: { service: "sshd" },
							requiredEvidence: "command_output",
						},
					],
				},
				userCookie,
			);
			expect(camp.status).toBe(201);
			const campaignId = string(object(object(camp.body).campaign).id);
			const slow = await beginSlowAutoInspect(f.origin, campaignId, systemId, userCookie);
			if (kind !== "none") {
				const patch =
					kind === "system"
						? { assignedSystemIds: [] }
						: kind === "permission"
							? { permissions: ["agents:manage"] }
							: { enabled: false };
				expect((await api(f.origin, "PATCH", `/api/users/${userId}`, patch, adminCookie)).status).toBe(200);
			}
			slow.complete();
			const result = await slow.response;
			await new Promise((done) => setTimeout(done, 100));
			const instructions = agent.frames.filter((frame) => frame.t === "readonly_probe" || frame.t === "sbom_collect");
			if (kind === "none") {
				expect(result.status).toBe(200);
				expect(instructions).toMatchObject([{ t: "readonly_probe", probeKey: "service_version" }]);
			} else {
				expect(instructions).toEqual([]);
				expect(result.status).toBe(403);
			}
			agent.ws.terminate();
		},
	);
});
