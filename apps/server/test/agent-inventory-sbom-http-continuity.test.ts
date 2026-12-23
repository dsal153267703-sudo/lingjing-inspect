import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { WebSocket } from "ws";
import { parseServerConfig } from "../src/config.js";
import { openDatabase } from "../src/db.js";
import { createAgentJobStore } from "../src/endpoint/agent-job-store.js";
import { createInspectionStore } from "../src/inspection-store.js";
import { createInventoryStore } from "../src/inventory-store.js";
import { createManagerServer, type ManagerInstance } from "../src/server.js";

const testRoot = resolve("apps/server/test");
const managers: ManagerInstance[] = [];
const sockets: WebSocket[] = [];
const directories: string[] = [];

afterEach(async () => {
	for (const socket of sockets.splice(0)) socket.terminate();
	for (const manager of managers.splice(0)) await manager.close();
	for (const dir of directories.splice(0)) {
		if (!dir.startsWith(`${testRoot}${sep}`)) throw new Error("Inventory SBOM test cleanup escaped workspace");
		rmSync(dir, { recursive: true, force: true });
	}
});

async function managerFixture(dir: string): Promise<{ manager: ManagerInstance; origin: string }> {
	const config = parseServerConfig(["--no-gate", "--no-tls"], {
		SENTINEL_DATA_DIR: dir,
		SENTINEL_HOST: "127.0.0.1",
	});
	config.port = 0;
	config.host = "127.0.0.1";
	config.webuiDist = join(dir, "webui");
	mkdirSync(config.webuiDist, { recursive: true });
	writeFileSync(join(config.webuiDist, "index.html"), "<!doctype html><title>QA</title>");
	const manager = createManagerServer(config, { notify: async () => undefined });
	const bound = await manager.listen();
	managers.push(manager);
	return { manager, origin: `http://127.0.0.1:${bound.port}` };
}

async function post(origin: string, path: string, body: unknown, cookie = "") {
	const response = await fetch(origin + path, {
		method: "POST",
		headers: { "content-type": "application/json", ...(cookie ? { cookie } : {}) },
		body: JSON.stringify(body),
	});
	return { response, json: (await response.json()) as Record<string, unknown> };
}

async function get(origin: string, path: string, cookie: string) {
	const response = await fetch(origin + path, { headers: { cookie } });
	return { response, json: (await response.json()) as Record<string, unknown> };
}

function authCookie(response: Response): string {
	return (response.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
}

function waitFrame(socket: WebSocket, kind: string, reqId?: string): Promise<Record<string, unknown>> {
	return new Promise((resolveFrame, reject) => {
		const timer = setTimeout(() => {
			socket.off("message", onMessage);
			reject(new Error(`Timed out waiting for ${kind}`));
		}, 5_000);
		const onMessage = (raw: Buffer) => {
			const frame = JSON.parse(raw.toString("utf8")) as Record<string, unknown>;
			if (frame.t !== kind || (reqId && frame.reqId !== reqId)) return;
			clearTimeout(timer);
			socket.off("message", onMessage);
			resolveFrame(frame);
		};
		socket.on("message", onMessage);
	});
}

async function connectAgent(origin: string, token: string): Promise<WebSocket> {
	const socket = new WebSocket(`${origin.replace(/^http:/, "ws:")}/ws/agent`, {
		headers: { Authorization: `Bearer ${token}` },
	});
	sockets.push(socket);
	await new Promise<void>((resolveOpen, reject) => {
		socket.once("open", () => resolveOpen());
		socket.once("error", reject);
	});
	return socket;
}

function hello(agentId: string, secret: Buffer) {
	const ts = Date.now();
	const nonce = randomBytes(16).toString("hex");
	const bootId = "qa-inventory-boot";
	return {
		t: "hello",
		agentId,
		hostname: "inventory-qa-host",
		osType: "linux",
		osDistro: "Kylin V10",
		osArch: "amd64",
		ipAddrs: ["127.0.0.1"],
		agentVersion: "1.2.0",
		guardEnabled: false,
		bootId,
		pendingAudits: [],
		authProof: {
			ts,
			nonce,
			sig: createHmac("sha256", secret).update(`SENTINEL-HELLO-v1|${agentId}|${bootId}|${ts}|${nonce}`).digest("hex"),
		},
	};
}

describe("system-bound inventory SBOM collection is durable", () => {
	it(
		"queues offline, survives Manager restart, commits one matching result, and exposes a failed terminal result without leaking after revocation",
		{ timeout: 20_000 },
		async () => {
			const dir = mkdtempSync(join(testRoot, ".inventory-sbom-http-"));
			directories.push(dir);
			const first = await managerFixture(dir);
			const setup = await post(first.origin, "/api/auth/setup", {
				username: "admin",
				password: "AdminStrongPassword!2026",
			});
			expect(setup.response.status).toBe(201);
			const adminCookie = authCookie(setup.response);
			const agentId = "inventory-sbom-agent";
			const systemId = "inventory-sbom-system";
			const token = "inventory-qa-token-12345678901234567890";
			const secret = randomBytes(32);
			first.manager.store.createToken({ id: "inventory-sbom-token", label: "QA", plainToken: token });
			first.manager.store.createAgent({
				id: agentId,
				hostname: "inventory-qa-host",
				displayName: "inventory-qa-host",
				osType: "linux",
				osDistro: "Kylin V10",
				osArch: "amd64",
				agentVersion: "1.2.0",
				tokenId: "inventory-sbom-token",
				deviceSecret: secret,
			});
			const db = openDatabase(join(dir, "sentinel.db"));
			try {
				const inventory = createInventoryStore(db);
				inventory.createSystem({ id: systemId, code: "INV-SBOM", name: "Inventory SBOM QA", department: "QA" });
				inventory.createAsset({ systemId, agentId, hostname: "inventory-qa-host" });
			} finally {
				db.close();
			}
			const created = await post(
				first.origin,
				"/api/users",
				{
					username: "inventory_operator",
					password: "InventoryOperatorPassword!2026",
					role: "user",
					permissions: ["inventory:write"],
					assignedSystemIds: [systemId],
				},
				adminCookie,
			);
			expect(created.response.status).toBe(201);
			const userId = (created.json.user as { id: string }).id;
			const login = await post(first.origin, "/api/auth/login", {
				username: "inventory_operator",
				password: "InventoryOperatorPassword!2026",
			});
			expect(login.response.status).toBe(200);
			const userCookie = authCookie(login.response);
			const requestId = randomUUID();
			const path = `/api/inventory/systems/${systemId}/sbom/collect`;
			const submitBody = { agentId, scopes: ["os_pkg"], requestId };
			const queued = await post(first.origin, path, submitBody, userCookie);
			expect(queued.response.status).toBe(202);
			expect(queued.json).toMatchObject({
				reqId: requestId,
				status: "queued",
				queued: true,
				jobUrl: `/api/agent-jobs/${requestId}`,
			});
			const retried = await post(first.origin, path, submitBody, userCookie);
			expect(retried.response.status).toBe(202);
			expect(retried.json).toMatchObject({ reqId: requestId, status: "queued" });
			const conflict = await post(first.origin, path, { ...submitBody, scopes: ["node_npm"] }, userCookie);
			expect(conflict.response.status).toBe(409);
			const beforeRestart = await get(first.origin, `/api/agent-jobs/${requestId}`, userCookie);
			expect(beforeRestart.response.status).toBe(200);
			expect(beforeRestart.json).toMatchObject({ job: { status: "queued" }, businessCommitted: false });
			const other = await post(
				first.origin,
				"/api/users",
				{
					username: "inventory_other",
					password: "InventoryOtherPassword!2026",
					role: "user",
					permissions: ["inventory:write", "agents:read"],
					assignedSystemIds: [systemId],
				},
				adminCookie,
			);
			expect(other.response.status).toBe(201);
			const otherLogin = await post(first.origin, "/api/auth/login", {
				username: "inventory_other",
				password: "InventoryOtherPassword!2026",
			});
			const otherCookie = authCookie(otherLogin.response);
			expect((await get(first.origin, `/api/agent-jobs/${requestId}`, otherCookie)).response.status).toBe(403);
			expect((await post(first.origin, path, submitBody, otherCookie)).response.status).toBe(409);
			const otherJobs = await get(first.origin, `/api/agent-jobs?agentId=${agentId}`, otherCookie);
			expect(otherJobs.response.status).toBe(200);
			expect(otherJobs.json.jobs).toEqual([]);
			const failedId = randomUUID();
			const secondQueued = await post(
				first.origin,
				path,
				{ agentId, scopes: ["os_pkg"], requestId: failedId },
				userCookie,
			);
			expect(secondQueued.response.status).toBe(202);
			expect(secondQueued.json).toMatchObject({ reqId: failedId, status: "queued" });
			await first.manager.close();
			managers.splice(managers.indexOf(first.manager), 1);

			const second = await managerFixture(dir);
			const relogin = await post(second.origin, "/api/auth/login", {
				username: "inventory_operator",
				password: "InventoryOperatorPassword!2026",
			});
			expect(relogin.response.status).toBe(200);
			const currentCookie = authCookie(relogin.response);
			const persisted = await get(second.origin, `/api/agent-jobs/${requestId}`, currentCookie);
			expect(persisted.response.status).toBe(200);
			expect(persisted.json).toMatchObject({ job: { id: requestId, status: "queued" } });

			const socket = await connectAgent(second.origin, token);
			const welcome = waitFrame(socket, "welcome");
			const collect = waitFrame(socket, "sbom_collect", requestId);
			socket.send(JSON.stringify(hello(agentId, secret)));
			await welcome;
			expect(await collect).toMatchObject({ reqId: requestId, scopes: ["os_pkg"] });
			const body = Buffer.from(
				JSON.stringify([{ Ecosystem: "rpm", Name: "nginx", Version: "1.24.0", Architecture: "amd64" }]),
			);
			const digest = createHash("sha256").update(body).digest("hex");
			const ack = waitFrame(socket, "job_ack", requestId);
			const failureFrame = waitFrame(socket, "sbom_collect", failedId);
			socket.send(JSON.stringify({ t: "sbom_report", reqId: requestId, totalBytes: body.length }));
			socket.send(JSON.stringify({ t: "data", reqId: requestId, seq: 0, b64: body.toString("base64"), done: true }));
			socket.send(JSON.stringify({ t: "result", reqId: requestId, jobKind: "sbom", ok: true, sha256: digest }));
			expect(await ack).toMatchObject({ reqId: requestId, status: "accepted", sha256: digest });
			const done = await get(second.origin, `/api/agent-jobs/${requestId}`, currentCookie);
			expect(done.json).toMatchObject({
				job: { id: requestId, status: "completed", resultSha256: digest },
				businessCommitted: true,
				inventoryUrl: `/api/inventory/systems/${systemId}/sbom`,
			});
			const inventory = await get(second.origin, `/api/inventory/systems/${systemId}/sbom`, currentCookie);
			expect(inventory.response.status).toBe(200);
			expect(inventory.json.components).toMatchObject([{ name: "nginx", version: "1.24.0" }]);
			const completedRetry = await post(second.origin, path, submitBody, currentCookie);
			expect(completedRetry.response.status).toBe(202);
			expect(completedRetry.json).toMatchObject({ reqId: requestId, status: "completed", queued: false });

			expect(await failureFrame).toMatchObject({ reqId: failedId });
			const failedAck = waitFrame(socket, "job_ack", failedId);
			socket.send(
				JSON.stringify({ t: "result", reqId: failedId, jobKind: "sbom", ok: false, error: "QA SBOM unavailable" }),
			);
			expect(await failedAck).toMatchObject({ reqId: failedId, status: "accepted" });
			const failed = await get(second.origin, `/api/agent-jobs/${failedId}`, currentCookie);
			expect(failed.response.status).toBe(200);
			expect(failed.json).toMatchObject({
				job: { id: failedId, status: "failed", errorMessage: "QA SBOM unavailable" },
				businessCommitted: true,
			});
			const adminLogin = await post(second.origin, "/api/auth/login", {
				username: "admin",
				password: "AdminStrongPassword!2026",
			});
			const newAdminCookie = authCookie(adminLogin.response);
			const revoke = await fetch(`${second.origin}/api/users/${userId}`, {
				method: "PATCH",
				headers: { "content-type": "application/json", cookie: newAdminCookie },
				body: JSON.stringify({ permissions: [] }),
			});
			expect(revoke.status).toBe(200);
			const revokedRead = await get(second.origin, `/api/agent-jobs/${failedId}`, currentCookie);
			expect([401, 403]).toContain(revokedRead.response.status);
			const adminRead = await get(second.origin, `/api/agent-jobs/${failedId}`, newAdminCookie);
			expect(adminRead.response.status).toBe(200);
			expect(adminRead.json).toMatchObject({ job: { status: "failed" }, businessCommitted: true });
			const finalDb = openDatabase(join(dir, "sentinel.db"));
			try {
				const jobs = createAgentJobStore(finalDb);
				expect(jobs.get(requestId)).toMatchObject({ status: "completed", requested_by: "inventory_operator" });
				expect(jobs.get(failedId)).toMatchObject({ status: "failed", requested_by: "inventory_operator" });
				await vi.waitFor(() => expect(jobs.get(failedId)?.business_committed_at).toBeGreaterThan(0));
			} finally {
				finalDb.close();
			}
		},
	);
	it("filters business job metadata before pagination by requester and current campaign ACL", async () => {
		const dir = mkdtempSync(join(testRoot, ".inventory-job-rbac-"));
		directories.push(dir);
		const { manager, origin } = await managerFixture(dir);
		const setup = await post(origin, "/api/auth/setup", {
			username: "admin",
			password: "AdminStrongPassword!2026",
		});
		expect(setup.response.status).toBe(201);
		const adminCookie = authCookie(setup.response);
		const agentId = "shared-campaign-agent";
		const systemId = "shared-campaign-system";
		manager.store.createToken({ id: "shared-campaign-token", label: "QA", plainToken: "shared-campaign-token-value" });
		manager.store.createAgent({
			id: agentId,
			hostname: "shared-campaign-host",
			displayName: "shared-campaign-host",
			osType: "linux",
			osDistro: "Kylin V10",
			osArch: "amd64",
			agentVersion: "1.2.0",
			tokenId: "shared-campaign-token",
			deviceSecret: randomBytes(32),
		});
		const setupDb = openDatabase(join(dir, "sentinel.db"));
		try {
			const inventory = createInventoryStore(setupDb);
			inventory.createSystem({ id: systemId, code: "SHARED-ACL", name: "Shared ACL QA", department: "QA" });
			inventory.createAsset({ systemId, agentId, hostname: "shared-campaign-host" });
		} finally {
			setupDb.close();
		}
		const users = [
			{ username: "campaign_user_a", password: "CampaignUserAPassword!2026" },
			{ username: "campaign_user_b", password: "CampaignUserBPassword!2026" },
		] as const;
		const cookies: string[] = [];
		for (const user of users) {
			const created = await post(
				origin,
				"/api/users",
				{
					username: user.username,
					password: user.password,
					role: "user",
					permissions: ["agents:read", "campaigns:manage", "inventory:write"],
					assignedSystemIds: [systemId],
				},
				adminCookie,
			);
			expect(created.response.status).toBe(201);
			const login = await post(origin, "/api/auth/login", user);
			expect(login.response.status).toBe(200);
			cookies.push(authCookie(login.response));
		}
		const db = openDatabase(join(dir, "sentinel.db"));
		const ids = [randomUUID(), randomUUID(), randomUUID()];
		try {
			const inspection = createInspectionStore(db);
			const jobs = createAgentJobStore(db);
			for (const [index, user] of users.entries()) {
				inspection.campaigns.create({
					id: `campaign-owner-${index}`,
					notice_id: null,
					title: `Private campaign ${index}`,
					risk_type: "baseline",
					scope_summary: "QA",
					deadline_at: Date.now() + 86_400_000,
					status: "triage",
					created_by: user.username,
					created_at: Date.now(),
					updated_at: Date.now(),
				});
			}
			for (const [index, requester] of [users[0].username, users[1].username, users[0].username].entries()) {
				jobs.enqueue({
					id: ids[index],
					agentId,
					jobType: "sbom_collect",
					payload: { scopes: ["os_pkg"], timeoutMs: 90_000 },
					systemId,
					campaignId: index === 2 ? "campaign-owner-1" : `campaign-owner-${index}`,
					requestedBy: requester,
				});
			}
		} finally {
			db.close();
		}
		const listA = await get(origin, `/api/agent-jobs?agentId=${agentId}`, cookies[0] ?? "");
		const listB = await get(origin, `/api/agent-jobs?agentId=${agentId}`, cookies[1] ?? "");
		const listAdmin = await get(origin, `/api/agent-jobs?agentId=${agentId}`, adminCookie);
		expect(listA.response.status).toBe(200);
		expect(listB.response.status).toBe(200);
		expect(listAdmin.response.status).toBe(200);
		const jobIds = (reply: Record<string, unknown>) => (reply.jobs as Array<{ id: string }>).map((entry) => entry.id);
		expect(jobIds(listA.json)).toEqual([ids[0]]);
		expect(jobIds(listB.json)).toEqual([ids[1]]);
		expect(new Set(jobIds(listAdmin.json))).toEqual(new Set(ids));
		expect(JSON.stringify(listA.json)).not.toContain(ids[1] ?? "");
		expect(JSON.stringify(listA.json)).not.toContain("campaign_user_b");
	});
});
