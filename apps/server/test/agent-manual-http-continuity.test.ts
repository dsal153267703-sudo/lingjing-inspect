import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { WebSocket } from "ws";
import { parseServerConfig } from "../src/config.js";
import { openDatabase } from "../src/db.js";
import { createAgentJobStore } from "../src/endpoint/agent-job-store.js";
import { createInventoryStore } from "../src/inventory-store.js";
import { createManagerServer, type ManagerInstance } from "../src/server.js";

const testRoot = resolve("apps/server/test");
const cleanupDirs: string[] = [];
const cleanupManagers: ManagerInstance[] = [];
const cleanupSockets: WebSocket[] = [];

afterEach(async () => {
	for (const socket of cleanupSockets.splice(0)) socket.terminate();
	for (const manager of cleanupManagers.splice(0)) await manager.close();
	for (const dir of cleanupDirs.splice(0)) {
		if (!dir.startsWith(`${testRoot}${sep}`)) throw new Error("Manual Agent test cleanup escaped workspace");
		rmSync(dir, { recursive: true, force: true });
	}
});

async function managerFixture(dir: string): Promise<{ manager: ManagerInstance; base: string }> {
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
	cleanupManagers.push(manager);
	return { manager, base: `http://127.0.0.1:${bound.port}` };
}

async function postJson(base: string, path: string, body: unknown, cookie = "") {
	const response = await fetch(base + path, {
		method: "POST",
		headers: { "content-type": "application/json", ...(cookie ? { cookie } : {}) },
		body: JSON.stringify(body),
	});
	return { response, json: (await response.json()) as Record<string, unknown> };
}

function cookieFrom(response: Response): string {
	return (response.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
}

async function openAgentSocket(base: string, token: string): Promise<WebSocket> {
	const socket = new WebSocket(`${base.replace(/^http:/, "ws:")}/ws/agent`, {
		headers: { Authorization: `Bearer ${token}` },
	});
	cleanupSockets.push(socket);
	await new Promise<void>((accept, reject) => {
		socket.once("open", () => accept());
		socket.once("error", reject);
	});
	return socket;
}

function nextFrame(socket: WebSocket, expected: string, reqId?: string): Promise<Record<string, unknown>> {
	return new Promise((resolveFrame, reject) => {
		const timer = setTimeout(() => {
			socket.off("message", onMessage);
			reject(new Error(`Timed out waiting for ${expected}`));
		}, 5_000);
		const onMessage = (raw: Buffer) => {
			const frame = JSON.parse(raw.toString("utf8")) as Record<string, unknown>;
			if (frame.t !== expected || (reqId && frame.reqId !== reqId)) return;
			clearTimeout(timer);
			socket.off("message", onMessage);
			resolveFrame(frame);
		};
		socket.on("message", onMessage);
	});
}

function hello(agentId: string, deviceSecret: Buffer, bootId: string) {
	const ts = Date.now();
	const nonce = randomBytes(16).toString("hex");
	return {
		t: "hello",
		agentId,
		hostname: "manual-qa-host",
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
			sig: createHmac("sha256", deviceSecret)
				.update(`SENTINEL-HELLO-v1|${agentId}|${bootId}|${ts}|${nonce}`)
				.digest("hex"),
		},
	};
}

describe("manual Agent HTTP submission through WS outbox and restart", () => {
	it(
		"does not execute or disclose an ordinary user's queued manual task after permissions are revoked",
		{ timeout: 15_000 },
		async () => {
			const dir = mkdtempSync(join(testRoot, ".manual-agent-revoked-"));
			cleanupDirs.push(dir);
			const { manager, base } = await managerFixture(dir);
			const setup = await postJson(base, "/api/auth/setup", {
				username: "admin",
				password: "AdminStrongPassword!2026",
			});
			expect(setup.response.status).toBe(201);
			const adminCookie = cookieFrom(setup.response);
			const token = "manual-revoked-token-12345678901234567890";
			const deviceSecret = randomBytes(32);
			manager.store.createToken({ id: "manual-revoked-token", label: "QA", plainToken: token });
			manager.store.createAgent({
				id: "manual-revoked-agent",
				hostname: "revoked-qa-host",
				displayName: "revoked-qa-host",
				osType: "linux",
				osDistro: "Kylin V10",
				osArch: "amd64",
				agentVersion: "1.2.0",
				tokenId: "manual-revoked-token",
				deviceSecret,
			});
			const db = openDatabase(join(dir, "sentinel.db"));
			try {
				const inventory = createInventoryStore(db);
				inventory.createSystem({ id: "manual-sys", code: "MANUAL-SYS", name: "Manual QA", department: "QA" });
				inventory.createAsset({ systemId: "manual-sys", agentId: "manual-revoked-agent", hostname: "revoked-qa-host" });
				const created = await postJson(
					base,
					"/api/users",
					{
						username: "manual_operator",
						password: "OperatorPassword!2026",
						role: "user",
						permissions: ["agents:manage"],
						assignedSystemIds: ["manual-sys"],
					},
					adminCookie,
				);
				expect(created.response.status).toBe(201);
				const userId = (created.json.user as { id: string }).id;
				const login = await postJson(base, "/api/auth/login", {
					username: "manual_operator",
					password: "OperatorPassword!2026",
				});
				expect(login.response.status).toBe(200);
				const userCookie = cookieFrom(login.response);
				const requestId = randomUUID();
				const queued = await postJson(
					base,
					"/api/agents/manual-revoked-agent/readonly-probe",
					{
						probeKey: "service_version",
						params: { service: "nginx" },
						timeoutMs: 5_000,
						requestId,
					},
					userCookie,
				);
				expect(queued.response.status).toBe(202);
				expect(queued.json).toMatchObject({ reqId: requestId, status: "queued", queued: true });
				const revoked = await fetch(`${base}/api/users/${userId}`, {
					method: "PATCH",
					headers: { "content-type": "application/json", cookie: adminCookie },
					body: JSON.stringify({ permissions: [] }),
				});
				expect(revoked.status).toBe(200);
				const ws = await openAgentSocket(base, token);
				const observed: string[] = [];
				ws.on("message", (raw: Buffer) => observed.push(String((JSON.parse(raw.toString("utf8")) as { t: string }).t)));
				const welcome = nextFrame(ws, "welcome");
				ws.send(JSON.stringify(hello("manual-revoked-agent", deviceSecret, "boot-manual-revoked")));
				await welcome;
				await vi.waitFor(() => expect(createAgentJobStore(db).get(requestId)?.status).toBe("cancelled_revoked"), {
					timeout: 5_000,
				});
				expect(observed).not.toContain("readonly_probe");
				const revokedRead = await fetch(`${base}/api/agents/manual-revoked-agent/jobs/${requestId}`, {
					headers: { cookie: userCookie },
				});
				expect([401, 403]).toContain(revokedRead.status);
				const adminRead = await fetch(`${base}/api/agents/manual-revoked-agent/jobs/${requestId}`, {
					headers: { cookie: adminCookie },
				});
				expect(adminRead.status).toBe(200);
				expect((await adminRead.json()) as unknown).toMatchObject({
					job: { id: requestId, status: "cancelled_revoked" },
					evidenceDownloadAvailable: false,
				});
			} finally {
				db.close();
			}
		},
	);

	it(
		"returns 202 reqId, retries idempotently, accepts reconnect replay, and serves SHA-verified evidence after restart",
		{ timeout: 20_000 },
		async () => {
			const dir = mkdtempSync(join(testRoot, ".manual-agent-http-"));
			cleanupDirs.push(dir);
			const first = await managerFixture(dir);
			const setup = await postJson(first.base, "/api/auth/setup", {
				username: "admin",
				password: "AdminStrongPassword!2026",
			});
			expect(setup.response.status).toBe(201);
			const cookie = cookieFrom(setup.response);
			const token = "manual-http-qa-token-12345678901234567890";
			const deviceSecret = randomBytes(32);
			first.manager.store.createToken({ id: "manual-http-token", label: "QA", plainToken: token });
			first.manager.store.createAgent({
				id: "manual-http-agent",
				hostname: "manual-qa-host",
				displayName: "manual-qa-host",
				osType: "linux",
				osDistro: "Kylin V10",
				osArch: "amd64",
				agentVersion: "1.2.0",
				tokenId: "manual-http-token",
				deviceSecret,
			});
			const requestId = randomUUID();
			const body = { probeKey: "service_version", params: { service: "nginx" }, timeoutMs: 5_000, requestId };
			const submit = await postJson(first.base, "/api/agents/manual-http-agent/readonly-probe", body, cookie);
			expect(submit.response.status).toBe(202);
			expect(submit.json).toMatchObject({ reqId: requestId, status: "queued", queued: true, ok: false });
			expect(submit.json).not.toHaveProperty("data");
			const retry = await postJson(first.base, "/api/agents/manual-http-agent/readonly-probe", body, cookie);
			expect(retry.response.status).toBe(202);
			expect(retry.json).toMatchObject({ reqId: requestId, status: "queued", queued: true });
			const conflict = await postJson(
				first.base,
				"/api/agents/manual-http-agent/readonly-probe",
				{
					...body,
					timeoutMs: 6_000,
				},
				cookie,
			);
			expect(conflict.response.status).toBe(409);
			const db = openDatabase(join(dir, "sentinel.db"));
			try {
				const jobs = createAgentJobStore(db);
				expect(jobs.get(requestId)).toMatchObject({ status: "queued", requested_by: "admin", manual_request: 1 });
			} finally {
				db.close();
			}
			const ws1 = await openAgentSocket(first.base, token);
			const welcome1 = nextFrame(ws1, "welcome");
			const probe1 = nextFrame(ws1, "readonly_probe", requestId);
			ws1.send(JSON.stringify(hello("manual-http-agent", deviceSecret, "boot-manual-http")));
			await welcome1;
			expect((await probe1).reqId).toBe(requestId);
			ws1.terminate();
			const ws2 = await openAgentSocket(first.base, token);
			const welcome2 = nextFrame(ws2, "welcome");
			ws2.send(JSON.stringify(hello("manual-http-agent", deviceSecret, "boot-manual-http")));
			await welcome2;
			const output = Buffer.from("nginx version 1.25.4\n");
			const digest = createHash("sha256").update(output).digest("hex");
			const ack = nextFrame(ws2, "job_ack", requestId);
			ws2.send(JSON.stringify({ t: "data", reqId: requestId, seq: 0, b64: output.toString("base64"), done: true }));
			ws2.send(JSON.stringify({ t: "result", reqId: requestId, jobKind: "probe", ok: true, sha256: digest }));
			expect(await ack).toMatchObject({ status: "accepted", sha256: digest });
			const detailUrl = `/api/agents/manual-http-agent/jobs/${requestId}`;
			const detail = await fetch(first.base + detailUrl, { headers: { cookie } });
			expect(detail.status).toBe(200);
			expect((await detail.json()) as unknown).toMatchObject({
				job: { id: requestId, status: "completed", manualRequest: true },
				output: { result_sha256: digest, result_bytes: output.length },
				evidenceDownloadAvailable: true,
			});
			const download = await fetch(`${first.base}${detailUrl}/evidence`, { headers: { cookie } });
			expect(download.status).toBe(200);
			expect(Buffer.from(await download.arrayBuffer())).toEqual(output);
			ws2.terminate();
			await first.manager.close();
			cleanupManagers.splice(cleanupManagers.indexOf(first.manager), 1);
			const second = await managerFixture(dir);
			const login = await postJson(second.base, "/api/auth/login", {
				username: "admin",
				password: "AdminStrongPassword!2026",
			});
			expect(login.response.status).toBe(200);
			const newCookie = cookieFrom(login.response);
			const persisted = await fetch(second.base + detailUrl, { headers: { cookie: newCookie } });
			expect(persisted.status).toBe(200);
			expect((await persisted.json()) as unknown).toMatchObject({
				job: { id: requestId, status: "completed" },
				output: { result_sha256: digest },
			});
			const persistedEvidence = await fetch(`${second.base}${detailUrl}/evidence`, { headers: { cookie: newCookie } });
			expect(Buffer.from(await persistedEvidence.arrayBuffer())).toEqual(output);
			await vi.waitFor(() => {
				const audit = second.manager.store.listAudit("manual-http-agent", { limit: 20 });
				expect(audit.some((event) => event.eventType === "agent_manual_output_exported")).toBe(true);
			});
		},
	);
});
