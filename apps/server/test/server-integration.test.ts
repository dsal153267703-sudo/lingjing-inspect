import { createHmac, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { request as httpsRequest, type IncomingHttpHeaders } from "node:https";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { WebSocket } from "ws";
import { hasGate } from "../src/auth.js";
import { parseServerConfig } from "../src/config.js";
import { calculateOfflineCode } from "../src/endpoint/exit-auth.js";
import { readPendingIm } from "../src/im/notify-app.js";
import { createManagerServer, type ManagerInstance } from "../src/server.js";

const repoRoot = resolve(fileURLToPath(new URL("../../../", import.meta.url)));
const gateToken = "testGateABC123";
const hello = {
	t: "hello",
	agentId: "fixture-agent",
	hostname: "fixture-host",
	osType: "linux",
	osDistro: "Fixture Linux",
	osArch: "amd64",
	ipAddrs: ["127.0.0.1"],
	agentVersion: "1.0.0",
	guardEnabled: true,
	bootId: "fixture-boot",
	pendingAudits: [],
} as const;

interface HttpReply {
	status: number;
	headers: IncomingHttpHeaders;
	body: unknown;
}
interface Fixture {
	dir: string;
	manager: ManagerInstance;
	origin: string;
	sockets: WebSocket[];
}
const fixtures: Fixture[] = [];

function removeFixtureDir(dir: string): void {
	if (!existsSync(dir)) return;
	const actual = realpathSync(dir);
	const relativePath = relative(realpathSync(repoRoot), actual);
	if (!relativePath || relativePath === ".." || relativePath.startsWith(`..${sep}`) || isAbsolute(relativePath))
		throw new Error("Refusing to remove an external test directory");
	rmSync(actual, { recursive: true, force: true });
}

async function fixture(): Promise<Fixture> {
	const dir = mkdtempSync(join(repoRoot, ".step3-http-ws-"));
	let manager: ManagerInstance | undefined;
	try {
		const config = parseServerConfig(["--gate-token", gateToken], { SENTINEL_DATA_DIR: dir });
		config.port = 0;
		config.host = "127.0.0.1";
		config.webuiDist = join(dir, "webui");
		mkdirSync(config.webuiDist);
		writeFileSync(
			join(config.webuiDist, "index.html"),
			'<!doctype html><title>SentinelInspect fixture</title><script src="/assets/admin.js"></script>',
		);
		writeFileSync(
			join(config.webuiDist, "fill.html"),
			'<!doctype html><title>Public fill fixture</title><script src="/assets/fill.js"></script>',
		);
		mkdirSync(join(config.webuiDist, "assets"));
		writeFileSync(join(config.webuiDist, "assets", "fill.js"), "export const fill = true;");
		writeFileSync(join(config.webuiDist, "assets", "admin.js"), "export const admin = true;");
		manager = createManagerServer(config);
		const { port } = await manager.listen();
		const value = { dir, manager, origin: `https://127.0.0.1:${port}`, sockets: [] };
		fixtures.push(value);
		return value;
	} catch (error) {
		try {
			await manager?.close();
		} finally {
			removeFixtureDir(dir);
		}
		throw error;
	}
}

async function request(
	f: Fixture,
	path: string,
	method = "GET",
	payload?: unknown,
	cookies?: string,
	token?: string,
): Promise<HttpReply> {
	const headers: Record<string, string> = {};
	if (cookies) headers.cookie = cookies;
	if (token) headers.authorization = `Bearer ${token}`;
	let body: string | undefined;
	if (payload !== undefined) {
		body = JSON.stringify(payload);
		headers["content-type"] = "application/json";
	}
	return new Promise((resolveReply, reject) => {
		const req = httpsRequest(new URL(path, f.origin), { method, headers, rejectUnauthorized: false }, (response) => {
			const chunks: Buffer[] = [];
			response.on("data", (chunk: Buffer) => chunks.push(chunk));
			response.on("end", () => {
				const raw = Buffer.concat(chunks).toString("utf8");
				let parsed: unknown = raw;
				if (response.headers["content-type"]?.includes("application/json")) parsed = JSON.parse(raw) as unknown;
				resolveReply({ status: response.statusCode ?? 0, headers: response.headers, body: parsed });
			});
		});
		req.on("error", reject);
		req.end(body);
	});
}

function cookie(reply: HttpReply): string {
	const header = reply.headers["set-cookie"]?.[0];
	if (!header) throw new Error("Expected Set-Cookie");
	return header.split(";")[0] ?? "";
}

async function admin(f: Fixture): Promise<string> {
	const entry = await request(f, `/${gateToken}`);
	expect(entry.status).toBe(302);
	const gate = cookie(entry);
	const setup = await request(
		f,
		"/api/auth/setup",
		"POST",
		{ username: "admin", password: "correct horse battery staple" },
		gate,
	);
	expect(setup.status).toBe(201);
	return `${gate}; ${cookie(setup)}`;
}

interface FrameFeed {
	socket: WebSocket;
	wait(predicate: (value: Record<string, unknown>) => boolean): Promise<Record<string, unknown>>;
}
async function connect(f: Fixture, path: string, headers: Record<string, string>): Promise<FrameFeed> {
	const socket = new WebSocket(`${f.origin.replace(/^https:/, "wss:")}${path}`, { headers, rejectUnauthorized: false });
	f.sockets.push(socket);
	const frames: Record<string, unknown>[] = [];
	socket.on("message", (raw) => {
		const parsed: unknown = JSON.parse(raw.toString());
		if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed))
			frames.push(parsed as Record<string, unknown>);
	});
	await new Promise<void>((done, reject) => {
		socket.once("open", () => done());
		socket.once("error", reject);
	});
	return {
		socket,
		async wait(predicate) {
			for (let tries = 0; tries < 150; tries++) {
				const index = frames.findIndex(predicate);
				if (index >= 0) return frames.splice(index, 1)[0] as Record<string, unknown>;
				await new Promise((done) => setTimeout(done, 10));
			}
			throw new Error("Timed out waiting for WebSocket frame");
		},
	};
}

async function enroll(
	f: Fixture,
	cookies: string,
): Promise<{ token: string; deviceSecret: string; guardSecret: string }> {
	const response = await request(
		f,
		"/api/agents/enroll",
		"POST",
		{
			agentId: hello.agentId,
			hostname: hello.hostname,
			osType: hello.osType,
			osDistro: hello.osDistro,
			osArch: hello.osArch,
			agentVersion: hello.agentVersion,
			label: "fixture-token",
		},
		cookies,
	);
	expect(response.status).toBe(201);
	const result = response.body as {
		token: string;
		deviceSecret: string;
		guardSecret: string;
		agent: Record<string, unknown>;
	};
	expect(result.token).toMatch(/^[A-Za-z0-9_-]{32,}$/);
	expect(Buffer.from(result.deviceSecret, "base64")).toHaveLength(32);
	expect(Buffer.from(result.guardSecret, "base64")).toHaveLength(32);
	expect(result.guardSecret).not.toBe(result.deviceSecret);
	expect(result.agent).not.toHaveProperty("deviceSecret");
	expect(result.agent).not.toHaveProperty("guardSecret");
	expect(f.manager.store.decryptDeviceSecret(hello.agentId)?.toString("base64")).toBe(result.deviceSecret);
	return result;
}

function signedAgentHello(agentId: string, deviceSecret: Buffer, bootId = hello.bootId): Record<string, unknown> {
	const ts = Date.now();
	const nonce = randomBytes(16).toString("hex");
	const sig = createHmac("sha256", deviceSecret)
		.update(`SENTINEL-HELLO-v1|${agentId}|${bootId}|${ts}|${nonce}`)
		.digest("hex");
	return { ...hello, agentId, bootId, authProof: { ts, nonce, sig } };
}

async function agent(f: Fixture, token: string, deviceSecretBase64: string): Promise<FrameFeed> {
	const ws = await connect(f, "/ws/agent", { authorization: `Bearer ${token}` });
	ws.socket.send(JSON.stringify(signedAgentHello(hello.agentId, Buffer.from(deviceSecretBase64, "base64"))));
	const welcome = await ws.wait((frame) => frame.t === "welcome");
	expect(welcome.agentId).toBe(hello.agentId);
	// Pre-enrolled Go agent already has the same 32-byte secret before its WAL and guard start.
	expect(welcome).not.toHaveProperty("deviceSecret");
	return ws;
}

afterEach(async () => {
	for (const item of fixtures.splice(0)) {
		try {
			for (const socket of item.sockets) socket.terminate();
			await item.manager.close();
		} finally {
			removeFixtureDir(item.dir);
		}
	}
});

describe("manager HTTP/WSS integration", () => {
	it("gates console routes but exempts Agent and fill ingress, while preserving administrator auth", async () => {
		const f = await fixture();
		expect((await request(f, "/api/agents")).status).toBe(404);
		expect((await request(f, "/api/agents/v1/downloads/linux-amd64")).status).toBe(401);
		const fill = await request(f, "/api/fill/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
		expect(fill.status).toBe(404);
		expect(fill.body).toEqual({ error: "Fill workflow is not installed yet" });
		const fillToken = "A".repeat(43);
		const fillPage = await request(f, `/fill/${fillToken}`);
		expect(fillPage.status).toBe(200);
		expect(fillPage.body).toContain("Public fill fixture");
		expect(fillPage.body).not.toContain("SentinelInspect fixture");
		expect((await request(f, "/fill/invalid")).status).toBe(404);
		expect((await request(f, "/assets/fill.js")).body).toContain("export const fill");
		expect((await request(f, "/assets/admin.js")).status).toBe(404);
		const gate = cookie(await request(f, `/${gateToken}`));
		expect(hasGate(gateToken, { cookie: gate })).toBe(true);
		const page = await request(f, "/", "GET", undefined, gate);
		expect(page.status).toBe(200);
		expect(page.body).toContain("SentinelInspect fixture");
		expect((await request(f, "/api/agents", "GET", undefined, gate)).status).toBe(401);
		const cookies = await admin(f);
		expect((await request(f, "/api/agents", "GET", undefined, cookies)).status).toBe(200);
		expect((await request(f, "/api/agents/enroll", "POST", {}, gate)).status).toBe(401);
	});

	it("returns 404 for an unknown Agent's exit routes without creating approval or audit state", async () => {
		const f = await fixture();
		const cookies = await admin(f);
		const missingAgentId = "missing-exit-agent";
		expect(f.manager.store.getAgent(missingAgentId)).toBeNull();
		expect(f.manager.store.listExitAuthorizations(missingAgentId)).toHaveLength(0);
		expect(f.manager.store.listAudit(missingAgentId)).toHaveLength(0);

		const approval = await request(
			f,
			`/api/agents/${missingAgentId}/exit-approve`,
			"POST",
			{ reason: "QA unknown Agent regression" },
			cookies,
		);
		expect(approval.status).toBe(404);
		expect(approval.body).toEqual({ error: "Agent is not registered" });
		const offline = await request(
			f,
			`/api/agents/${missingAgentId}/offline-code`,
			"POST",
			{ reason: "QA unknown Agent regression", challenge: "ABC123" },
			cookies,
		);
		expect(offline.status).toBe(404);
		expect(offline.body).toEqual({ error: "Agent is not registered" });
		expect(f.manager.store.listExitAuthorizations(missingAgentId)).toHaveLength(0);
		expect(f.manager.store.listAudit(missingAgentId)).toHaveLength(0);
	});

	it("binds pre-enrollment tokens to one Agent and denies shared Token-only creation", async () => {
		const f = await fixture();
		const cookies = await admin(f);
		const enrolled = await enroll(f, cookies);
		const enrolledAgent = f.manager.store.getAgent(hello.agentId);
		expect(enrolledAgent).not.toBeNull();
		expect(f.manager.store.getToken(enrolledAgent?.tokenId ?? "")?.boundAgentId).toBe(hello.agentId);

		const forgedId = "forged-second-agent";
		const forged = await connect(f, "/ws/agent", { authorization: `Bearer ${enrolled.token}` });
		const closed = new Promise<number>((resolve) => forged.socket.once("close", resolve));
		forged.socket.send(JSON.stringify({ ...hello, agentId: forgedId }));
		expect(await closed).toBe(1008);
		expect(f.manager.store.getAgent(forgedId)).toBeNull();
		expect(f.manager.store.countAgentsByToken(enrolledAgent?.tokenId ?? "")).toBe(1);

		const original = await agent(f, enrolled.token, enrolled.deviceSecret);
		expect(original.socket.readyState).toBe(WebSocket.OPEN);

		const shared = await request(f, "/api/agents/tokens", "POST", { label: "shared QA enrollment" }, cookies);
		expect(shared.status).toBe(201);
		const sharedToken = shared.body as { token: string; tokenView: { id: string; boundAgentId: string | null } };
		expect(sharedToken.tokenView.boundAgentId).toBeNull();
		const unknown = await connect(f, "/ws/agent", { authorization: `Bearer ${sharedToken.token}` });
		const unknownClosed = new Promise<number>((resolve) => unknown.socket.once("close", resolve));
		unknown.socket.send(JSON.stringify({ ...hello, agentId: "shared-agent-unknown" }));
		expect(await unknownClosed).toBe(1008);
		expect(f.manager.store.getAgent("shared-agent-unknown")).toBeNull();
		expect(f.manager.store.getToken(sharedToken.tokenView.id)?.lastUsedAt).toBeNull();
		for (const agentId of ["shared-agent-a", "shared-agent-b"]) {
			const deviceSecret = randomBytes(32);
			f.manager.store.createAgent({
				id: agentId,
				hostname: hello.hostname,
				displayName: hello.hostname,
				osType: hello.osType,
				osDistro: hello.osDistro,
				osArch: hello.osArch,
				agentVersion: hello.agentVersion,
				tokenId: sharedToken.tokenView.id,
				lastHeartbeatAt: 0,
				deviceSecret,
			});
			const peer = await connect(f, "/ws/agent", { authorization: `Bearer ${sharedToken.token}` });
			peer.socket.send(JSON.stringify(signedAgentHello(agentId, deviceSecret)));
			expect(await peer.wait((frame) => frame.t === "welcome")).toMatchObject({ agentId });
			expect(f.manager.store.getAgent(agentId)?.tokenId).toBe(sharedToken.tokenView.id);
			deviceSecret.fill(0);
		}
	});

	it("keeps token validation read-only until a successful hello and throttles usage writes", async () => {
		const f = await fixture();
		const cookies = await admin(f);
		const issued = await request(f, "/api/agents/tokens", "POST", { label: "usage tracking" }, cookies);
		expect(issued.status).toBe(201);
		const { token, tokenView } = issued.body as { token: string; tokenView: { id: string } };
		expect(f.manager.store.getToken(tokenView.id)?.lastUsedAt).toBeNull();

		await expect(connect(f, "/ws/agent", { authorization: "Bearer invalid-token" })).rejects.toThrow();
		expect(f.manager.store.getToken(tokenView.id)?.lastUsedAt).toBeNull();
		const incomplete = await connect(f, "/ws/agent", { authorization: `Bearer ${token}` });
		expect(f.manager.store.getToken(tokenView.id)?.lastUsedAt).toBeNull();
		const rejected = new Promise<number>((resolve) => incomplete.socket.once("close", resolve));
		incomplete.socket.send(JSON.stringify({ t: "hb", agentId: "not-enrolled" }));
		expect(await rejected).toBe(1008);
		expect(f.manager.store.getToken(tokenView.id)?.lastUsedAt).toBeNull();

		let firstUsedAt: number | null = null;
		for (const agentId of ["usage-agent-a", "usage-agent-b", "usage-agent-c"]) {
			const deviceSecret = randomBytes(32);
			f.manager.store.createAgent({
				id: agentId,
				hostname: hello.hostname,
				displayName: hello.hostname,
				osType: hello.osType,
				osDistro: hello.osDistro,
				osArch: hello.osArch,
				agentVersion: hello.agentVersion,
				tokenId: tokenView.id,
				lastHeartbeatAt: 0,
				deviceSecret,
			});
			const peer = await connect(f, "/ws/agent", { authorization: `Bearer ${token}` });
			peer.socket.send(JSON.stringify(signedAgentHello(agentId, deviceSecret)));
			expect(await peer.wait((frame) => frame.t === "welcome")).toMatchObject({ agentId });
			deviceSecret.fill(0);
			const usedAt = f.manager.store.getToken(tokenView.id)?.lastUsedAt;
			expect(usedAt).toEqual(expect.any(Number));
			if (firstUsedAt === null) firstUsedAt = usedAt ?? null;
			else expect(usedAt).toBe(firstUsedAt);
		}
	});

	it("touches an Agent token only after a valid signed legacy claim without trusting it as Guard evidence", async () => {
		const f = await fixture();
		const cookies = await admin(f);
		const enrolled = await enroll(f, cookies);
		const tokenId = f.manager.store.getAgent(hello.agentId)?.tokenId ?? "";
		expect(f.manager.store.getToken(tokenId)?.lastUsedAt).toBeNull();
		const occurredAt = Date.now();
		const detail = { exitCode: 137, signal: "SIGKILL" };
		const event = {
			agentId: hello.agentId,
			eventId: "token-touch-guard-event",
			eventType: "guard_detected_kill",
			occurredAt,
			detail,
			walSequence: 1,
			walPrevious: "",
			signature: createHmac("sha256", Buffer.from(enrolled.deviceSecret, "base64"))
				.update("SENTINEL-AUDIT-v1\n")
				.update(
					JSON.stringify({
						seq: 1,
						prev: "",
						agentId: hello.agentId,
						eventId: "token-touch-guard-event",
						eventType: "guard_detected_kill",
						occurredAt,
						detail,
					}),
				)
				.digest("hex"),
		};
		expect((await request(f, "/api/agents/v1/abnormal-exit", "POST", event, undefined, "invalid-token")).status).toBe(
			401,
		);
		expect(f.manager.store.getToken(tokenId)?.lastUsedAt).toBeNull();
		const tampered = { ...event, signature: `${event.signature[0] === "a" ? "b" : "a"}${event.signature.slice(1)}` };
		expect((await request(f, "/api/agents/v1/abnormal-exit", "POST", tampered, undefined, enrolled.token)).status).toBe(
			400,
		);
		expect(f.manager.store.getToken(tokenId)?.lastUsedAt).toBeNull();
		expect((await request(f, "/api/agents/v1/abnormal-exit", "POST", event, undefined, enrolled.token)).status).toBe(
			202,
		);
		expect(f.manager.store.getAudit(event.eventId)).toMatchObject({
			eventType: "legacy_guard_claim",
			severity: "info",
		});
		expect(f.manager.store.getAgent(hello.agentId)?.protectionState).toBe("protected");
		const firstUsedAt = f.manager.store.getToken(tokenId)?.lastUsedAt;
		expect(firstUsedAt).toEqual(expect.any(Number));
		expect((await request(f, "/api/agents/v1/abnormal-exit", "POST", event, undefined, enrolled.token)).status).toBe(
			202,
		);
		expect(f.manager.store.getToken(tokenId)?.lastUsedAt).toBe(firstUsedAt);
	});

	it("enrolls the Go agent, performs WSS approval/lockout, and calculates matching offline code", async () => {
		const f = await fixture();
		const cookies = await admin(f);
		const enrolled = await enroll(f, cookies);
		const endpoint = await agent(f, enrolled.token, enrolled.deviceSecret);
		const grant = await request(
			f,
			`/api/agents/${hello.agentId}/exit-approve`,
			"POST",
			{ reason: "maintenance" },
			cookies,
		);
		expect(grant.status).toBe(200);
		const issued = grant.body as { authorization: { id: string }; code: string; notice: Record<string, unknown> };
		expect(issued.code).toMatch(/^\d{8}$/);
		const notice = await endpoint.wait((frame) => frame.t === "exit_grant_notice");
		expect(Object.keys(notice).sort()).toEqual(["authId", "expiresAt", "t"]);
		expect(notice.authId).toBe(issued.authorization.id);
		const wrong = issued.code === "00000000" ? "11111111" : "00000000";
		for (let attempt = 1; attempt <= 5; attempt++) {
			endpoint.socket.send(
				JSON.stringify({
					t: "exit_verify",
					reqId: `wrong-${attempt}`,
					authId: notice.authId,
					code: wrong,
					mode: "online",
				}),
			);
			const denied = await endpoint.wait((frame) => frame.t === "exit_denied" && frame.reqId === `wrong-${attempt}`);
			expect(denied.reason).toMatch(/Invalid|locked/);
		}
		expect(f.manager.store.getExitAuthorization(issued.authorization.id)?.status).toBe("locked");
		expect(
			f.manager.store
				.listAudit(hello.agentId)
				.some((event) => event.eventType === "exit_code_wrong" && event.severity === "critical"),
		).toBe(true);
		const fresh = await request(
			f,
			`/api/agents/${hello.agentId}/exit-approve`,
			"POST",
			{ reason: "authorized exit" },
			cookies,
		);
		expect(fresh.status).toBe(200);
		const next = fresh.body as { authorization: { id: string }; code: string };
		await endpoint.wait((frame) => frame.t === "exit_grant_notice" && frame.authId === next.authorization.id);
		endpoint.socket.send(
			JSON.stringify({
				t: "exit_verify",
				reqId: "correct-1",
				authId: next.authorization.id,
				code: next.code,
				mode: "online",
			}),
		);
		const approved = await endpoint.wait((frame) => frame.t === "exit_approved" && frame.reqId === "correct-1");
		expect(approved.exitPermit).toMatchObject({ agentId: hello.agentId, authId: next.authorization.id });
		expect(f.manager.store.getAgent(hello.agentId)?.protectionState).toBe("protected");
		const permit = approved.exitPermit as { nonce: string };
		const guardKey = Buffer.from(enrolled.guardSecret, "base64");
		const guardToken = createHmac("sha256", guardKey).update("GUARD_HTTP_BEARER_V2").digest("hex");
		const heartbeatAt = Date.now();
		const heartbeatNonce = randomBytes(16).toString("hex");
		const guardHeartbeat = await request(
			f,
			"/api/agents/v1/guard-heartbeat",
			"POST",
			{
				agentId: hello.agentId,
				bootId: hello.bootId,
				nonce: heartbeatNonce,
				occurredAt: heartbeatAt,
				signature: createHmac("sha256", guardKey)
					.update(`GUARD_HEARTBEAT_V2|${hello.agentId}|${hello.bootId}|${heartbeatNonce}|${heartbeatAt}`)
					.digest("hex"),
			},
			undefined,
			guardToken,
		);
		expect(guardHeartbeat.status).toBe(202);
		const guardSessionNonce = (guardHeartbeat.body as { guardSessionNonce: string }).guardSessionNonce;
		expect(guardSessionNonce).toMatch(/^[a-f0-9]{32}$/);
		const confirmedAt = Date.now();
		const confirmationDetail = {
			authId: next.authorization.id,
			bootId: hello.bootId,
			guardSessionNonce,
			permitNonce: permit.nonce,
			source: "guard",
		};
		const confirmation = {
			agentId: hello.agentId,
			guardKeyVersion: 2,
			eventId: "guard-confirms-online-permit",
			eventType: "exit_authorized",
			occurredAt: confirmedAt,
			detail: confirmationDetail,
			walSequence: 1,
			walPrevious: "",
			signature: createHmac("sha256", guardKey)
				.update("SENTINEL-AUDIT-v1\n")
				.update(
					JSON.stringify({
						seq: 1,
						prev: "",
						agentId: hello.agentId,
						eventId: "guard-confirms-online-permit",
						eventType: "exit_authorized",
						occurredAt: confirmedAt,
						detail: confirmationDetail,
					}),
				)
				.digest("hex"),
		};
		const confirmationReply = await request(
			f,
			"/api/agents/v1/abnormal-exit",
			"POST",
			{
				agentId: hello.agentId,
				events: [confirmation],
			},
			undefined,
			guardToken,
		);
		expect(confirmationReply.status, JSON.stringify(confirmationReply.body)).toBe(202);
		expect(f.manager.store.getAgent(hello.agentId)?.protectionState).toBe("exit_authorized");
		const offline = await request(
			f,
			`/api/agents/${hello.agentId}/offline-code`,
			"POST",
			{ reason: "emergency", challenge: "ABC123" },
			cookies,
		);
		expect(offline.status).toBe(200);
		const code = offline.body as { code: string; window: number };
		expect(code.code).toBe(calculateOfflineCode(guardKey, hello.agentId, "ABC123", code.window));
		guardKey.fill(0);
	}, 20_000);

	it("accepts Guard-v2-only kill evidence without a gate cookie and broadcasts the immutable critical audit", async () => {
		const f = await fixture();
		const cookies = await admin(f);
		const enrolled = await enroll(f, cookies);
		const consoleWs = await connect(f, "/ws/console", { cookie: cookies });
		await consoleWs.wait((frame) => frame.t === "welcome");
		const endpoint = await agent(f, enrolled.token, enrolled.deviceSecret);
		const guardSessionNonce = f.manager.store.getGuardSessionNonce(hello.agentId);
		expect(guardSessionNonce).toMatch(/^[a-f0-9]{32}$/);
		const detail = {
			bootId: hello.bootId,
			exitCode: 137,
			guardSessionNonce,
			signal: "SIGKILL",
			source: "guard",
		};
		const occurredAt = Date.now();
		const guardKey = Buffer.from(enrolled.guardSecret, "base64");
		const guardToken = createHmac("sha256", guardKey).update("GUARD_HTTP_BEARER_V2").digest("hex");
		const event = {
			agentId: hello.agentId,
			guardKeyVersion: 2,
			eventId: "guard-event-1",
			eventType: "guard_detected_kill",
			occurredAt,
			detail,
			walSequence: 1,
			walPrevious: "",
			signature: createHmac("sha256", guardKey)
				.update("SENTINEL-AUDIT-v1\n")
				.update(
					JSON.stringify({
						seq: 1,
						prev: "",
						agentId: hello.agentId,
						eventId: "guard-event-1",
						eventType: "guard_detected_kill",
						occurredAt,
						detail,
					}),
				)
				.digest("hex"),
		};
		const tampered = { ...event, signature: `${event.signature[0] === "a" ? "b" : "a"}${event.signature.slice(1)}` };
		expect((await request(f, "/api/agents/v1/abnormal-exit", "POST", tampered, undefined, guardToken)).status).toBe(
			400,
		);
		expect(f.manager.store.getAudit(event.eventId)).toBeNull();
		expect((await request(f, "/api/agents/v1/abnormal-exit", "POST", event, undefined, enrolled.token)).status).toBe(
			401,
		);
		const response = await request(f, "/api/agents/v1/abnormal-exit", "POST", event, undefined, guardToken);
		expect(response.status).toBe(202);
		const alert = await consoleWs.wait(
			(frame) =>
				frame.t === "agent_alert" &&
				typeof frame.event === "object" &&
				frame.event !== null &&
				"eventType" in frame.event &&
				frame.event.eventType === "guard_detected_kill",
		);
		expect(alert.event).toMatchObject({ id: event.eventId, severity: "critical" });
		expect(f.manager.store.getAgent(hello.agentId)?.protectionState).toBe("abnormal_offline");
		expect(
			(
				await request(
					f,
					"/api/agents/v1/abnormal-exit",
					"POST",
					event,
					undefined,
					"invalid-token-value-12345678901234567890",
				)
			).status,
		).toBe(401);
		const replay = await request(f, "/api/agents/v1/abnormal-exit", "POST", event, undefined, guardToken);
		expect(replay.status).toBe(202);
		expect(f.manager.store.listAudit(hello.agentId).filter((record) => record.id === event.eventId)).toHaveLength(1);
		expect(existsSync(join(f.dir, "im-pending.jsonl"))).toBe(true);
		expect(readFileSync(join(f.dir, "im-pending.jsonl"), "utf8")).not.toContain("guard_detected_kill");
		expect(readPendingIm(f.dir).some((entry) => entry.message.title.includes("guard_detected_kill"))).toBe(true);
		guardKey.fill(0);
		endpoint.socket.close();
	});
});
