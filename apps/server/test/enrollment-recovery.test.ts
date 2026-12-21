import { createHmac, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { WebSocket } from "ws";
import type { ServerConfig } from "../src/config.js";
import { openDatabase } from "../src/db.js";
import { createManagerServer } from "../src/server.js";

const repoRoot = resolve(fileURLToPath(new URL("../../../", import.meta.url)));
const testRoot = join(repoRoot, ".tmp", "enrollment-recovery-tests");

async function fixture() {
	mkdirSync(testRoot, { recursive: true });
	const dataDir = mkdtempSync(join(testRoot, "run-"));
	const db = openDatabase(":memory:");
	const config: ServerConfig = {
		port: 0,
		gatewayPort: null,
		host: "127.0.0.1",
		offline: true,
		tls: false,
		gateToken: null,
		check: false,
		dataDir,
		webuiDist: join(dataDir, "webui"),
		downloadsDir: join(dataDir, "downloads"),
	};
	const manager = createManagerServer(config, { database: db, masterKey: randomBytes(32), notify: () => undefined });
	try {
		const { port } = await manager.listen();
		return {
			manager,
			db,
			origin: `http://127.0.0.1:${port}`,
			async close() {
				await manager.close();
				db.close();
				const actual = realpathSync(dataDir);
				const root = realpathSync(repoRoot).replace(/[\\/]+$/, "");
				if (!actual.startsWith(`${root}${sep}`)) throw new Error("Unsafe test cleanup path");
				rmSync(actual, { recursive: true, force: true });
			},
		};
	} catch (error) {
		await manager.close();
		db.close();
		throw error;
	}
}

function post(origin: string, path: string, body: object, cookie?: string): Promise<Response> {
	return fetch(`${origin}${path}`, {
		method: "POST",
		headers: { "content-type": "application/json", ...(cookie ? { cookie } : {}) },
		body: JSON.stringify(body),
	});
}

function sessionCookie(response: Response): string {
	return response.headers.get("set-cookie")?.split(";")[0] ?? "";
}

async function setup(origin: string): Promise<string> {
	const response = await post(origin, "/api/auth/setup", {
		username: "recovery-admin",
		password: "RecoveryAdminPassword!2026",
	});
	expect(response.status).toBe(201);
	const cookie = sessionCookie(response);
	expect(cookie).not.toBe("");
	return cookie;
}

const identity = {
	agentId: "recovery-agent-1",
	hostname: "fixture-host",
	osType: "linux",
	osDistro: "Fixture Linux",
	osArch: "amd64",
	agentVersion: "1.0.0",
	label: "single-device initial enrollment",
} as const;

async function rejectedWebSocket(origin: string, token: string): Promise<number> {
	return new Promise<number>((resolveStatus, rejectStatus) => {
		const socket = new WebSocket(`${origin.replace(/^http/, "ws")}/ws/agent`, {
			headers: { authorization: `Bearer ${token}` },
		});
		socket.once("unexpected-response", (_request, response) => {
			resolveStatus(response.statusCode ?? 0);
			socket.terminate();
		});
		socket.once("open", () => {
			socket.terminate();
			rejectStatus(new Error("Revoked token unexpectedly opened WebSocket"));
		});
		socket.on("error", () => undefined);
	});
}

async function rejectedOldDeviceKey(origin: string, token: string, deviceSecret: string): Promise<number> {
	const socket = new WebSocket(`${origin.replace(/^http/, "ws")}/ws/agent`, {
		headers: { authorization: `Bearer ${token}` },
	});
	await new Promise<void>((resolveOpen, rejectOpen) => {
		socket.once("open", resolveOpen);
		socket.once("error", rejectOpen);
	});
	const ts = Date.now();
	const nonce = randomBytes(16).toString("hex");
	const bootId = "rejected-old-key-boot";
	const sig = createHmac("sha256", Buffer.from(deviceSecret, "base64"))
		.update(`SENTINEL-HELLO-v2|${identity.agentId}|${bootId}|${ts}|${nonce}|0|`)
		.digest("hex");
	return new Promise<number>((resolveClose, rejectClose) => {
		const timer = setTimeout(() => {
			socket.terminate();
			rejectClose(new Error("Old device key was not rejected in time"));
		}, 2_000);
		socket.once("close", (code) => {
			clearTimeout(timer);
			resolveClose(code);
		});
		socket.once("error", (error) => {
			clearTimeout(timer);
			rejectClose(error);
		});
		socket.send(
			JSON.stringify({
				t: "hello",
				agentId: identity.agentId,
				hostname: identity.hostname,
				osType: identity.osType,
				osDistro: identity.osDistro,
				osArch: identity.osArch,
				ipAddrs: [],
				agentVersion: identity.agentVersion,
				guardEnabled: true,
				bootId,
				pendingAudits: [],
				syncVersion: 2,
				walTip: { sequence: 0, signature: "" },
				authProof: { ts, nonce, sig },
			}),
		);
	});
}

describe("initial enrollment recovery", () => {
	it("atomically rotates never-used credentials after a lost response without deleting the Agent or asset", async () => {
		const f = await fixture();
		let socket: WebSocket | undefined;
		try {
			const adminCookie = await setup(f.origin);
			const createdSystem = await post(
				f.origin,
				"/api/inventory/systems",
				{ code: "RECOVERY-SYSTEM", name: "Recovery fixture" },
				adminCookie,
			);
			expect(createdSystem.status).toBe(201);
			const systemId = ((await createdSystem.json()) as { id: string }).id;
			const enrolled = await post(f.origin, "/api/agents/enroll", { ...identity, systemId }, adminCookie);
			expect(enrolled.status).toBe(201);
			// Model a client that received HTTP headers but lost the one-time credential body.
			await enrolled.body?.cancel();
			const tokensResponse = await fetch(`${f.origin}/api/agents/tokens`, { headers: { cookie: adminCookie } });
			expect(tokensResponse.status).toBe(200);
			const initialTokenId = ((await tokensResponse.json()) as { tokens: Array<{ id: string }> }).tokens[0]?.id;
			expect(initialTokenId).toBeTruthy();
			const createdUser = await post(
				f.origin,
				"/api/users",
				{
					username: "recovery-operator",
					password: "RecoveryOperatorPassword!2026",
					role: "user",
					permissions: ["agents:manage", "agents:read"],
					assignedSystemIds: [systemId],
				},
				adminCookie,
			);
			expect(createdUser.status).toBe(201);
			const login = await post(f.origin, "/api/auth/login", {
				username: "recovery-operator",
				password: "RecoveryOperatorPassword!2026",
			});
			expect(login.status).toBe(200);
			const recoverPath = `/api/agents/${identity.agentId}/recover-initial-enrollment`;
			const recoveryRequest = { expectedTokenId: initialTokenId, reason: "Enrollment body lost in fixture" };
			expect((await post(f.origin, recoverPath, recoveryRequest, sessionCookie(login))).status).toBe(403);
			expect(
				(await post(f.origin, recoverPath, { ...recoveryRequest, expectedTokenId: "wrong-token" }, adminCookie)).status,
			).toBe(409);
			const firstResponse = await post(f.origin, recoverPath, recoveryRequest, adminCookie);
			expect(firstResponse.status).toBe(201);
			const first = (await firstResponse.json()) as {
				agent: { id: string };
				tokenView: { id: string; boundAgentId: string; revoked: boolean };
				token: string;
				deviceSecret: string;
				guardSecret: string;
			};
			expect(first.agent.id).toBe(identity.agentId);
			expect(first.tokenView.boundAgentId).toBe(identity.agentId);
			expect(first.tokenView.revoked).toBe(false);
			expect(Buffer.from(first.deviceSecret, "base64")).toHaveLength(32);
			expect(Buffer.from(first.guardSecret, "base64")).toHaveLength(32);
			expect(f.manager.store.getToken(initialTokenId)?.revoked).toBe(true);
			expect(f.db.prepare("SELECT count(*) AS n FROM system_assets WHERE agent_id=?").get(identity.agentId)).toEqual({
				n: 1,
			});
			const firstAudit = f.manager.store.listAudit(identity.agentId);
			expect(firstAudit).toHaveLength(1);
			expect(firstAudit[0]?.eventType).toBe("initial_enrollment_replaced");
			expect(firstAudit[0]?.detailJson).not.toContain(first.token);
			expect(firstAudit[0]?.detailJson).not.toContain(first.deviceSecret);
			expect(firstAudit[0]?.detailJson).not.toContain(first.guardSecret);
			// A second lost response is safe to retry only against the current, unused token id.
			const repeated = await post(
				f.origin,
				recoverPath,
				{ expectedTokenId: first.tokenView.id, reason: "Second response lost" },
				adminCookie,
			);
			expect(repeated.status).toBe(201);
			const second = (await repeated.json()) as typeof first;
			expect((await post(f.origin, recoverPath, recoveryRequest, adminCookie)).status).toBe(409);
			expect(await rejectedWebSocket(f.origin, first.token)).toBe(401);
			expect(await rejectedOldDeviceKey(f.origin, second.token, first.deviceSecret)).toBe(1008);
			const ts = Date.now();
			const nonce = randomBytes(16).toString("hex");
			const bootId = "recovered-first-boot";
			const sig = createHmac("sha256", Buffer.from(second.deviceSecret, "base64"))
				.update(`SENTINEL-HELLO-v2|${identity.agentId}|${bootId}|${ts}|${nonce}|0|`)
				.digest("hex");
			socket = new WebSocket(`${f.origin.replace(/^http/, "ws")}/ws/agent`, {
				headers: { authorization: `Bearer ${second.token}` },
			});
			await new Promise<void>((resolveOpen, rejectOpen) => {
				socket?.once("open", resolveOpen);
				socket?.once("error", rejectOpen);
			});
			const frames: Array<Record<string, unknown>> = [];
			socket.on("message", (chunk) => frames.push(JSON.parse(chunk.toString()) as Record<string, unknown>));
			socket.send(
				JSON.stringify({
					t: "hello",
					agentId: identity.agentId,
					hostname: identity.hostname,
					osType: identity.osType,
					osDistro: identity.osDistro,
					osArch: identity.osArch,
					ipAddrs: [],
					agentVersion: identity.agentVersion,
					guardEnabled: true,
					bootId,
					pendingAudits: [],
					syncVersion: 2,
					walTip: { sequence: 0, signature: "" },
					authProof: { ts, nonce, sig },
				}),
			);
			for (let attempt = 0; attempt < 100 && !frames.some((frame) => frame.t === "welcome"); attempt += 1) {
				await new Promise((done) => setTimeout(done, 10));
			}
			expect(frames.some((frame) => frame.t === "audit_ack")).toBe(true);
			const welcome = frames.find((frame) => frame.t === "welcome");
			expect(welcome).toBeTruthy();
			expect(welcome).not.toHaveProperty("deviceSecret");
			const heartbeat = {
				agentId: identity.agentId,
				bootId,
				nonce: randomBytes(16).toString("hex"),
				occurredAt: Date.now(),
			};
			const heartbeatFor = async (guardKey: string) => {
				const key = Buffer.from(guardKey, "base64");
				const bearer = createHmac("sha256", key).update("GUARD_HTTP_BEARER_V2").digest("hex");
				const signature = createHmac("sha256", key)
					.update(`GUARD_HEARTBEAT_V2|${identity.agentId}|${bootId}|${heartbeat.nonce}|${heartbeat.occurredAt}`)
					.digest("hex");
				return fetch(`${f.origin}/api/agents/v1/guard-heartbeat`, {
					method: "POST",
					headers: { authorization: `Bearer ${bearer}`, "content-type": "application/json" },
					body: JSON.stringify({ ...heartbeat, signature }),
				});
			};
			expect((await heartbeatFor(first.guardSecret)).status).toBe(401);
			expect((await heartbeatFor(second.guardSecret)).status).toBe(202);
			expect(
				(
					await post(
						f.origin,
						recoverPath,
						{ expectedTokenId: second.tokenView.id, reason: "Unsafe live reset" },
						adminCookie,
					)
				).status,
			).toBe(409);
			expect(f.db.prepare("PRAGMA foreign_key_check").all()).toHaveLength(0);
			expect((f.db.prepare("PRAGMA integrity_check").get() as { integrity_check: string }).integrity_check).toBe("ok");
		} finally {
			socket?.terminate();
			await f.close();
		}
	});

	it("rolls back token, Agent and asset together when asset insertion fails", async () => {
		const f = await fixture();
		try {
			const adminCookie = await setup(f.origin);
			const systemResponse = await post(
				f.origin,
				"/api/inventory/systems",
				{ code: "ROLLBACK-SYSTEM", name: "Rollback fixture" },
				adminCookie,
			);
			const systemId = ((await systemResponse.json()) as { id: string }).id;
			f.db.exec(
				"CREATE TRIGGER qa_reject_asset BEFORE INSERT ON system_assets BEGIN SELECT RAISE(ABORT, 'qa asset failure'); END;",
			);
			const failed = await post(f.origin, "/api/agents/enroll", { ...identity, systemId }, adminCookie);
			expect(failed.status).toBe(500);
			expect(f.manager.store.getAgent(identity.agentId)).toBeNull();
			expect(f.manager.store.listTokens()).toHaveLength(0);
			expect(f.db.prepare("SELECT count(*) AS n FROM system_assets").get()).toEqual({ n: 0 });
			f.db.exec("DROP TRIGGER qa_reject_asset");
			const retried = await post(f.origin, "/api/agents/enroll", { ...identity, systemId }, adminCookie);
			expect(retried.status).toBe(201);
			expect(f.db.prepare("PRAGMA foreign_key_check").all()).toHaveLength(0);
		} finally {
			await f.close();
		}
	});

	it("rejects initial reset for a shared token or existing immutable Guard evidence", async () => {
		const f = await fixture();
		try {
			const adminCookie = await setup(f.origin);
			const shared = f.manager.store.createToken({
				label: "shared fixture",
				plainToken: randomBytes(32).toString("base64url"),
			});
			f.manager.store.createAgent({
				id: "shared-agent",
				hostname: "shared-host",
				displayName: "shared-host",
				osType: "linux",
				osDistro: "Fixture Linux",
				osArch: "amd64",
				agentVersion: "1.0.0",
				tokenId: shared.id,
				lastHeartbeatAt: 0,
				deviceSecret: randomBytes(32),
			});
			const sharedReply = await post(
				f.origin,
				"/api/agents/shared-agent/recover-initial-enrollment",
				{ expectedTokenId: shared.id, reason: "Shared token must not rotate" },
				adminCookie,
			);
			expect(sharedReply.status).toBe(409);
			const enrolled = await post(f.origin, "/api/agents/enroll", identity, adminCookie);
			expect(enrolled.status).toBe(201);
			const oldTokenId = f.manager.store.getAgent(identity.agentId)?.tokenId ?? "";
			f.manager.store.appendAudit({
				agentId: identity.agentId,
				hostname: identity.hostname,
				eventType: "guard_detected_kill",
				severity: "critical",
				detailJson: '{"source":"guard","fixture":true}',
				occurredAt: Date.now(),
			});
			const blocked = await post(
				f.origin,
				`/api/agents/${identity.agentId}/recover-initial-enrollment`,
				{ expectedTokenId: oldTokenId, reason: "Immutable Guard evidence exists" },
				adminCookie,
			);
			expect(blocked.status).toBe(409);
			expect(f.manager.store.getToken(oldTokenId)?.revoked).toBe(false);
			expect(f.manager.store.listAudit(identity.agentId)).toHaveLength(1);
		} finally {
			await f.close();
		}
	});
});
