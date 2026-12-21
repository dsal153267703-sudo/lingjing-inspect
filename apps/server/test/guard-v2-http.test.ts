import { createHmac, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { WebSocket } from "ws";
import type { ServerConfig } from "../src/config.js";
import { createManagerServer } from "../src/server.js";

const repoRoot = resolve(fileURLToPath(new URL("../../../", import.meta.url)));
const testRoot = join(repoRoot, ".tmp", "guard-v2-http-tests");

async function fixture() {
	mkdirSync(testRoot, { recursive: true });
	const dataDir = mkdtempSync(join(testRoot, "run-"));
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
	const manager = createManagerServer(config, { notify: () => undefined });
	try {
		const { port } = await manager.listen();
		return {
			manager,
			origin: `http://127.0.0.1:${port}`,
			async close() {
				await manager.close();
				const actual = realpathSync(dataDir);
				const root = realpathSync(repoRoot).replace(/[\\/]+$/, "");
				if (!actual.startsWith(`${root}${sep}`)) throw new Error("Unsafe test cleanup path");
				rmSync(actual, { recursive: true, force: true });
			},
		};
	} catch (error) {
		await manager.close();
		throw error;
	}
}

async function post(origin: string, path: string, body: object, bearer?: string, cookie?: string) {
	return fetch(`${origin}${path}`, {
		method: "POST",
		headers: {
			"content-type": "application/json",
			...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
			...(cookie ? { cookie } : {}),
		},
		body: JSON.stringify(body),
	});
}

function cookie(response: Response): string {
	return response.headers.get("set-cookie")?.split(";")[0] ?? "";
}

function signature(
	secret: Buffer,
	event: {
		agentId: string;
		eventId: string;
		eventType: string;
		occurredAt: number;
		detail: object;
		walSequence: number;
		walPrevious: string;
	},
): string {
	const detail = Object.fromEntries(Object.entries(event.detail).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
	const signed = JSON.stringify({
		seq: event.walSequence,
		prev: event.walPrevious,
		agentId: event.agentId,
		eventId: event.eventId,
		eventType: event.eventType,
		occurredAt: event.occurredAt,
		detail,
	}).replace(/[<>&\u2028\u2029]/g, (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`);
	return createHmac("sha256", secret).update("SENTINEL-AUDIT-v1\n").update(signed).digest("hex");
}

describe("Guard v2 HTTP identity and independent reporting budget", () => {
	it("does not treat a prior same-boot Guard heartbeat as verified after a new Agent hello", async () => {
		const f = await fixture();
		const agentId = "same-boot-guard-proof";
		const bootId = "same-boot-session";
		const agentToken = randomBytes(32).toString("base64url");
		const deviceSecret = randomBytes(32);
		const guardSecret = randomBytes(32);
		let agentSocket: WebSocket | undefined;
		try {
			const setup = await post(f.origin, "/api/auth/setup", {
				username: "same_boot_admin",
				password: "SameBootAdminPassword!2026",
			});
			expect(setup.status).toBe(201);
			const adminCookie = cookie(setup);
			const issued = f.manager.store.createToken({ label: "same boot guard fixture", plainToken: agentToken });
			f.manager.store.createAgent({
				id: agentId,
				hostname: "same-boot-host",
				displayName: "same-boot-host",
				osType: "linux",
				osDistro: "Kylin V10",
				osArch: "amd64",
				agentVersion: "1.0.0",
				tokenId: issued.id,
				deviceSecret,
				guardSecret,
			});
			f.manager.store.updateAgent(agentId, { lastBootId: bootId, online: true, protectionState: "protected" });
			f.manager.store.rotateGuardSessionNonce(agentId);
			const guardBearer = createHmac("sha256", guardSecret).update("GUARD_HTTP_BEARER_V2").digest("hex");
			let lastOccurredAt = 0;
			const sendHeartbeat = async (): Promise<void> => {
				lastOccurredAt = Math.max(Date.now(), lastOccurredAt + 1);
				const heartbeat = {
					agentId,
					bootId,
					nonce: randomBytes(16).toString("hex"),
					occurredAt: lastOccurredAt,
					signature: "",
				};
				heartbeat.signature = createHmac("sha256", guardSecret)
					.update(`GUARD_HEARTBEAT_V2|${agentId}|${bootId}|${heartbeat.nonce}|${heartbeat.occurredAt}`)
					.digest("hex");
				const accepted = await post(f.origin, "/api/agents/v1/guard-heartbeat", heartbeat, guardBearer);
				expect(accepted.status, await accepted.text()).toBe(202);
			};
			const readGuardVerified = async (): Promise<boolean> => {
				const reply = await fetch(`${f.origin}/api/agents/${agentId}`, { headers: { cookie: adminCookie } });
				expect(reply.status).toBe(200);
				return ((await reply.json()) as { agent: { guardVerified: boolean } }).agent.guardVerified;
			};
			await sendHeartbeat();
			expect(await readGuardVerified()).toBe(true);
			agentSocket = new WebSocket(`${f.origin.replace(/^http/, "ws")}/ws/agent`, {
				headers: { Authorization: `Bearer ${agentToken}` },
			});
			await new Promise<void>((resolveOpen, rejectOpen) => {
				agentSocket?.once("open", resolveOpen);
				agentSocket?.once("error", rejectOpen);
			});
			const messages: string[] = [];
			agentSocket.on("message", (chunk) => messages.push(chunk.toString()));
			const ts = Date.now();
			const nonce = randomBytes(16).toString("hex");
			const sig = createHmac("sha256", deviceSecret)
				.update(`SENTINEL-HELLO-v2|${agentId}|${bootId}|${ts}|${nonce}|0|`)
				.digest("hex");
			agentSocket.send(
				JSON.stringify({
					t: "hello",
					agentId,
					hostname: "same-boot-host",
					osType: "linux",
					osDistro: "Kylin V10",
					osArch: "amd64",
					ipAddrs: [],
					agentVersion: "1.0.0",
					guardEnabled: true,
					bootId,
					pendingAudits: [],
					syncVersion: 2,
					walTip: { sequence: 0, signature: "" },
					authProof: { ts, nonce, sig },
				}),
			);
			for (let attempt = 0; attempt < 100 && !messages.some((value) => value.includes('"t":"welcome"')); attempt += 1) {
				await new Promise((done) => setTimeout(done, 10));
			}
			expect(messages.some((value) => value.includes('"t":"welcome"'))).toBe(true);
			expect(await readGuardVerified()).toBe(false);
			await new Promise((done) => setTimeout(done, 5));
			await sendHeartbeat();
			expect(await readGuardVerified()).toBe(true);
		} finally {
			agentSocket?.terminate();
			deviceSecret.fill(0);
			guardSecret.fill(0);
			await f.close();
		}
	});
	it("keeps the Guard session nonce in immutable evidence but redacts every console presentation", async () => {
		const f = await fixture();
		const agentId = "guard-redaction-node";
		const agentToken = randomBytes(32).toString("base64url");
		const deviceSecret = randomBytes(32);
		const guardSecret = randomBytes(32);
		let consoleSocket: WebSocket | undefined;
		try {
			const setup = await post(f.origin, "/api/auth/setup", {
				username: "redaction_admin",
				password: "RedactionAdminPassword!2026",
			});
			expect(setup.status).toBe(201);
			const adminCookie = cookie(setup);
			const issued = f.manager.store.createToken({ label: "redaction fixture", plainToken: agentToken });
			f.manager.store.createAgent({
				id: agentId,
				hostname: "redaction-host",
				displayName: "redaction-host",
				osType: "linux",
				osDistro: "Kylin V10",
				osArch: "amd64",
				agentVersion: "1.0.0",
				tokenId: issued.id,
				deviceSecret,
				guardSecret,
			});
			f.manager.store.updateAgent(agentId, { lastBootId: "redaction-boot", online: true });
			const guardSessionNonce = f.manager.store.rotateGuardSessionNonce(agentId);
			const stored = f.manager.store.appendAudit({
				id: "redaction-stored-audit",
				agentId,
				hostname: "redaction-host",
				eventType: "guard_detected_kill",
				severity: "critical",
				occurredAt: Date.now(),
				detailJson: JSON.stringify({ source: "guard", guardSessionNonce, marker: "preserve-evidence" }),
			});
			expect(stored.detailJson).toContain(guardSessionNonce);
			const paths = [
				`/api/agents/${agentId}`,
				`/api/agents/audits?agentId=${agentId}`,
				`/api/agents/audits/export?agentId=${agentId}`,
				"/api/dashboard/summary",
			];
			for (const path of paths) {
				const response = await fetch(`${f.origin}${path}`, { headers: { cookie: adminCookie } });
				expect(response.status, path).toBe(200);
				expect(await response.text(), path).not.toContain(guardSessionNonce);
			}
			consoleSocket = new WebSocket(`${f.origin.replace(/^http/, "ws")}/ws/console`, {
				headers: { cookie: adminCookie },
			});
			await new Promise<void>((resolveOpen, rejectOpen) => {
				consoleSocket?.once("open", resolveOpen);
				consoleSocket?.once("error", rejectOpen);
			});
			const alert = new Promise<string>((resolveAlert, rejectAlert) => {
				const timeout = setTimeout(() => rejectAlert(new Error("Guard alert WS timeout")), 3000);
				consoleSocket?.on("message", (chunk) => {
					const text = chunk.toString();
					try {
						const frame: unknown = JSON.parse(text);
						if (frame && typeof frame === "object" && "t" in frame && frame.t === "agent_alert") {
							clearTimeout(timeout);
							resolveAlert(text);
						}
					} catch {
						// Ignore unrelated non-JSON frames.
					}
				});
			});
			const event = {
				agentId,
				guardKeyVersion: 2,
				eventId: "redaction-signed-guard-event",
				eventType: "guard_detected_kill",
				occurredAt: Date.now(),
				detail: { source: "guard", guardSessionNonce, signalOrAction: "SIGKILL" },
				walSequence: 1,
				walPrevious: "",
			};
			const guardBearer = createHmac("sha256", guardSecret).update("GUARD_HTTP_BEARER_V2").digest("hex");
			const sent = await post(
				f.origin,
				"/api/agents/v1/abnormal-exit",
				{ ...event, signature: signature(guardSecret, event) },
				guardBearer,
			);
			expect(sent.status, await sent.text()).toBe(202);
			expect(await alert).not.toContain(guardSessionNonce);
			expect(f.manager.store.getAudit(event.eventId)?.detailJson).toContain(guardSessionNonce);
		} finally {
			consoleSocket?.terminate();
			deviceSecret.fill(0);
			guardSecret.fill(0);
			await f.close();
		}
	});
	it("rejects Agent bearer for heartbeat and kill; accepted Guard heartbeat and kill survive legacy-token flood", async () => {
		const f = await fixture();
		const agentId = "v2-boundary-node";
		const agentToken = randomBytes(32).toString("base64url");
		const deviceSecret = randomBytes(32);
		const guardSecret = randomBytes(32);
		try {
			const issued = f.manager.store.createToken({ label: "fixture", plainToken: agentToken });
			f.manager.store.createAgent({
				id: agentId,
				hostname: "v2-boundary-host",
				displayName: "v2-boundary-host",
				osType: "linux",
				osDistro: "Kylin V10",
				osArch: "amd64",
				agentVersion: "1.0.0",
				tokenId: issued.id,
				deviceSecret,
				guardSecret,
			});
			f.manager.store.updateAgent(agentId, {
				lastBootId: "boot-boundary-1",
				online: true,
				protectionState: "protected",
			});
			// The gateway normally rotates this on a verified hello. This HTTP-only
			// fixture establishes that same prerequisite without a second WS flow.
			const guardSessionNonce = f.manager.store.rotateGuardSessionNonce(agentId);
			expect(guardSessionNonce).toMatch(/^[a-f0-9]{32}$/);
			const guardBearer = createHmac("sha256", guardSecret).update("GUARD_HTTP_BEARER_V2").digest("hex");
			const heartbeat = {
				agentId,
				bootId: "boot-boundary-1",
				nonce: randomBytes(16).toString("hex"),
				occurredAt: Date.now(),
				signature: "",
			};
			heartbeat.signature = createHmac("sha256", guardSecret)
				.update(`GUARD_HEARTBEAT_V2|${agentId}|${heartbeat.bootId}|${heartbeat.nonce}|${heartbeat.occurredAt}`)
				.digest("hex");
			expect((await post(f.origin, "/api/agents/v1/guard-heartbeat", heartbeat, agentToken)).status).toBe(401);
			const acceptedHeartbeat = await post(f.origin, "/api/agents/v1/guard-heartbeat", heartbeat, guardBearer);
			expect(acceptedHeartbeat.status).toBe(202);
			expect((await acceptedHeartbeat.json()).guardSessionNonce).toBe(guardSessionNonce);
			expect(
				(await post(f.origin, "/api/agents/v1/guard-heartbeat", heartbeat, guardBearer)).status,
			).toBeGreaterThanOrEqual(400);

			const event = {
				agentId,
				guardKeyVersion: 2,
				eventId: "v2-kill-boundary-1",
				eventType: "guard_detected_kill",
				occurredAt: Date.now(),
				detail: { source: "guard", signalOrAction: "SIGKILL" },
				walSequence: 1,
				walPrevious: "",
			};
			const signedEvent = { ...event, signature: signature(guardSecret, event) };
			expect((await post(f.origin, "/api/agents/v1/abnormal-exit", signedEvent, agentToken)).status).toBe(401);
			const legacyEvent = {
				agentId,
				eventId: "legacy-flood-fixture",
				eventType: "abnormal_exit_attempt",
				occurredAt: Date.now(),
				detail: { source: "agent" },
				walSequence: 1,
				walPrevious: "",
			};
			const bogusLegacyEvent = { ...legacyEvent, signature: signature(deviceSecret, legacyEvent) };
			for (let i = 0; i < 30; i += 1) {
				expect(
					(await post(f.origin, "/api/agents/v1/abnormal-exit", bogusLegacyEvent, "wrong-agent-token")).status,
				).toBe(401);
			}
			const accepted = await post(f.origin, "/api/agents/v1/abnormal-exit", signedEvent, guardBearer);
			expect(accepted.status, await accepted.text()).toBe(202);
			const stored = f.manager.store.getAudit(event.eventId);
			expect(stored?.eventType).toBe("guard_detected_kill");
			expect(stored?.detailJson).toContain('"reportSource":"guard_http_v2"');
		} finally {
			deviceSecret.fill(0);
			guardSecret.fill(0);
			await f.close();
		}
	});

	it("never exposes a Guard key to an ordinary user and permits only admin one-time provisioning", async () => {
		const f = await fixture();
		try {
			const setup = await post(f.origin, "/api/auth/setup", {
				username: "rootadmin",
				password: "RootAdminPassword!2026",
			});
			expect(setup.status).toBe(201);
			const adminCookie = cookie(setup);
			const system = await post(
				f.origin,
				"/api/inventory/systems",
				{ code: "GUARD-BOUNDARY", name: "Guard boundary" },
				undefined,
				adminCookie,
			);
			expect(system.status).toBe(201);
			const systemId = ((await system.json()) as { id: string }).id;
			const created = await post(
				f.origin,
				"/api/users",
				{
					username: "agentop",
					password: "AgentOpPass!2026",
					role: "user",
					permissions: ["agents:read", "agents:manage"],
					assignedSystemIds: [systemId],
				},
				undefined,
				adminCookie,
			);
			expect(created.status).toBe(201);
			const login = await post(f.origin, "/api/auth/login", { username: "agentop", password: "AgentOpPass!2026" });
			expect(login.status).toBe(200);
			const ordinaryCookie = cookie(login);
			const enrolled = await post(
				f.origin,
				"/api/agents/enroll",
				{
					agentId: "ordinary-enrolled-guard-boundary",
					hostname: "ordinary-host",
					osType: "linux",
					osDistro: "Kylin V10",
					osArch: "amd64",
					agentVersion: "1.0.0",
					label: "ordinary fixture",
					systemId,
				},
				undefined,
				ordinaryCookie,
			);
			expect(enrolled.status).toBe(201);
			const body: unknown = await enrolled.json();
			expect(JSON.stringify(body)).not.toMatch(/guardSecret|guard_secret_enc|guardKey/i);
			const key = randomBytes(32).toString("base64");
			const path = "/api/agents/ordinary-enrolled-guard-boundary/guard-key-provision";
			expect(
				(await post(f.origin, path, { guardSecret: key, reason: "isolated QA" }, undefined, ordinaryCookie)).status,
			).toBe(403);
			const provisioned = await post(
				f.origin,
				path,
				{ guardSecret: key, reason: "isolated QA" },
				undefined,
				adminCookie,
			);
			expect(provisioned.status).toBe(200);
			expect(JSON.stringify(await provisioned.json())).not.toContain(key);
			expect(
				(await post(f.origin, path, { guardSecret: key, reason: "idempotent retry" }, undefined, adminCookie)).status,
			).toBe(200);
			expect(
				(
					await post(
						f.origin,
						path,
						{ guardSecret: randomBytes(32).toString("base64"), reason: "rotation denied" },
						undefined,
						adminCookie,
					)
				).status,
			).toBe(409);
		} finally {
			await f.close();
		}
	});
});
