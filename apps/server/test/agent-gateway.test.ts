import { createHash, createHmac, randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import { WebSocket, WebSocketServer } from "ws";
import { createAgentStore } from "../src/agent-store.ts";
import { openDatabase } from "../src/db.ts";
import { AGENT_STALE_MS, AgentGateway, type AgentGatewayOptions } from "../src/endpoint/agent-gateway.ts";
import type { AgentDownFrame } from "../src/endpoint/agent-protocol.ts";
import { AgentAuditService } from "../src/endpoint/audit-service.ts";
import { AgentExitAuth } from "../src/endpoint/exit-auth.ts";
import { guardCorroboratesLatestClaim, isGuardConfirmedShutdown } from "../src/endpoint/shutdown-proof.ts";

const hello = {
	t: "hello",
	agentId: "agent-1",
	hostname: "fixture-host",
	osType: "linux",
	osDistro: "Fixture Linux",
	osArch: "amd64",
	ipAddrs: ["127.0.0.1"],
	agentVersion: "1.0.0",
	guardEnabled: true,
	bootId: "boot-1",
	pendingAudits: [],
} as const;

type Context = Awaited<ReturnType<typeof context>>;
const contexts: Context[] = [];

async function context(
	options: Pick<AgentGatewayOptions, "maxQueuedBytesPerSocket" | "maxQueuedBytesTotal" | "verifyExit"> = {},
	preRegisterAgent = true,
) {
	const db = openDatabase(":memory:");
	const store = createAgentStore(db, randomBytes(32));
	const token = "enrollment-token-secret";
	const guardRoot = randomBytes(32);
	store.createToken({ id: "token-1", label: "test", plainToken: token });
	const deviceSecret = randomBytes(32);
	if (preRegisterAgent) {
		store.createAgent({
			id: hello.agentId,
			hostname: hello.hostname,
			displayName: hello.hostname,
			osType: hello.osType,
			osDistro: hello.osDistro,
			osArch: hello.osArch,
			agentVersion: hello.agentVersion,
			tokenId: "token-1",
			lastHeartbeatAt: 0,
			deviceSecret,
		});
	}
	const recorded: string[] = [];
	const gateway = new AgentGateway({
		store,
		onAudit: (event) => {
			recorded.push(event.eventType);
		},
		...options,
	});
	const server = new WebSocketServer({ port: 0 });
	await new Promise<void>((resolve) => server.once("listening", resolve));
	server.on("connection", (socket, request) => {
		const supplied = request.headers.authorization?.replace(/^Bearer /, "") ?? "";
		const authorized = gateway.authorizeToken(supplied);
		if (authorized) gateway.accept(socket, authorized);
		else socket.close(1008, "Enrollment rejected");
	});
	const port = (server.address() as AddressInfo).port;
	const value = { db, store, token, deviceSecret, guardRoot, recorded, gateway, server, url: `ws://127.0.0.1:${port}` };
	contexts.push(value);
	return value;
}

async function connect(url: string, token: string): Promise<WebSocket> {
	const socket = new WebSocket(url, { headers: { Authorization: `Bearer ${token}` } });
	await new Promise<void>((resolve, reject) => {
		socket.once("open", resolve);
		socket.once("error", reject);
	});
	return socket;
}

async function message(socket: WebSocket): Promise<Record<string, unknown>> {
	return new Promise((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error("Timed out waiting for WS frame")), 2_000);
		socket.once("message", (raw) => {
			clearTimeout(timer);
			const parsed: unknown = JSON.parse(raw.toString());
			if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed))
				reject(new Error("Not a JSON object"));
			else resolve(parsed as Record<string, unknown>);
		});
		socket.once("error", reject);
	});
}

async function enrolled(ctx: Context) {
	const socket = await connect(ctx.url, ctx.token);
	const pending = message(socket);
	socket.send(JSON.stringify(signedHello(hello, ctx.deviceSecret)));
	const welcome = await pending;
	expect(welcome.t).toBe("welcome");
	expect(welcome).not.toHaveProperty("deviceSecret");
	return { socket, welcome };
}

function signedHello(frame: typeof hello | Record<string, unknown>, secret: Buffer): Record<string, unknown> {
	const agentId = frame.agentId;
	const bootId = frame.bootId;
	if (typeof agentId !== "string" || typeof bootId !== "string") throw new Error("Invalid signed hello fixture");
	const ts = Date.now();
	const nonce = randomBytes(16).toString("hex");
	const sig = createHmac("sha256", secret)
		.update(`SENTINEL-HELLO-v1|${agentId}|${bootId}|${ts}|${nonce}`)
		.digest("hex");
	return { ...frame, authProof: { ts, nonce, sig } };
}

async function eventually(predicate: () => boolean): Promise<void> {
	for (let attempt = 0; attempt < 100; attempt += 1) {
		if (predicate()) return;
		await new Promise((resolve) => setTimeout(resolve, 10));
	}
	throw new Error("Expected asynchronous state was not reached");
}

function signedGuardShutdown(
	secret: Buffer,
	agentId: string,
	sequence: number,
	previous: string,
	eventId: string,
	detail: Record<string, string> = { source: "guard", signalOrAction: "systemd shutdown", bootId: hello.bootId },
	occurredAt = Date.now(),
) {
	const payload = JSON.stringify({
		seq: sequence,
		prev: previous,
		agentId,
		eventId,
		eventType: "host_shutdown",
		occurredAt,
		detail: Object.fromEntries(
			Object.entries(detail).sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0)),
		),
	});
	return {
		agentId,
		eventId,
		eventType: "host_shutdown" as const,
		occurredAt,
		detail,
		walSequence: sequence,
		walPrevious: previous,
		signature: createHmac("sha256", secret).update("SENTINEL-AUDIT-v1\n").update(payload).digest("hex"),
	};
}

function guardSecret(ctx: Context, agentId: string): Buffer {
	return createHmac("sha256", ctx.guardRoot).update(`TEST_GUARD|${agentId}`).digest();
}

function guardBearer(secret: Buffer): string {
	return createHmac("sha256", secret).update("GUARD_HTTP_BEARER_V2").digest("hex");
}

function fixtureGuardNonce(ctx: Context, agentId: string): string {
	return ctx.store.getGuardSessionNonce(agentId) || ctx.store.rotateGuardSessionNonce(agentId);
}

function signGuardFixture(
	secret: Buffer,
	event: ReturnType<typeof signedGuardShutdown>,
	currentNonce: string,
	previous = event.walPrevious,
): void {
	event.detail.guardSessionNonce ??= currentNonce;
	event.walPrevious = previous;
	const detail = Object.fromEntries(
		Object.entries(event.detail).sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0)),
	);
	event.signature = createHmac("sha256", secret)
		.update("SENTINEL-AUDIT-v1\n")
		.update(
			JSON.stringify({
				seq: event.walSequence,
				prev: event.walPrevious,
				agentId: event.agentId,
				eventId: event.eventId,
				eventType: event.eventType,
				occurredAt: event.occurredAt,
				detail,
			}),
		)
		.digest("hex");
}

async function reportGuardShutdown(ctx: Context, event: ReturnType<typeof signedGuardShutdown>) {
	const secret = guardSecret(ctx, event.agentId);
	try {
		ctx.store.initializeGuardSecret(event.agentId, secret);
		signGuardFixture(secret, event, fixtureGuardNonce(ctx, event.agentId));
		return await auditService(ctx).reportAbnormalExit(guardBearer(secret), { ...event, guardKeyVersion: 2 });
	} finally {
		secret.fill(0);
	}
}

async function reportGuardBatch(ctx: Context, events: ReturnType<typeof signedGuardShutdown>[]) {
	const agentId = events[0]?.agentId ?? "";
	const secret = guardSecret(ctx, agentId);
	try {
		ctx.store.initializeGuardSecret(agentId, secret);
		const nonce = fixtureGuardNonce(ctx, agentId);
		let previous = events[0]?.walPrevious ?? "";
		for (const event of events) {
			signGuardFixture(secret, event, nonce, previous);
			previous = event.signature;
		}
		return await auditService(ctx).reportGuardBatch(guardBearer(secret), {
			agentId,
			events: events.map((event) => ({ ...event, guardKeyVersion: 2 })),
		});
	} finally {
		secret.fill(0);
	}
}

function sendAgentShutdownClaim(
	socket: WebSocket,
	secret: Buffer,
	agentId: string,
	eventId: string,
	sequence = 1,
	previous = "",
	occurredAt = Date.now(),
) {
	const detail = { action: "shutdown", bootId: hello.bootId, eventType: "host_shutdown", source: "agent" };
	const payload = JSON.stringify({
		seq: sequence,
		prev: previous,
		agentId,
		eventId,
		eventType: "host_shutdown",
		occurredAt,
		detail,
	});
	const signature = createHmac("sha256", secret).update("SENTINEL-AUDIT-v1\n").update(payload).digest("hex");
	socket.send(
		JSON.stringify({
			t: "guard_alert",
			eventId,
			signalOrAction: "shutdown",
			actorUser: "unknown",
			occurredAt,
			detail: { ...detail, walSequence: sequence, walPrevious: previous, walSignature: signature },
		}),
	);
	return { signature, occurredAt };
}

function auditService(ctx: Context): AgentAuditService {
	return new AgentAuditService(ctx.db, ctx.store, {
		gateway: ctx.gateway,
		exitAuth: new AgentExitAuth(ctx.store),
		downloadsDir: ".",
	});
}

afterEach(async () => {
	for (const ctx of contexts.splice(0)) {
		ctx.gateway.dispose();
		await new Promise<void>((resolve) => ctx.server.close(() => resolve()));
		ctx.guardRoot.fill(0);
		ctx.deviceSecret.fill(0);
		ctx.db.close();
	}
});

describe("reverse agent gateway", () => {
	it("bounds a confirmed Guard exit to 15 seconds and alerts on a later disconnect", async () => {
		let exitAuth: AgentExitAuth | undefined;
		const ctx = await context({
			verifyExit: (agentId, frame) => {
				if (!exitAuth) throw new Error("Exit verifier unavailable");
				return exitAuth.verifyExit(agentId, frame);
			},
		});
		const { socket } = await enrolled(ctx);
		const firstGuardKey = guardSecret(ctx, "agent-1");
		expect(ctx.store.initializeGuardSecret("agent-1", firstGuardKey)).toBe(true);
		firstGuardKey.fill(0);
		exitAuth = new AgentExitAuth(ctx.store);
		const grant = exitAuth.approveOnline({ agentId: "agent-1", approvedBy: "admin", reason: "bounded exit" });
		const response = message(socket);
		socket.send(
			JSON.stringify({
				t: "exit_verify",
				reqId: "bounded-exit",
				mode: "online",
				authId: grant.authorization.id,
				code: grant.code,
			}),
		);
		const approved = await response;
		expect(approved.t).toBe("exit_approved");
		const permit = approved.exitPermit as { nonce: string };
		const guardNonce = ctx.store.getGuardSessionNonce("agent-1");
		expect(guardNonce).toMatch(/^[a-f0-9]{32}$/);
		const signature = "a".repeat(64);
		ctx.store.appendAudit({
			id: "confirmed-bounded-exit",
			agentId: "agent-1",
			hostname: "fixture-host",
			eventType: "exit_authorized",
			severity: "info",
			occurredAt: Date.now(),
			detailJson: JSON.stringify({
				reportSource: "guard_http_v2",
				grantConfirmed: true,
				guardWalSequence: 1,
				bootId: "boot-1",
				guardSessionNonce: guardNonce,
				authId: grant.authorization.id,
				permitNonce: permit.nonce,
			}),
		});
		const previous = { sequence: 0, signature: "" };
		const next = { sequence: 1, signature };
		expect(ctx.store.advanceGuardWalCursor("agent-1", previous, next)).toBe(true);
		ctx.store.updateAgent("agent-1", { protectionState: "exit_authorized" });
		expect(ctx.gateway.acceptSignedGuardWalCursor("agent-1", "token-1", previous, next, false)).toBe(true);
		await ctx.gateway.sweepStale(Date.now() + 14_000);
		expect(ctx.store.getAgent("agent-1")?.protectionState).toBe("exit_authorized");
		await ctx.gateway.sweepStale(Date.now() + 16_000);
		expect(ctx.store.getAgent("agent-1")?.protectionState).toBe("protected");
		socket.terminate();
		await eventually(() => ctx.store.getAgent("agent-1")?.protectionState === "abnormal_offline");
		expect(
			ctx.store
				.listAudit("agent-1", { limit: 10 })
				.some((event) => event.eventType === "abnormal_offline" && event.severity === "critical"),
		).toBe(true);
	});

	it("clears only the matching current-session permit exemption after a signed Guard deadline", async () => {
		let exitAuth: AgentExitAuth | undefined;
		const ctx = await context({
			verifyExit: (agentId, frame) => {
				if (!exitAuth) throw new Error("Exit verifier unavailable");
				return exitAuth.verifyExit(agentId, frame);
			},
		});
		const { socket } = await enrolled(ctx);
		const secondGuardKey = guardSecret(ctx, "agent-1");
		expect(ctx.store.initializeGuardSecret("agent-1", secondGuardKey)).toBe(true);
		secondGuardKey.fill(0);
		exitAuth = new AgentExitAuth(ctx.store);
		const grant = exitAuth.approveOnline({ agentId: "agent-1", approvedBy: "admin", reason: "revoked exit" });
		const response = message(socket);
		socket.send(
			JSON.stringify({
				t: "exit_verify",
				reqId: "revoked-exit",
				mode: "online",
				authId: grant.authorization.id,
				code: grant.code,
			}),
		);
		const approved = await response;
		expect(approved.t).toBe("exit_approved");
		const permit = approved.exitPermit as { nonce: string };
		const guardNonce = ctx.store.getGuardSessionNonce("agent-1") ?? "";
		const proof = {
			bootId: "boot-1",
			authId: grant.authorization.id,
			permitNonce: permit.nonce,
			guardSessionHash: createHash("sha256").update(guardNonce).digest("hex"),
		};
		ctx.store.updateAgent("agent-1", { protectionState: "exit_authorized" });
		ctx.gateway.revokeConfirmedExitWindow("agent-1", { ...proof, permitNonce: "f".repeat(32) });
		await ctx.gateway.sweepStale(Date.now() + 1_000);
		expect(ctx.store.getAgent("agent-1")?.protectionState).toBe("exit_authorized");
		ctx.gateway.revokeConfirmedExitWindow("agent-1", proof);
		ctx.store.updateAgent("agent-1", { protectionState: "protected" });
		socket.terminate();
		await eventually(() => ctx.store.getAgent("agent-1")?.protectionState === "abnormal_offline");
		expect(
			ctx.store
				.listAudit("agent-1", { limit: 10 })
				.some((event) => event.eventType === "abnormal_offline" && event.severity === "critical"),
		).toBe(true);
	});
	it("closes a stalled peer at a small queued-byte cap and accepts a fresh peer after draining", async () => {
		let unblock: ((frame: AgentDownFrame) => void) | undefined;
		const ctx = await context({
			maxQueuedBytesPerSocket: 450,
			maxQueuedBytesTotal: 450,
			verifyExit: () =>
				new Promise<AgentDownFrame>((resolve) => {
					unblock = resolve;
				}),
		});
		const { socket } = await enrolled(ctx);
		const closed = new Promise<number>((resolve) => socket.once("close", (code) => resolve(code)));
		socket.send(JSON.stringify({ t: "exit_verify", reqId: "queue-test", code: "12345678", mode: "online" }));
		await eventually(() => unblock !== undefined);
		for (let index = 0; index < 10; index++) {
			socket.send(JSON.stringify({ t: "hb", guardAlive: true, cpuPct: 1, memMb: 42, ts: Date.now() }));
		}
		expect(await closed).toBe(1009);
		unblock?.({ t: "exit_denied", reqId: "queue-test", reason: "Fixture denial" });
		await eventually(() => ctx.store.getAgent(hello.agentId)?.protectionState === "abnormal_offline");
		const fresh = await connect(ctx.url, ctx.token);
		const welcome = message(fresh);
		fresh.send(JSON.stringify(signedHello({ ...hello, bootId: "boot-fresh" }, ctx.deviceSecret)));
		expect((await welcome).t).toBe("welcome");
	});
	it("does not persist a queued signed alert after its enrollment token is revoked", async () => {
		let release: ((frame: AgentDownFrame) => void) | undefined;
		const ctx = await context({
			verifyExit: () =>
				new Promise<AgentDownFrame>((resolve) => {
					release = resolve;
				}),
		});
		let observedAlert: (() => void) | undefined;
		const alertReceived = new Promise<void>((resolve) => {
			observedAlert = resolve;
		});
		ctx.server.once("connection", (peer) => {
			// The gateway's connection listener was registered first; by this event
			// the frame has already entered its serial queue behind verifyExit.
			peer.on("message", (raw) => {
				const frame: unknown = JSON.parse(raw.toString());
				if (typeof frame === "object" && frame !== null && "t" in frame && frame.t === "abnormal_exit_attempt") {
					observedAlert?.();
				}
			});
		});
		const { socket } = await enrolled(ctx);
		const closed = new Promise<void>((resolve) => socket.once("close", () => resolve()));
		socket.send(JSON.stringify({ t: "exit_verify", reqId: "revoke-queue", code: "12345678", mode: "online" }));
		await eventually(() => release !== undefined);
		const eventId = "signed-alert-queued-before-revocation";
		const occurredAt = Date.now();
		const detail = { signalOrAction: "SIGTERM", source: "agent" };
		const payload = JSON.stringify({
			seq: 1,
			prev: "",
			agentId: hello.agentId,
			eventId,
			eventType: "abnormal_exit_attempt",
			occurredAt,
			detail,
		});
		const walSignature = createHmac("sha256", ctx.deviceSecret)
			.update("SENTINEL-AUDIT-v1\n")
			.update(payload)
			.digest("hex");
		socket.send(
			JSON.stringify({
				t: "abnormal_exit_attempt",
				eventId,
				signalOrAction: "SIGTERM",
				actorUser: "fixture",
				occurredAt,
				detail: { ...detail, walSequence: 1, walPrevious: "", walSignature },
			}),
		);
		await alertReceived;
		expect(ctx.store.revokeToken("token-1")).toBe(true);
		ctx.gateway.disconnectToken("token-1");
		release?.({ t: "exit_denied", reqId: "revoke-queue", reason: "Fixture denial" });
		await closed;
		await eventually(() => ctx.store.getAgent(hello.agentId)?.online === false);
		expect(ctx.store.getAudit(eventId)).toBeNull();
		expect(ctx.store.getWalCursor(hello.agentId)).toEqual({ sequence: 0, signature: "" });
	});
	it("rejects an invalid enrollment token without registering an agent", async () => {
		const ctx = await context({}, false);
		const socket = await connect(ctx.url, "invalid-token");
		const closed = new Promise<number>((resolve) => socket.once("close", (code) => resolve(code)));
		expect(await closed).toBe(1008);
		expect(ctx.store.getAgent(hello.agentId)).toBeNull();
	});
	it("rejects a valid shared Token-only hello before creating any identity or sending welcome", async () => {
		const ctx = await context({}, false);
		for (const frame of [hello, signedHello(hello, ctx.deviceSecret)]) {
			const socket = await connect(ctx.url, ctx.token);
			const received: unknown[] = [];
			socket.on("message", (raw) => received.push(JSON.parse(raw.toString())));
			const closed = new Promise<number>((resolve) => socket.once("close", (code) => resolve(code)));
			socket.send(JSON.stringify(frame));
			expect(await closed).toBe(1008);
			expect(received).toHaveLength(0);
			expect(ctx.store.getAgent(hello.agentId)).toBeNull();
			expect(ctx.store.getToken("token-1")?.lastUsedAt).toBeNull();
		}
	});

	it("authenticates the pre-enrolled device secret without returning it in welcome", async () => {
		const ctx = await context();
		const { socket, welcome } = await enrolled(ctx);
		expect(welcome).not.toHaveProperty("deviceSecret");
		const secret = Buffer.from(ctx.deviceSecret);
		expect(secret).toHaveLength(32);
		const disk = ctx.db.prepare("SELECT device_secret_enc FROM check_agents WHERE id=?").get(hello.agentId) as {
			device_secret_enc: string;
		};
		expect(disk.device_secret_enc).not.toContain(secret.toString("base64"));
		expect(ctx.store.decryptDeviceSecret(hello.agentId)).toEqual(secret);
		expect(ctx.store.getAgent(hello.agentId)?.online).toBe(true);
		const heartbeat = { t: "hb", guardAlive: true, cpuPct: 1, memMb: 42, ts: Date.now() };
		socket.send(JSON.stringify(heartbeat));
		await eventually(() => (ctx.store.getAgent(hello.agentId)?.lastHeartbeatAt ?? 0) > 0);
	});

	it("rejects a forged WAL signature before persisting a pending audit", async () => {
		const ctx = await context();
		const first = await enrolled(ctx);
		first.socket.close();
		await eventually(() => ctx.store.getAgent(hello.agentId)?.protectionState === "abnormal_offline");
		const second = await connect(ctx.url, ctx.token);
		const rejected = new Promise<void>((resolve) => second.once("close", () => resolve()));
		second.send(
			JSON.stringify({
				...hello,
				pendingAudits: [
					{
						eventId: "event-1",
						eventType: "guard_detected_kill",
						occurredAt: Date.now(),
						detail: { action: "kill" },
						signature: "0".repeat(64),
					},
				],
			}),
		);
		await rejected;
		expect(ctx.store.getAudit("event-1")).toBeNull();
	});

	it("keeps signed Agent WS Guard claims as non-authoritative info without critical alerts or state changes", async () => {
		const ctx = await context();
		const { socket } = await enrolled(ctx);
		const secret = Buffer.from(ctx.deviceSecret);
		let previous = "";
		for (const [index, claimedType] of ["guard_detected_kill", "tamper_detected", "abnormal_offline"].entries()) {
			const sequence = index + 1;
			const eventId = `agent-forged-guard-${sequence}`;
			const occurredAt = Date.now();
			const detail = { eventType: claimedType, signalOrAction: "forged", source: "guard" };
			const signature = createHmac("sha256", secret)
				.update("SENTINEL-AUDIT-v1\n")
				.update(
					JSON.stringify({
						seq: sequence,
						prev: previous,
						agentId: hello.agentId,
						eventId,
						eventType: claimedType,
						occurredAt,
						detail,
					}),
				)
				.digest("hex");
			socket.send(
				JSON.stringify({
					t: "guard_alert",
					eventId,
					signalOrAction: "forged",
					actorUser: "agent",
					occurredAt,
					detail: { ...detail, walSequence: sequence, walPrevious: previous, walSignature: signature },
				}),
			);
			await eventually(() => ctx.store.getAudit(eventId) !== null);
			expect(ctx.store.getAudit(eventId)).toMatchObject({ eventType: "agent_guard_claim", severity: "info" });
			expect(JSON.parse(ctx.store.getAudit(eventId)?.detailJson ?? "{}")).toMatchObject({
				reportSource: "agent_ws",
				claimedEventType: claimedType,
			});
			previous = signature;
		}
		expect(ctx.store.getAgent(hello.agentId)?.protectionState).toBe("protected");
		expect(ctx.recorded).not.toContain("guard_detected_kill");
		expect(ctx.recorded).not.toContain("tamper_detected");
		expect(ctx.recorded).not.toContain("abnormal_offline");
		secret.fill(0);
	});

	it("replays an authentic Go-format WAL once and handles an ordered SBOM stream", async () => {
		const ctx = await context();
		const first = await enrolled(ctx);
		const secret = Buffer.from(ctx.deviceSecret);
		first.socket.close();
		await eventually(() => ctx.store.getAgent(hello.agentId)?.protectionState === "abnormal_offline");
		const detail = { action: "kill", source: "guard" };
		const event = { eventId: "event-1", eventType: "guard_detected_kill", occurredAt: Date.now(), detail };
		const canonical = JSON.stringify({ seq: 1, prev: "", agentId: hello.agentId, ...event });
		const signature = createHmac("sha256", secret).update("SENTINEL-AUDIT-v1\n").update(canonical).digest("hex");
		const socket = await connect(ctx.url, ctx.token);
		const pending = message(socket);
		const proofTs = Date.now();
		const proofNonce = randomBytes(16).toString("hex");
		const authProof = {
			ts: proofTs,
			nonce: proofNonce,
			sig: createHmac("sha256", secret)
				.update(`SENTINEL-HELLO-v1|${hello.agentId}|${hello.bootId}|${proofTs}|${proofNonce}`)
				.digest("hex"),
		};
		socket.send(JSON.stringify({ ...hello, authProof, pendingAudits: [{ ...event, signature }] }));
		const welcome = await pending;
		expect(welcome.t).toBe("welcome");
		expect(welcome).not.toHaveProperty("deviceSecret");
		await eventually(() => ctx.store.getAudit(event.eventId) !== null);
		expect(ctx.store.getAudit(event.eventId)?.eventType).toBe("agent_guard_claim");
		expect(ctx.store.getAudit(event.eventId)?.severity).toBe("info");
		expect(JSON.parse(ctx.store.getAudit(event.eventId)?.detailJson ?? "{}")).toMatchObject({
			claimedEventType: "guard_detected_kill",
			reportSource: "pending_wal",
		});
		const command = message(socket);
		const result = ctx.gateway.collectSbom(hello.agentId, ["os_pkg"]);
		const request = await command;
		expect(request.t).toBe("sbom_collect");
		const reqId = request.reqId;
		const data = Buffer.from("[]");
		socket.send(JSON.stringify({ t: "sbom_report", reqId, totalBytes: data.length }));
		socket.send(JSON.stringify({ t: "data", reqId, seq: 0, b64: data.toString("base64"), done: true }));
		socket.send(JSON.stringify({ t: "result", reqId, ok: true }));
		expect(await result).toEqual({ ok: true, data });
		const next = message(socket);
		const probeResult = ctx.gateway.executeReadOnly(hello.agentId, "port_listen_check", { port: 443 });
		const probe = await next;
		expect(probe).toMatchObject({ t: "readonly_probe", probeKey: "port_listen_check", params: { port: 443 } });
		const output = Buffer.from("listening");
		socket.send(JSON.stringify({ t: "data", reqId: probe.reqId, seq: 0, b64: output.toString("base64"), done: true }));
		socket.send(JSON.stringify({ t: "result", reqId: probe.reqId, ok: true }));
		expect(await probeResult).toEqual({ ok: true, data: output });
		const priorDisconnects = ctx.store
			.listAudit(hello.agentId)
			.filter((entry) => entry.eventType === "abnormal_offline").length;
		const shutdown = signedGuardShutdown(
			guardSecret(ctx, hello.agentId),
			hello.agentId,
			1,
			"",
			"v2-followed-by-agent-claim",
		);
		expect((await reportGuardShutdown(ctx, shutdown))?.severity).toBe("info");
		expect(ctx.store.getWalCursor(hello.agentId)).toEqual({ sequence: 1, signature });
		expect(ctx.store.getGuardWalCursor(hello.agentId)).toEqual({ sequence: 1, signature: shutdown.signature });
		socket.close();
		await eventually(() => ctx.store.getAgent(hello.agentId)?.online === false);
		expect(ctx.store.getAgent(hello.agentId)?.protectionState).toBe("protected");
		expect(ctx.store.listAudit(hello.agentId).filter((entry) => entry.eventType === "abnormal_offline")).toHaveLength(
			priorDisconnects,
		);
	});

	it("dispatches a structured local readonly_command template over Agent WS", async () => {
		const ctx = await context();
		const { socket } = await enrolled(ctx);
		const pendingFrame = message(socket);
		const pendingResult = ctx.gateway.executeReadOnly(hello.agentId, "readonly_command", {
			commandId: "package_version",
			subject: "SentinelQaDefinitelyMissing",
		});
		const request = await pendingFrame;
		expect(request).toMatchObject({
			t: "readonly_probe",
			probeKey: "readonly_command",
			params: { commandId: "package_version", subject: "SentinelQaDefinitelyMissing" },
		});
		expect(typeof request.reqId).toBe("string");
		const output = Buffer.from(
			JSON.stringify({
				probe: "readonly_command",
				commandId: "package_version",
				subject: "SentinelQaDefinitelyMissing",
				exitCode: 1,
				stdout: "",
				complete: true,
				tool: "dpkg-query",
			}),
			"utf8",
		);
		socket.send(
			JSON.stringify({ t: "data", reqId: request.reqId, seq: 0, b64: output.toString("base64"), done: true }),
		);
		socket.send(
			JSON.stringify({
				t: "result",
				reqId: request.reqId,
				ok: true,
				sha256: createHash("sha256").update(output).digest("hex"),
				jobKind: "probe",
			}),
		);
		expect(await pendingResult).toEqual({ ok: true, data: output });
		socket.close();
	});

	it("marks protected agents abnormal_offline and emits one critical audit at the 35-second stale boundary", async () => {
		const ctx = await context();
		await enrolled(ctx);
		await ctx.gateway.sweepStale(Date.now() + AGENT_STALE_MS + 1);
		expect(ctx.store.getAgent(hello.agentId)).toMatchObject({
			protectionState: "abnormal_offline",
			online: false,
			stale: true,
		});
		const events = ctx.store.listAudit(hello.agentId);
		expect(events.filter((event) => event.eventType === "abnormal_offline")).toHaveLength(1);
		expect(events.find((event) => event.eventType === "abnormal_offline")?.severity).toBe("critical");
		expect(ctx.recorded).toContain("abnormal_offline");
		await ctx.gateway.sweepStale(Date.now() + AGENT_STALE_MS + 2);
		expect(ctx.store.listAudit(hello.agentId)).toHaveLength(1);
	});

	it("waits for a fresh Agent shutdown claim at the stale boundary before issuing a critical alarm", async () => {
		const ctx = await context();
		const { socket } = await enrolled(ctx);
		const secret = Buffer.from(ctx.deviceSecret);
		const base = Date.now();
		const clock = vi.spyOn(Date, "now").mockReturnValue(base + AGENT_STALE_MS - 1_000);
		try {
			sendAgentShutdownClaim(socket, secret, hello.agentId, "claim-at-stale-boundary");
			await eventually(() => ctx.store.getAudit("claim-at-stale-boundary") !== null);
			clock.mockReturnValue(base + AGENT_STALE_MS + 1_000);
			await ctx.gateway.sweepStale();
			expect(ctx.store.getAgent(hello.agentId)).toMatchObject({ protectionState: "protected", online: false });
			expect(ctx.store.listAudit(hello.agentId).some((event) => event.eventType === "abnormal_offline")).toBe(false);
			await ctx.gateway.sweepStale(base + AGENT_STALE_MS + 3_001);
			expect(ctx.store.getAgent(hello.agentId)?.protectionState).toBe("abnormal_offline");
			expect(
				JSON.parse(
					ctx.store.listAudit(hello.agentId).find((event) => event.eventType === "abnormal_offline")?.detailJson ??
						"{}",
				),
			).toMatchObject({ reason: "shutdown_unverified" });
		} finally {
			clock.mockRestore();
		}
	});

	it.each(["boot-before-current-hello", ""])(
		"does not grant current session grace to delayed or legacy Guard shutdown (%s)",
		async (reportedBoot) => {
			const ctx = await context();
			const { socket } = await enrolled(ctx);
			const secret = Buffer.from(ctx.deviceSecret);
			const oldBoot = signedGuardShutdown(secret, hello.agentId, 1, "", `old-boot-guard-${reportedBoot}`, {
				source: "guard",
				signalOrAction: "systemd shutdown",
				...(reportedBoot ? { bootId: reportedBoot } : {}),
			});
			await expect(auditService(ctx).reportAbnormalExit(ctx.token, oldBoot)).rejects.toThrow(
				"Guard v2 identity required",
			);
			expect(ctx.store.getWalCursor(hello.agentId)).toEqual({ sequence: 0, signature: "" });
			expect(ctx.store.getGuardWalCursor(hello.agentId)).toEqual({ sequence: 0, signature: "" });
			socket.close();
			await eventually(() => ctx.store.getAgent(hello.agentId)?.protectionState === "abnormal_offline");
			expect(ctx.store.listAudit(hello.agentId).some((event) => event.eventType === "host_shutdown_late_report")).toBe(
				false,
			);
		},
	);

	it("does not treat an Agent-only signed shutdown claim as five-minute proof", async () => {
		const ctx = await context();
		const { socket } = await enrolled(ctx);
		const secret = Buffer.from(ctx.deviceSecret);
		const detail = { action: "shutdown", eventType: "host_shutdown", source: "agent" };
		const event = { eventId: "shutdown-1", eventType: "host_shutdown", occurredAt: Date.now(), detail };
		const payload = JSON.stringify({ seq: 1, prev: "", agentId: hello.agentId, ...event });
		const signature = createHmac("sha256", secret).update("SENTINEL-AUDIT-v1\n").update(payload).digest("hex");
		socket.send(
			JSON.stringify({
				t: "guard_alert",
				eventId: event.eventId,
				signalOrAction: "shutdown",
				actorUser: "unknown",
				occurredAt: event.occurredAt,
				detail: { ...detail, walSequence: 1, walPrevious: "", walSignature: signature },
			}),
		);
		await eventually(() => ctx.store.getAudit(event.eventId) !== null);
		socket.close();
		await eventually(() => ctx.store.getAgent(hello.agentId)?.online === false);
		expect(ctx.store.getAgent(hello.agentId)?.protectionState).toBe("protected");
		expect(auditService(ctx).getAgentDetail(hello.agentId).agent.offlineReason).toContain("等待守护进程佐证");
		expect(ctx.store.listAudit(hello.agentId).map((entry) => entry.eventType)).toEqual(["host_shutdown"]);
		// A claim can only defer the disconnect briefly while awaiting independent Guard evidence.
		await ctx.gateway.sweepStale(Date.now() + 3_100);
		expect(ctx.store.getAgent(hello.agentId)).toMatchObject({
			protectionState: "abnormal_offline",
			online: false,
			stale: true,
		});
		const abnormal = ctx.store.listAudit(hello.agentId).find((entry) => entry.eventType === "abnormal_offline");
		expect(abnormal?.severity).toBe("critical");
		expect(JSON.parse(abnormal?.detailJson ?? "{}")).toMatchObject({ reason: "shutdown_unverified" });
		await ctx.gateway.sweepStale(Date.now() + 5 * 60_000 + 5_000);
		expect(ctx.store.listAudit(hello.agentId).filter((entry) => entry.eventType === "abnormal_offline")).toHaveLength(
			1,
		);
	});

	it("accepts a fresh contiguous Guard shutdown arriving after an Agent claim and socket close", async () => {
		const ctx = await context();
		const { socket } = await enrolled(ctx);
		const secret = Buffer.from(ctx.deviceSecret);
		const claim = sendAgentShutdownClaim(socket, secret, hello.agentId, "agent-claim-before-close");
		await eventually(() => ctx.store.getAudit("agent-claim-before-close") !== null);
		expect(ctx.store.getWalCursor(hello.agentId)).toEqual({ sequence: 1, signature: claim.signature });
		socket.close();
		await eventually(() => ctx.store.getAgent(hello.agentId)?.online === false);
		expect(ctx.store.getAgent(hello.agentId)?.protectionState).toBe("protected");
		const guard = signedGuardShutdown(guardSecret(ctx, hello.agentId), hello.agentId, 1, "", "guard-after-close");
		expect(await reportGuardShutdown(ctx, guard)).toMatchObject({
			eventType: "host_shutdown",
			severity: "info",
		});
		await ctx.gateway.sweepStale(Date.now() + 3_100);
		expect(ctx.store.getAgent(hello.agentId)?.protectionState).toBe("protected");
		expect(auditService(ctx).getAgentDetail(hello.agentId).agent.offlineReason).toContain("宿主机正常关机");
		expect(ctx.store.listAudit(hello.agentId).some((event) => event.eventType === "abnormal_offline")).toBe(false);
		await ctx.gateway.sweepStale(Date.now() + 5 * 60_000 + 5_000);
		expect(ctx.store.getAgent(hello.agentId)?.protectionState).toBe("abnormal_offline");
	});

	it("keeps a real Guard-first then Agent-second shutdown offline without a false critical persisted alarm", async () => {
		const ctx = await context();
		const { socket } = await enrolled(ctx);
		const secret = Buffer.from(ctx.deviceSecret);
		await new Promise((resolve) => setTimeout(resolve, 10));
		const guard = signedGuardShutdown(
			guardSecret(ctx, hello.agentId),
			hello.agentId,
			1,
			"",
			"guard-before-agent-claim",
		);
		expect((await reportGuardShutdown(ctx, guard))?.eventType).toBe("host_shutdown");
		sendAgentShutdownClaim(socket, secret, hello.agentId, "agent-after-guard-claim", 1, "", guard.occurredAt + 2);
		await eventually(() => ctx.store.getAudit("agent-after-guard-claim") !== null);
		socket.close();
		await eventually(() => ctx.store.getAgent(hello.agentId)?.online === false);
		await ctx.gateway.sweepStale(Date.now() + AGENT_STALE_MS + 1);
		expect(ctx.store.getAgent(hello.agentId)).toMatchObject({
			online: false,
			stale: false,
			protectionState: "protected",
		});
		expect(ctx.store.listAudit(hello.agentId).filter((event) => event.eventType === "abnormal_offline")).toHaveLength(
			0,
		);
		expect(auditService(ctx).getAgentDetail(hello.agentId).agent.offlineReason).toContain("宿主机正常关机");
		const guardAudit = ctx.store.getAudit(guard.eventId);
		const claimAudit = ctx.store.getAudit("agent-after-guard-claim");
		if (!guardAudit || !claimAudit) throw new Error("Expected durable Guard and Agent shutdown evidence");
		expect(isGuardConfirmedShutdown(guardAudit, hello.bootId)).toBe(true);
		expect(isGuardConfirmedShutdown(guardAudit, "older-boot")).toBe(false);
		expect(guardCorroboratesLatestClaim(guardAudit, claimAudit)).toBe(true);
		expect(
			guardCorroboratesLatestClaim(guardAudit, {
				...claimAudit,
				detailJson: JSON.stringify({ source: "agent", reportSource: "agent_ws", walSequence: 4 }),
			}),
		).toBe(false);
	});

	it("does not reuse a delayed Guard shutdown from an earlier hello on the same boot", async () => {
		const ctx = await context();
		const { socket } = await enrolled(ctx);
		const staleShutdown = signedGuardShutdown(
			guardSecret(ctx, hello.agentId),
			hello.agentId,
			1,
			"",
			"stale-same-boot-shutdown",
		);
		staleShutdown.detail.guardSessionNonce = fixtureGuardNonce(ctx, hello.agentId);
		const newHelloAt = staleShutdown.occurredAt + 1;
		ctx.store.transaction(() => {
			ctx.store.updateAgent(hello.agentId, {
				lastHelloAt: newHelloAt,
				lastHeartbeatAt: newHelloAt + 1,
				lastBootId: hello.bootId,
				online: true,
				protectionState: "protected",
			});
			ctx.store.rotateGuardSessionNonce(hello.agentId);
		});
		expect(await reportGuardShutdown(ctx, staleShutdown)).toMatchObject({
			eventType: "host_shutdown",
			severity: "info",
		});
		expect(ctx.store.getGuardWalCursor(hello.agentId)?.sequence).toBe(1);
		socket.close();
		await eventually(() => ctx.store.getAgent(hello.agentId)?.protectionState === "abnormal_offline");
		expect(
			ctx.store
				.listAudit(hello.agentId)
				.some((event) => event.eventType === "abnormal_offline" && event.severity === "critical"),
		).toBe(true);
		expect(auditService(ctx).getAgentDetail(hello.agentId).agent.offlineReason).not.toContain("宿主机正常关机");
	});

	it("archives a prior-boot Guard shutdown after a new hello and corrects only the old-session alarm", async () => {
		const ctx = await context();
		const { socket } = await enrolled(ctx);
		const deviceSecret = Buffer.from(ctx.deviceSecret);
		const independentKey = guardSecret(ctx, hello.agentId);
		ctx.store.initializeGuardSecret(hello.agentId, independentKey);
		independentKey.fill(0);
		const priorSessionNonce = fixtureGuardNonce(ctx, hello.agentId);
		const delayedGuard = signedGuardShutdown(
			guardSecret(ctx, hello.agentId),
			hello.agentId,
			1,
			"",
			"prior-boot-delayed-guard",
		);
		delayedGuard.detail.guardSessionNonce = priorSessionNonce;
		const claim = sendAgentShutdownClaim(socket, deviceSecret, hello.agentId, "prior-boot-agent-claim");
		await eventually(() => ctx.store.getAudit("prior-boot-agent-claim") !== null);
		socket.close();
		await eventually(() => ctx.store.getAgent(hello.agentId)?.online === false);
		await ctx.gateway.sweepStale(Date.now() + 3_100);
		const oldAlarm = ctx.store.listAudit(hello.agentId).find((event) => event.eventType === "abnormal_offline");
		expect(oldAlarm).toMatchObject({ severity: "critical" });
		expect(JSON.parse(oldAlarm?.detailJson ?? "{}")).toMatchObject({
			reason: "shutdown_unverified",
			bootId: hello.bootId,
		});
		const reconnect = await connect(ctx.url, ctx.token);
		const frames: Array<Record<string, unknown>> = [];
		reconnect.on("message", (raw) => {
			const frame: unknown = JSON.parse(raw.toString());
			if (typeof frame === "object" && frame !== null && !Array.isArray(frame))
				frames.push(frame as Record<string, unknown>);
		});
		const newBootId = "boot-after-real-reboot";
		const ts = Date.now();
		const nonce = randomBytes(16).toString("hex");
		const proof = createHmac("sha256", deviceSecret)
			.update(`SENTINEL-HELLO-v2|${hello.agentId}|${newBootId}|${ts}|${nonce}|1|${claim.signature}`)
			.digest("hex");
		reconnect.send(
			JSON.stringify({
				...hello,
				bootId: newBootId,
				syncVersion: 2,
				walTip: { sequence: 1, signature: claim.signature },
				authProof: { ts, nonce, sig: proof },
			}),
		);
		await eventually(() => frames.some((frame) => frame.t === "welcome"));
		expect(ctx.store.getAgent(hello.agentId)).toMatchObject({
			lastBootId: newBootId,
			online: true,
			protectionState: "protected",
		});
		expect(ctx.store.getGuardSessionNonce(hello.agentId)).not.toBe(priorSessionNonce);
		expect(await reportGuardShutdown(ctx, delayedGuard)).toMatchObject({
			eventType: "host_shutdown",
			severity: "info",
		});
		const correction = ctx.store
			.listAudit(hello.agentId)
			.find((event) => event.eventType === "host_shutdown_late_report");
		expect(correction).toMatchObject({ severity: "info" });
		expect(JSON.parse(correction?.detailJson ?? "{}")).toMatchObject({
			correctsAuditId: oldAlarm?.id,
			hostShutdownEventId: delayedGuard.eventId,
			bootId: hello.bootId,
		});
		expect(ctx.store.getAgent(hello.agentId)).toMatchObject({
			lastBootId: newBootId,
			online: true,
			protectionState: "protected",
		});
		await expect(reportGuardShutdown(ctx, delayedGuard)).rejects.toThrow("Replayed Guard host shutdown");
		expect(
			ctx.store.listAudit(hello.agentId).filter((event) => event.eventType === "host_shutdown_late_report"),
		).toHaveLength(1);
		reconnect.close();
		deviceSecret.fill(0);
	});

	it("does not reuse a fresh Guard event for a later, unrelated Agent shutdown claim", async () => {
		const ctx = await context();
		const { socket } = await enrolled(ctx);
		const secret = Buffer.from(ctx.deviceSecret);
		await new Promise((resolve) => setTimeout(resolve, 10));
		const guard = signedGuardShutdown(
			guardSecret(ctx, hello.agentId),
			hello.agentId,
			1,
			"",
			"guard-from-prior-shutdown-claim",
			{ source: "guard", signalOrAction: "systemd shutdown", bootId: hello.bootId },
			Date.now() - 10_000,
		);
		expect((await reportGuardShutdown(ctx, guard))?.eventType).toBe("host_shutdown");
		sendAgentShutdownClaim(socket, secret, hello.agentId, "unrelated-later-agent-claim", 1, "");
		await eventually(() => ctx.store.getAudit("unrelated-later-agent-claim") !== null);
		socket.close();
		await eventually(() => ctx.store.getAgent(hello.agentId)?.online === false);
		await ctx.gateway.sweepStale(Date.now() + AGENT_STALE_MS + 1);
		expect(ctx.store.getAgent(hello.agentId)).toMatchObject({
			online: false,
			stale: true,
			protectionState: "abnormal_offline",
		});
		const abnormal = ctx.store.listAudit(hello.agentId).find((event) => event.eventType === "abnormal_offline");
		expect(abnormal?.severity).toBe("critical");
		expect(JSON.parse(abnormal?.detailJson ?? "{}")).toMatchObject({ reason: "shutdown_unverified" });
	});

	it.each(["signature", "sequence", "replay"] as const)(
		"rejects %s-only Guard evidence and expires an unverified Agent claim",
		async (failure) => {
			const ctx = await context();
			const { socket } = await enrolled(ctx);
			const secret = Buffer.from(ctx.deviceSecret);
			const claim = sendAgentShutdownClaim(socket, secret, hello.agentId, `agent-claim-${failure}`);
			await eventually(() => ctx.store.getAudit(`agent-claim-${failure}`) !== null);
			socket.close();
			await eventually(() => ctx.store.getAgent(hello.agentId)?.online === false);
			const guard = signedGuardShutdown(
				secret,
				hello.agentId,
				failure === "sequence" ? 3 : 2,
				claim.signature,
				failure === "replay" ? `agent-claim-${failure}` : `guard-${failure}`,
			);
			await expect(
				auditService(ctx).reportAbnormalExit(
					ctx.token,
					failure === "signature" ? { ...guard, signature: "0".repeat(64) } : guard,
				),
			).rejects.toThrow();
			await ctx.gateway.sweepStale(Date.now() + 3_100);
			expect(ctx.store.getAgent(hello.agentId)?.protectionState).toBe("abnormal_offline");
			expect(ctx.store.listAudit(hello.agentId).filter((entry) => entry.eventType === "host_shutdown")).toHaveLength(1);
			expect(ctx.store.listAudit(hello.agentId).filter((entry) => entry.eventType === "abnormal_offline")).toHaveLength(
				1,
			);
			expect(ctx.store.listAudit(hello.agentId).some((entry) => entry.eventType === "host_shutdown_late_report")).toBe(
				false,
			);
		},
	);

	it("keeps an immutable unverified-offline audit when Guard proof arrives after the short deadline", async () => {
		const ctx = await context();
		const { socket } = await enrolled(ctx);
		const secret = Buffer.from(ctx.deviceSecret);
		const claim = sendAgentShutdownClaim(socket, secret, hello.agentId, "late-agent-claim");
		await eventually(() => ctx.store.getAudit("late-agent-claim") !== null);
		socket.close();
		await eventually(() => ctx.store.getAgent(hello.agentId)?.online === false);
		const guard = signedGuardShutdown(guardSecret(ctx, hello.agentId), hello.agentId, 1, "", "late-guard-claim");
		expect(ctx.store.getWalCursor(hello.agentId)).toEqual({ sequence: 1, signature: claim.signature });
		await ctx.gateway.sweepStale(Date.now() + 3_100);
		const prior = ctx.store.listAudit(hello.agentId).find((event) => event.eventType === "abnormal_offline");
		expect(JSON.parse(prior?.detailJson ?? "{}")).toMatchObject({ reason: "shutdown_unverified" });
		await reportGuardShutdown(ctx, guard);
		expect(ctx.store.getAgent(hello.agentId)?.protectionState).toBe("abnormal_offline");
		expect(ctx.store.getAudit(prior?.id ?? "")).toEqual(prior);
		expect(ctx.store.listAudit(hello.agentId).some((event) => event.eventType === "host_shutdown_late_report")).toBe(
			true,
		);
	});

	it("commits a live WAL alert then a continuous Guard HTTPS shutdown before suppressing normal socket close", async () => {
		const ctx = await context();
		const { socket } = await enrolled(ctx);
		const secret = Buffer.from(ctx.deviceSecret);
		const liveDetail = { source: "agent", signalOrAction: "SIGTERM" };
		const liveOccurredAt = Date.now();
		const livePayload = JSON.stringify({
			seq: 1,
			prev: "",
			agentId: hello.agentId,
			eventId: "live-before-shutdown",
			eventType: "abnormal_exit_attempt",
			occurredAt: liveOccurredAt,
			detail: { signalOrAction: "SIGTERM", source: "agent" },
		});
		const liveSignature = createHmac("sha256", secret).update("SENTINEL-AUDIT-v1\n").update(livePayload).digest("hex");
		socket.send(
			JSON.stringify({
				t: "abnormal_exit_attempt",
				eventId: "live-before-shutdown",
				signalOrAction: "SIGTERM",
				actorUser: "fixture",
				occurredAt: liveOccurredAt,
				detail: { ...liveDetail, walSequence: 1, walPrevious: "", walSignature: liveSignature },
			}),
		);
		await eventually(() => ctx.store.getWalCursor(hello.agentId)?.sequence === 1);
		const afterLive = ctx.store.getWalUsage(hello.agentId) ?? 0;
		expect(afterLive).toBeGreaterThan(0);
		const shutdown = signedGuardShutdown(
			guardSecret(ctx, hello.agentId),
			hello.agentId,
			1,
			"",
			"guard-shutdown-after-live",
		);
		const stored = await reportGuardShutdown(ctx, shutdown);
		expect(stored).toMatchObject({ eventType: "host_shutdown", severity: "info" });
		expect(ctx.store.getWalCursor(hello.agentId)).toEqual({ sequence: 1, signature: liveSignature });
		expect(ctx.store.getGuardWalCursor(hello.agentId)).toEqual({ sequence: 1, signature: shutdown.signature });
		const afterShutdown = ctx.store.getWalUsage(hello.agentId) ?? 0;
		expect(afterShutdown).toBeGreaterThan(afterLive);
		socket.close();
		await eventually(() => ctx.store.getAgent(hello.agentId)?.online === false);
		expect(ctx.store.getAgent(hello.agentId)?.protectionState).toBe("protected");
		expect(ctx.store.listAudit(hello.agentId).some((entry) => entry.eventType === "abnormal_offline")).toBe(false);
		await expect(reportGuardShutdown(ctx, shutdown)).rejects.toThrow("Replayed Guard host shutdown");

		const reconnect = await connect(ctx.url, ctx.token);
		const frames: Array<Record<string, unknown>> = [];
		reconnect.on("message", (raw) => {
			const frame: unknown = JSON.parse(raw.toString());
			if (typeof frame === "object" && frame !== null && !Array.isArray(frame))
				frames.push(frame as Record<string, unknown>);
		});
		const bootId = "boot-after-shutdown";
		const ts = Date.now();
		const nonce = randomBytes(16).toString("hex");
		const proof = createHmac("sha256", secret)
			.update(`SENTINEL-HELLO-v2|${hello.agentId}|${bootId}|${ts}|${nonce}|1|${liveSignature}`)
			.digest("hex");
		reconnect.send(
			JSON.stringify({
				...hello,
				bootId,
				syncVersion: 2,
				walTip: { sequence: 1, signature: liveSignature },
				authProof: { ts, nonce, sig: proof },
			}),
		);
		await eventually(() => frames.length >= 2);
		expect(frames[0]).toMatchObject({ t: "audit_ack", sequence: 1, signature: liveSignature });
		expect(frames[1]).toMatchObject({ t: "welcome", agentId: hello.agentId });
		expect(ctx.store.getWalUsage(hello.agentId)).toBe(afterShutdown);
		expect(ctx.store.getWalCursor(hello.agentId)).toEqual({ sequence: 1, signature: liveSignature });
		reconnect.close();
		await eventually(() => ctx.store.getAgent(hello.agentId)?.protectionState === "abnormal_offline");
		expect(ctx.store.listAudit(hello.agentId).some((entry) => entry.eventType === "abnormal_offline")).toBe(true);
	});

	it("accepts Guard's bounded signed catch-up before the Agent WS alert in the shutdown race", async () => {
		const ctx = await context();
		const { socket } = await enrolled(ctx);
		const secret = Buffer.from(ctx.deviceSecret);
		const first = signedGuardShutdown(
			guardSecret(ctx, hello.agentId),
			hello.agentId,
			1,
			"",
			"agent-shutdown-before-guard",
			{
				action: "shutdown",
				eventType: "host_shutdown",
				source: "agent",
			},
		);
		const tail = signedGuardShutdown(
			guardSecret(ctx, hello.agentId),
			hello.agentId,
			2,
			first.signature,
			"guard-shutdown-after-agent",
		);
		const outcome = await reportGuardBatch(ctx, [first, tail]);
		expect(outcome).toMatchObject({ acceptedEvents: 2, graceGranted: true });
		expect(ctx.store.getGuardWalCursor(hello.agentId)).toEqual({ sequence: 2, signature: tail.signature });
		expect(ctx.store.getWalCursor(hello.agentId)).toEqual({ sequence: 0, signature: "" });
		expect(ctx.store.getAudit(first.eventId)).toMatchObject({ severity: "info" });
		expect(ctx.store.getAudit(tail.eventId)).toMatchObject({ severity: "info" });
		const closed = new Promise<number>((resolve) => socket.once("close", (code) => resolve(code)));
		sendAgentShutdownClaim(socket, secret, hello.agentId, first.eventId, 1, "", first.occurredAt);
		expect(await closed).toBe(1008);
		await eventually(() => ctx.store.getAgent(hello.agentId)?.online === false);
		expect(ctx.store.getAgent(hello.agentId)?.protectionState).toBe("protected");
		expect(ctx.store.listAudit(hello.agentId).some((entry) => entry.eventType === "abnormal_offline")).toBe(false);
	});

	it("does not relabel an unexplained critical disconnect when a later genuine shutdown is reported", async () => {
		const ctx = await context();
		const { socket } = await enrolled(ctx);
		const shutdown = signedGuardShutdown(guardSecret(ctx, hello.agentId), hello.agentId, 1, "", "late-guard-shutdown");
		socket.close();
		await eventually(() => ctx.store.getAgent(hello.agentId)?.protectionState === "abnormal_offline");
		const critical = ctx.store.listAudit(hello.agentId).find((entry) => entry.eventType === "abnormal_offline");
		expect(critical?.severity).toBe("critical");
		await reportGuardShutdown(ctx, shutdown);
		const correction = ctx.store
			.listAudit(hello.agentId)
			.find((entry) => entry.eventType === "host_shutdown_late_report");
		expect(correction).toBeUndefined();
		expect(ctx.store.getAudit(critical?.id ?? "")).toEqual(critical);
		expect(ctx.store.getAgent(hello.agentId)?.protectionState).toBe("abnormal_offline");
	});

	it("does not correct an old shutdown claim using a different later Guard shutdown on the same boot", async () => {
		const ctx = await context();
		const { socket } = await enrolled(ctx);
		const deviceSecret = Buffer.from(ctx.deviceSecret);
		const firstClaimAt = Date.now() - 10_000;
		const claim = sendAgentShutdownClaim(
			socket,
			deviceSecret,
			hello.agentId,
			"earlier-unverified-shutdown-claim",
			1,
			"",
			firstClaimAt,
		);
		await eventually(() => ctx.store.getAudit("earlier-unverified-shutdown-claim") !== null);
		socket.close();
		await eventually(() => ctx.store.getAgent(hello.agentId)?.online === false);
		await ctx.gateway.sweepStale(Date.now() + 3_100);
		const critical = ctx.store.listAudit(hello.agentId).find((entry) => entry.eventType === "abnormal_offline");
		expect(JSON.parse(critical?.detailJson ?? "{}")).toMatchObject({ reason: "shutdown_unverified" });
		const later = signedGuardShutdown(
			guardSecret(ctx, hello.agentId),
			hello.agentId,
			1,
			"",
			"different-later-real-shutdown",
			undefined,
			claim.occurredAt + 10_000,
		);
		await reportGuardShutdown(ctx, later);
		expect(ctx.store.listAudit(hello.agentId).some((entry) => entry.eventType === "host_shutdown_late_report")).toBe(
			false,
		);
		expect(ctx.store.getAudit(critical?.id ?? "")).toEqual(critical);
		deviceSecret.fill(0);
	});

	it("marks persisted offline agents abnormal_offline when they fail to reconnect after manager start, while leaving never-connected agents clean", async () => {
		const ctx = await context();
		// Never-connected pre-enrolled agent (lastHeartbeatAt = 0)
		ctx.store.createAgent({
			id: "agent-never-connected",
			hostname: "new-host",
			displayName: "new-host",
			osType: "linux",
			osDistro: "Kylin V10",
			osArch: "amd64",
			agentVersion: "1.0.0",
			tokenId: "token-1",
			lastHeartbeatAt: 0,
			deviceSecret: randomBytes(32),
		});
		// Previously connected agent left offline after manager restart
		ctx.store.createAgent({
			id: "agent-missing-after-restart",
			hostname: "lost-host",
			displayName: "lost-host",
			osType: "windows",
			osDistro: "Windows Server 2022",
			osArch: "amd64",
			agentVersion: "1.0.0",
			tokenId: "token-1",
			lastHeartbeatAt: Date.now() - 10_000,
			deviceSecret: randomBytes(32),
		});
		await ctx.gateway.sweepStale(Date.now() + AGENT_STALE_MS + 1_000);
		expect(ctx.store.getAgent("agent-never-connected")?.protectionState).toBe("protected");
		expect(ctx.store.getAgent("agent-missing-after-restart")).toMatchObject({
			protectionState: "abnormal_offline",
			online: false,
			stale: true,
		});
		expect(
			ctx.store.listAudit("agent-missing-after-restart").some((entry) => entry.eventType === "abnormal_offline"),
		).toBe(true);
	});

	it("does not turn a persisted Agent-only shutdown claim into Guard-confirmed restart grace", async () => {
		const ctx = await context();
		ctx.store.createAgent({
			id: "agent-claim-before-restart",
			hostname: "claim-host",
			displayName: "claim-host",
			osType: "linux",
			osDistro: "Kylin V10",
			osArch: "amd64",
			agentVersion: "1.0.0",
			tokenId: "token-1",
			lastHeartbeatAt: Date.now() - 10_000,
			deviceSecret: randomBytes(32),
		});
		ctx.store.appendAudit({
			agentId: "agent-claim-before-restart",
			hostname: "claim-host",
			eventType: "host_shutdown",
			severity: "info",
			occurredAt: Date.now(),
			detailJson: '{"source":"agent","reportSource":"agent_ws"}',
		});
		await ctx.gateway.sweepStale(Date.now() + AGENT_STALE_MS + 1_000);
		expect(ctx.store.getAgent("agent-claim-before-restart")?.protectionState).toBe("abnormal_offline");
		const abnormal = ctx.store
			.listAudit("agent-claim-before-restart")
			.find((event) => event.eventType === "abnormal_offline");
		expect(JSON.parse(abnormal?.detailJson ?? "{}")).toMatchObject({ reason: "shutdown_unverified" });
	});

	it.each(["earlier-boot", ""])(
		"does not grant post-restart persisted grace to %s Guard shutdown evidence",
		async (reportedBoot) => {
			const ctx = await context();
			const secret = randomBytes(32);
			ctx.store.createAgent({
				id: "agent-persisted-boot-boundary",
				hostname: "persisted-fixture",
				displayName: "persisted-fixture",
				osType: "linux",
				osDistro: "Kylin V10",
				osArch: "amd64",
				agentVersion: "1",
				tokenId: "token-1",
				deviceSecret: secret,
				lastBootId: "current-boot",
				lastHeartbeatAt: Date.now() - 10_000,
			});
			const event = signedGuardShutdown(
				guardSecret(ctx, "agent-persisted-boot-boundary"),
				"agent-persisted-boot-boundary",
				1,
				"",
				`past-shutdown-${reportedBoot}`,
				{
					source: "guard",
					signalOrAction: "systemd shutdown",
					...(reportedBoot ? { bootId: reportedBoot } : {}),
				},
			);
			await reportGuardShutdown(ctx, event);
			await ctx.gateway.sweepStale(Date.now() + AGENT_STALE_MS + 1_000);
			expect(ctx.store.getAgent("agent-persisted-boot-boundary")?.protectionState).toBe("abnormal_offline");
			expect(auditService(ctx).getAgentDetail("agent-persisted-boot-boundary").agent.offlineReason).not.toContain(
				"宿主机正常关机",
			);
		},
	);

	it("does not reuse a prior boot's shutdown grace after a later heartbeat and unauthorized offline", async () => {
		const ctx = await context();
		const secret = randomBytes(32);
		ctx.store.createAgent({
			id: "agent-reboot-then-lost",
			hostname: "reboot-fixture",
			displayName: "reboot-fixture",
			osType: "linux",
			osDistro: "Kylin V10",
			osArch: "amd64",
			agentVersion: "1",
			tokenId: "token-1",
			deviceSecret: secret,
			lastBootId: hello.bootId,
			lastHeartbeatAt: Date.now() - 10_000,
		});
		const event = signedGuardShutdown(
			guardSecret(ctx, "agent-reboot-then-lost"),
			"agent-reboot-then-lost",
			1,
			"",
			"verified-prior-boot-shutdown",
		);
		const shutdown = await reportGuardShutdown(ctx, event);
		expect(shutdown).not.toBeNull();
		await ctx.gateway.sweepStale(Date.now() + AGENT_STALE_MS + 1_000);
		expect(ctx.store.getAgent("agent-reboot-then-lost")?.protectionState).toBe("protected");
		ctx.store.updateAgent("agent-reboot-then-lost", {
			lastBootId: "new-boot",
			lastHeartbeatAt: (shutdown?.recordedAt ?? 0) + 1,
			online: false,
			protectionState: "protected",
		});
		ctx.store.appendAudit({
			id: "unverified-shutdown-after-reboot",
			agentId: "agent-reboot-then-lost",
			hostname: "reboot-fixture",
			eventType: "host_shutdown",
			severity: "info",
			occurredAt: Date.now(),
			detailJson: '{"source":"agent","reportSource":"agent_ws"}',
		});
		expect(auditService(ctx).getAgentDetail("agent-reboot-then-lost").agent.offlineReason).toContain(
			"等待守护进程佐证",
		);
		await ctx.gateway.sweepStale(Date.now() + AGENT_STALE_MS + 7_000);
		expect(ctx.store.getAgent("agent-reboot-then-lost")?.protectionState).toBe("abnormal_offline");
		const abnormal = ctx.store
			.listAudit("agent-reboot-then-lost")
			.find((event) => event.eventType === "abnormal_offline");
		expect(JSON.parse(abnormal?.detailJson ?? "{}")).toMatchObject({ reason: "shutdown_unverified" });
	});

	it("uses a token covering index to enforce the 64-agent cap despite thousands of unrelated agents and repeat hello attempts", async () => {
		const ctx = await context();
		const other = ctx.store.createToken({ label: "unrelated", plainToken: "unrelated-token-secret" });
		const secret = Buffer.alloc(32, 7);
		const create = (id: string, tokenId: string) =>
			ctx.store.createAgent({
				id,
				hostname: id,
				displayName: id,
				osType: "linux",
				osDistro: "Fixture Linux",
				osArch: "amd64",
				agentVersion: "1.0.0",
				tokenId,
				deviceSecret: secret,
			});
		for (let index = 0; index < 1_200; index += 1) create(`unrelated-${index}`, other.id);
		for (let index = 0; index < 62; index += 1) create(`bound-${index}`, "token-1");
		expect(ctx.store.countAgentsByToken("token-1")).toBe(63);
		expect(ctx.store.countAgentsByToken(other.id)).toBe(1_200);
		const plan = ctx.db
			.prepare("EXPLAIN QUERY PLAN SELECT COUNT(*) AS total FROM check_agents WHERE token_id=?")
			.all("token-1") as Array<{ detail: string }>;
		expect(plan.some((step) => step.detail.includes("COVERING INDEX idx_agents_token"))).toBe(true);
		create("bound-64", "token-1");
		const allowed = await connect(ctx.url, ctx.token);
		const welcome = message(allowed);
		allowed.send(JSON.stringify(signedHello({ ...hello, agentId: "bound-64" }, secret)));
		expect(await welcome).toMatchObject({ t: "welcome", agentId: "bound-64" });
		expect(ctx.store.countAgentsByToken("token-1")).toBe(64);
		create("over-cap-registered", "token-1");
		const overCap = await connect(ctx.url, ctx.token);
		const overCapClosed = new Promise<number>((resolve) => overCap.once("close", (code) => resolve(code)));
		overCap.send(JSON.stringify(signedHello({ ...hello, agentId: "over-cap-registered" }, secret)));
		expect(await overCapClosed).toBe(1008);
		expect(ctx.store.getAgent("over-cap-registered")?.online).toBe(false);
		expect(ctx.store.getAgent("over-cap-registered")?.lastHelloAt).toBe(0);
		expect(ctx.store.countAgentsByToken("token-1")).toBe(65);
		for (let attempt = 0; attempt < 5; attempt += 1) {
			const denied = await connect(ctx.url, ctx.token);
			const closed = new Promise<number>((resolve) => denied.once("close", (code) => resolve(code)));
			denied.send(JSON.stringify({ ...hello, agentId: `over-cap-${attempt}` }));
			expect(await closed).toBe(1008);
			expect(ctx.store.getAgent(`over-cap-${attempt}`)).toBeNull();
		}
		expect(ctx.store.countAgentsByToken("token-1")).toBe(65);
	});
});
