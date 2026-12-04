import { createHmac, randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { WebSocket, WebSocketServer } from "ws";
import { createAgentStore } from "../src/agent-store.ts";
import { openDatabase } from "../src/db.ts";
import { AGENT_STALE_MS, AgentGateway } from "../src/endpoint/agent-gateway.ts";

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

async function context() {
	const db = openDatabase(":memory:");
	const store = createAgentStore(db, randomBytes(32));
	const token = "enrollment-token-secret";
	store.createToken({ id: "token-1", label: "test", plainToken: token });
	const recorded: string[] = [];
	const gateway = new AgentGateway({
		store,
		onAudit: (event) => {
			recorded.push(event.eventType);
		},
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
	const value = { db, store, token, recorded, gateway, server, url: `ws://127.0.0.1:${port}` };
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
	socket.send(JSON.stringify(hello));
	const welcome = await pending;
	expect(welcome.t).toBe("welcome");
	return { socket, welcome };
}

async function eventually(predicate: () => boolean): Promise<void> {
	for (let attempt = 0; attempt < 100; attempt += 1) {
		if (predicate()) return;
		await new Promise((resolve) => setTimeout(resolve, 10));
	}
	throw new Error("Expected asynchronous state was not reached");
}

afterEach(async () => {
	for (const ctx of contexts.splice(0)) {
		ctx.gateway.dispose();
		await new Promise<void>((resolve) => ctx.server.close(() => resolve()));
		ctx.db.close();
	}
});

describe("reverse agent gateway", () => {
	it("rejects an invalid enrollment token without registering an agent", async () => {
		const ctx = await context();
		const socket = await connect(ctx.url, "invalid-token");
		const closed = new Promise<number>((resolve) => socket.once("close", (code) => resolve(code)));
		expect(await closed).toBe(1008);
		expect(ctx.store.getAgent(hello.agentId)).toBeNull();
	});

	it("authenticates enrollment and sends the first AES-encrypted per-device secret only in welcome", async () => {
		const ctx = await context();
		const { socket, welcome } = await enrolled(ctx);
		const encoded = welcome.deviceSecret;
		expect(typeof encoded).toBe("string");
		const secret = Buffer.from(encoded as string, "base64");
		expect(secret).toHaveLength(32);
		const disk = ctx.db.prepare("SELECT device_secret_enc FROM check_agents WHERE id=?").get(hello.agentId) as {
			device_secret_enc: string;
		};
		expect(disk.device_secret_enc).not.toContain(encoded as string);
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

	it("replays an authentic Go-format WAL once and handles an ordered SBOM stream", async () => {
		const ctx = await context();
		const first = await enrolled(ctx);
		const secret = Buffer.from(first.welcome.deviceSecret as string, "base64");
		first.socket.close();
		await eventually(() => ctx.store.getAgent(hello.agentId)?.protectionState === "abnormal_offline");
		const detail = { action: "kill", source: "guard" };
		const event = { eventId: "event-1", eventType: "guard_detected_kill", occurredAt: Date.now(), detail };
		const canonical = JSON.stringify({ seq: 1, prev: "", agentId: hello.agentId, ...event });
		const signature = createHmac("sha256", secret).update("SENTINEL-AUDIT-v1\n").update(canonical).digest("hex");
		const socket = await connect(ctx.url, ctx.token);
		const pending = message(socket);
		socket.send(JSON.stringify({ ...hello, pendingAudits: [{ ...event, signature }] }));
		const welcome = await pending;
		expect(welcome.t).toBe("welcome");
		expect(welcome).not.toHaveProperty("deviceSecret");
		await eventually(() => ctx.store.getAudit(event.eventId) !== null);
		expect(ctx.store.getAudit(event.eventId)?.eventType).toBe("guard_detected_kill");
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

	it("accepts a signed host_shutdown without a false abnormal-offline alarm", async () => {
		const ctx = await context();
		const { socket, welcome } = await enrolled(ctx);
		const secret = Buffer.from(welcome.deviceSecret as string, "base64");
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
		expect(ctx.store.listAudit(hello.agentId).map((entry) => entry.eventType)).toEqual(["host_shutdown"]);
	});
});
