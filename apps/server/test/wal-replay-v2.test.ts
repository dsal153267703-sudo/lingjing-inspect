import { createHmac, randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";
import { afterEach, expect, it, vi } from "vitest";
import { WebSocket, WebSocketServer } from "ws";
import { createAgentStore, MAX_AGENT_WAL_BYTES } from "../src/agent-store.js";
import { openDatabase } from "../src/db.js";
import { AgentGateway } from "../src/endpoint/agent-gateway.js";
import { decodeAgentUpFrame } from "../src/endpoint/agent-protocol.js";

const agentId = "wal-v2-agent";
const bootId = "wal-v2-boot";
type Event = {
	eventId: string;
	eventType: string;
	occurredAt: number;
	detail: Record<string, string>;
	signature: string;
};
type Frame = Record<string, unknown>;
const cleanups: Array<() => Promise<void>> = [];
const inboxes = new WeakMap<WebSocket, { queued: Frame[]; waiting: Array<(frame: Frame) => void> }>();

function events(
	secret: Buffer,
	count: number,
	kind: string | ((index: number) => string) = "host_shutdown",
	detail: Record<string, string> = { action: "fixture" },
): Event[] {
	const result: Event[] = [];
	let previous = "";
	for (let index = 1; index <= count; index += 1) {
		const item = {
			eventId: `wal-v2-${index}`,
			eventType: typeof kind === "function" ? kind(index) : kind,
			occurredAt: 1_700_000_000_000 + index,
			detail,
		};
		const signature = createHmac("sha256", secret)
			.update("SENTINEL-AUDIT-v1\n")
			.update(JSON.stringify({ seq: index, prev: previous, agentId, ...item }))
			.digest("hex");
		result.push({ ...item, signature });
		previous = signature;
	}
	return result;
}

function hello(secret: Buffer, all: Event[]): Frame {
	const ts = Date.now();
	const nonce = randomBytes(16).toString("hex");
	const tip = { sequence: all.length, signature: all.at(-1)?.signature ?? "" };
	const sig = createHmac("sha256", secret)
		.update(`SENTINEL-HELLO-v2|${agentId}|${bootId}|${ts}|${nonce}|${tip.sequence}|${tip.signature}`)
		.digest("hex");
	return {
		t: "hello",
		agentId,
		hostname: "fixture",
		osType: "linux",
		osDistro: "Linux",
		osArch: "amd64",
		ipAddrs: [],
		agentVersion: "1",
		guardEnabled: true,
		bootId,
		pendingAudits: [],
		syncVersion: 2,
		walTip: tip,
		authProof: { ts, nonce, sig },
	};
}

function legacyHello(secret: Buffer, all: Event[]): Frame {
	const ts = Date.now();
	const nonce = randomBytes(16).toString("hex");
	const sig = createHmac("sha256", secret)
		.update(`SENTINEL-HELLO-v1|${agentId}|${bootId}|${ts}|${nonce}`)
		.digest("hex");
	return {
		t: "hello",
		agentId,
		hostname: "fixture",
		osType: "linux",
		osDistro: "Linux",
		osArch: "amd64",
		ipAddrs: [],
		agentVersion: "1",
		guardEnabled: true,
		bootId,
		pendingAudits: all,
		authProof: { ts, nonce, sig },
	};
}

async function fixture(onAudit?: (eventType: string) => void) {
	const db = openDatabase(":memory:");
	const key = randomBytes(32);
	const secret = randomBytes(32);
	const store = createAgentStore(db, key);
	const token = "wal-v2-test-token";
	const registered = store.createToken({ label: "fixture", plainToken: token });
	store.createAgent({
		id: agentId,
		hostname: "fixture",
		displayName: "fixture",
		osType: "linux",
		osDistro: "Linux",
		osArch: "amd64",
		agentVersion: "1",
		tokenId: registered.id,
		deviceSecret: secret,
	});
	const gateway = new AgentGateway({ store, onAudit: (event) => onAudit?.(event.eventType) });
	const server = new WebSocketServer({ port: 0 });
	await new Promise<void>((resolve) => server.once("listening", resolve));
	server.on("connection", (socket) => {
		const authorized = gateway.authorizeToken(token);
		if (authorized) gateway.accept(socket, authorized);
		else socket.close();
	});
	const url = `ws://127.0.0.1:${(server.address() as AddressInfo).port}`;
	cleanups.push(async () => {
		gateway.dispose();
		for (const client of server.clients) client.terminate();
		await new Promise<void>((resolve) => server.close(() => resolve()));
		db.close();
		key.fill(0);
		secret.fill(0);
	});
	return { db, store, token, secret, url, gateway };
}

async function cursorEventually(getSequence: () => number | undefined, expected: number): Promise<void> {
	for (let retry = 0; retry < 100; retry += 1) {
		if (getSequence() === expected) return;
		await new Promise<void>((resolve) => setTimeout(resolve, 5));
	}
	throw new Error(`WAL cursor did not reach ${expected}`);
}

async function auditEventually(getAudit: () => unknown): Promise<void> {
	for (let retry = 0; retry < 100; retry += 1) {
		if (getAudit()) return;
		await new Promise<void>((resolve) => setTimeout(resolve, 5));
	}
	throw new Error("Signed live audit was not persisted");
}

function liveAlert(event: Event, sequence: number, previous: string, signature: string): Frame {
	return {
		t: "guard_alert",
		eventId: event.eventId,
		signalOrAction: "fixture",
		actorUser: "fixture",
		occurredAt: event.occurredAt,
		detail: { ...event.detail, walSequence: sequence, walPrevious: previous, walSignature: signature },
	};
}

function signedLiveAlert(secret: Buffer, event: Event, detail: Record<string, unknown>): Frame {
	const canonical = Object.fromEntries(Object.entries(detail).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
	const signature = createHmac("sha256", secret)
		.update("SENTINEL-AUDIT-v1\n")
		.update(
			JSON.stringify({
				seq: 1,
				prev: "",
				agentId,
				eventId: event.eventId,
				eventType: event.eventType,
				occurredAt: event.occurredAt,
				detail: canonical,
			}),
		)
		.digest("hex");
	return {
		...liveAlert(event, 1, "", signature),
		detail: { ...detail, walSequence: 1, walPrevious: "", walSignature: signature },
	};
}

async function connect(url: string): Promise<WebSocket> {
	const socket = new WebSocket(url);
	const inbox = { queued: [] as Frame[], waiting: [] as Array<(frame: Frame) => void> };
	inboxes.set(socket, inbox);
	socket.on("message", (raw) => {
		const value: unknown = JSON.parse(raw.toString());
		if (typeof value !== "object" || value === null || Array.isArray(value)) return;
		const frame = value as Frame;
		const waiter = inbox.waiting.shift();
		if (waiter) waiter(frame);
		else inbox.queued.push(frame);
	});
	await new Promise<void>((resolve, reject) => {
		socket.once("open", resolve);
		socket.once("error", reject);
	});
	return socket;
}

async function next(socket: WebSocket): Promise<Frame> {
	const inbox = inboxes.get(socket);
	if (!inbox) throw new Error("Missing socket inbox");
	const queued = inbox.queued.shift();
	if (queued) return queued;
	return await new Promise<Frame>((resolve, reject) => {
		const timer = setTimeout(() => {
			const index = inbox.waiting.indexOf(deliver);
			if (index >= 0) inbox.waiting.splice(index, 1);
			reject(new Error("Timed out waiting for WAL sync frame"));
		}, 3_000);
		const deliver = (frame: Frame) => {
			clearTimeout(timer);
			resolve(frame);
		};
		inbox.waiting.push(deliver);
		socket.once("close", () => {
			clearTimeout(timer);
			reject(new Error("Socket closed before WAL sync reply"));
		});
	});
}

afterEach(async () => {
	for (const close of cleanups.splice(0)) await close();
});

it("replays 1025 signed WAL events in bounded batches and resumes from durable ACK after disconnect", async () => {
	const f = await fixture();
	const all = events(f.secret, 1025);
	let socket = await connect(f.url);
	let received = next(socket);
	socket.send(JSON.stringify(hello(f.secret, all)));
	expect(await received).toMatchObject({ t: "audit_ack", sequence: 0, signature: "" });
	expect(f.store.getAgent(agentId)?.online).toBe(false);

	socket.send(JSON.stringify({ t: "audit_batch", startSequence: 1, previous: "", events: all.slice(0, 256) }));
	// Server commits the batch, but the client loses the ACK before consuming it.
	await cursorEventually(() => f.store.getWalCursor(agentId)?.sequence, 256);
	socket.terminate();

	socket = await connect(f.url);
	received = next(socket);
	socket.send(JSON.stringify(hello(f.secret, all)));
	expect(await received).toMatchObject({ t: "audit_ack", sequence: 256, signature: all[255]?.signature });
	for (let start = 256; start < all.length; start += 256) {
		const chunk = all.slice(start, start + 256);
		received = next(socket);
		socket.send(
			JSON.stringify({
				t: "audit_batch",
				startSequence: start + 1,
				previous: all[start - 1]?.signature ?? "",
				events: chunk,
			}),
		);
		expect(await received).toMatchObject({
			t: "audit_ack",
			sequence: start + chunk.length,
			signature: chunk.at(-1)?.signature,
		});
	}
	expect(await next(socket)).toMatchObject({ t: "welcome", agentId });
	expect(f.store.getAgent(agentId)?.online).toBe(true);
	expect(f.store.listAudit(agentId, { limit: 500, offset: 1000 })).toHaveLength(25);
	const plan = f.db
		.prepare(
			"EXPLAIN QUERY PLAN SELECT * FROM agent_audit_events WHERE agent_id=? AND (CASE WHEN json_valid(detail_json) THEN CAST(json_extract(detail_json,'$.walSequence') AS INTEGER) END)=? LIMIT 1",
		)
		.all(agentId, 1000) as Array<{ detail: string }>;
	expect(plan.some((step) => step.detail.includes("idx_audit_agent_walseq"))).toBe(true);
});

it("does not confuse a guard HTTP high sequence with a contiguous acknowledged cursor", async () => {
	const f = await fixture();
	const all = events(f.secret, 3);
	const last = all[2];
	if (!last) throw new Error("Missing fixture event");
	f.store.appendAudit({
		id: last.eventId,
		agentId,
		hostname: "fixture",
		eventType: last.eventType,
		severity: "info",
		occurredAt: last.occurredAt,
		detailJson: JSON.stringify({
			...last.detail,
			walSequence: 3,
			walPrevious: all[1]?.signature,
			walSignature: last.signature,
			reportSource: "guard_http",
		}),
	});
	const socket = await connect(f.url);
	let received = next(socket);
	socket.send(JSON.stringify(hello(f.secret, all)));
	expect(await received).toMatchObject({ t: "audit_ack", sequence: 0 });
	received = next(socket);
	socket.send(JSON.stringify({ t: "audit_batch", startSequence: 1, previous: "", events: all }));
	expect(await received).toMatchObject({ t: "audit_ack", sequence: 3, signature: last.signature });
	expect(await next(socket)).toMatchObject({ t: "welcome", agentId });
	expect(f.store.getWalCursor(agentId)).toEqual({ sequence: 3, signature: last.signature });
	expect(f.store.listAudit(agentId)).toHaveLength(3);
});

it("rejects a tampered v2 batch without advancing the durable cursor or admitting the agent", async () => {
	const f = await fixture();
	const all = events(f.secret, 2);
	const socket = await connect(f.url);
	const received = next(socket);
	socket.send(JSON.stringify(hello(f.secret, all)));
	expect(await received).toMatchObject({ t: "audit_ack", sequence: 0 });
	const closed = new Promise<number>((resolve) => socket.once("close", (code) => resolve(code)));
	socket.send(
		JSON.stringify({
			t: "audit_batch",
			startSequence: 1,
			previous: "",
			events: [{ ...all[0], detail: { action: "changed" } }, all[1]],
		}),
	);
	expect(await closed).toBe(1008);
	expect(f.store.getWalCursor(agentId)).toEqual({ sequence: 0, signature: "" });
	expect(f.store.listAudit(agentId)).toHaveLength(0);
	expect(f.store.getAgent(agentId)?.online).toBe(false);
});

it("rejects signed detail decimals and reserved WAL metadata before persistence", () => {
	const event = events(Buffer.alloc(32, 1), 1)[0];
	if (!event) throw new Error("Missing event");
	for (const detail of [
		{ ratio: 0.5 },
		{ walSequence: 1 },
		{ walSignature: "x" },
		{ walPrevious: "x" },
		{ reportSource: "x" },
	]) {
		expect(
			decodeAgentUpFrame(
				JSON.stringify({ t: "audit_batch", startSequence: 1, previous: "", events: [{ ...event, detail }] }),
			),
		).toBeUndefined();
	}
});

it("keeps the old audit cursor and rows intact when the persistent per-agent quota is exhausted", async () => {
	const f = await fixture();
	const all = events(f.secret, 1);
	f.db.prepare("UPDATE check_agents SET wal_ack_bytes=? WHERE id=?").run(256 * 1024 * 1024 - 4, agentId);
	const socket = await connect(f.url);
	const reply = next(socket);
	socket.send(JSON.stringify(hello(f.secret, all)));
	expect(await reply).toMatchObject({ t: "audit_ack", sequence: 0 });
	const closed = new Promise<number>((resolve) => socket.once("close", (code) => resolve(code)));
	socket.send(JSON.stringify({ t: "audit_batch", startSequence: 1, previous: "", events: all }));
	expect(await closed).toBe(1008);
	expect(f.store.getWalCursor(agentId)).toEqual({ sequence: 0, signature: "" });
	expect(f.store.listAudit(agentId)).toHaveLength(0);
});

it("does not mark a protected agent offline during a valid long WAL sync", async () => {
	const f = await fixture();
	f.store.updateAgent(agentId, { protectionState: "protected", online: false, lastHeartbeatAt: Date.now() - 50_000 });
	const all = events(f.secret, 1025);
	const socket = await connect(f.url);
	const reply = next(socket);
	socket.send(JSON.stringify(hello(f.secret, all)));
	expect(await reply).toMatchObject({ t: "audit_ack", sequence: 0 });
	await f.gateway.sweepStale(Date.now() + 40_000);
	expect(f.store.listAudit(agentId)).toHaveLength(0);
	expect(f.store.getAgent(agentId)?.protectionState).toBe("protected");
});

it("persists all 1025 high Agent WAL events but bounds replay notifications to 20 plus one summary", async () => {
	const notifications: string[] = [];
	const f = await fixture((kind) => notifications.push(kind));
	const all = events(f.secret, 1025, "abnormal_exit_attempt");
	const socket = await connect(f.url);
	let reply = next(socket);
	socket.send(JSON.stringify(hello(f.secret, all)));
	expect(await reply).toMatchObject({ t: "audit_ack", sequence: 0 });
	for (let start = 0; start < all.length; start += 256) {
		const chunk = all.slice(start, start + 256);
		reply = next(socket);
		socket.send(
			JSON.stringify({
				t: "audit_batch",
				startSequence: start + 1,
				previous: all[start - 1]?.signature ?? "",
				events: chunk,
			}),
		);
		expect(await reply).toMatchObject({ t: "audit_ack", sequence: start + chunk.length });
	}
	expect(await next(socket)).toMatchObject({ t: "welcome" });
	expect(
		[0, 500, 1000].reduce((sum, offset) => sum + f.store.listAudit(agentId, { limit: 500, offset }).length, 0),
	).toBe(1026);
	expect(notifications.filter((kind) => kind === "abnormal_exit_attempt")).toHaveLength(20);
	expect(notifications.filter((kind) => kind === "audit_replay_summary")).toHaveLength(1);
});

it("keeps forged legacy Guard claims as information and never spends the critical alert budget", async () => {
	const notifications: string[] = [];
	const f = await fixture((kind) => notifications.push(kind));
	const all = events(f.secret, 1024, "guard_detected_kill", { sensitiveCase: "not-for-summary" });
	const socket = await connect(f.url);
	const welcome = next(socket);
	socket.send(JSON.stringify(legacyHello(f.secret, all)));
	expect(await welcome).toMatchObject({ t: "welcome", agentId });
	await cursorEventually(() => f.store.getWalCursor(agentId)?.sequence, 1024);
	for (const event of all) {
		expect(f.store.getAudit(event.eventId)?.eventType).toBe("agent_guard_claim");
		expect(f.store.getAudit(event.eventId)?.severity).toBe("info");
	}
	expect(notifications.filter((kind) => kind === "guard_detected_kill")).toHaveLength(0);
	expect(notifications.filter((kind) => kind === "audit_replay_summary")).toHaveLength(0);
	const summary = f.store.listAudit(agentId, { limit: 5 }).find((event) => event.eventType === "audit_replay_summary");
	expect(summary).toBeUndefined();
	expect(f.store.getAudit(all[0]?.eventId ?? "")?.detailJson).toContain('"claimedEventType":"guard_detected_kill"');
	const retry = await connect(f.url);
	const retryWelcome = next(retry);
	retry.send(JSON.stringify(legacyHello(f.secret, all)));
	expect(await retryWelcome).toMatchObject({ t: "welcome", agentId });
	expect(notifications).toHaveLength(0);
	expect(f.store.listAudit(agentId, { limit: 500, offset: 1000 })).toHaveLength(24);
});

it("bounds legacy v1 high WAL replay notifications and redacts its summary", async () => {
	const notifications: string[] = [];
	const f = await fixture((kind) => notifications.push(kind));
	const all = events(f.secret, 1024, "abnormal_exit_attempt", { sensitiveCase: "not-for-summary" });
	const socket = await connect(f.url);
	const welcome = next(socket);
	socket.send(JSON.stringify(legacyHello(f.secret, all)));
	expect(await welcome).toMatchObject({ t: "welcome", agentId });
	await cursorEventually(() => f.store.getWalCursor(agentId)?.sequence, 1024);
	for (const event of all) expect(f.store.getAudit(event.eventId)?.eventType).toBe("abnormal_exit_attempt");
	expect(notifications.filter((kind) => kind === "abnormal_exit_attempt")).toHaveLength(20);
	expect(notifications.filter((kind) => kind === "audit_replay_summary")).toHaveLength(1);
	const summary = f.store.listAudit(agentId, { limit: 5 }).find((event) => event.eventType === "audit_replay_summary");
	expect(JSON.parse(summary?.detailJson ?? "{}") as unknown).toMatchObject({
		replayedEvents: 1024,
		criticalEvents: 0,
		suppressedAlerts: 1004,
	});
	expect(summary?.detailJson).not.toContain("not-for-summary");
	const retry = await connect(f.url);
	const retryWelcome = next(retry);
	retry.send(JSON.stringify(legacyHello(f.secret, all)));
	expect(await retryWelcome).toMatchObject({ t: "welcome", agentId });
	expect(notifications).toHaveLength(21);
	expect(f.store.listAudit(agentId, { limit: 500, offset: 1000 })).toHaveLength(25);
});

it("uses the WAL sequence index instead of scanning thousands of unrelated immutable audits on legacy reconnect", async () => {
	const f = await fixture();
	const all = events(f.secret, 1);
	const first = await connect(f.url);
	const firstWelcome = next(first);
	first.send(JSON.stringify(legacyHello(f.secret, all)));
	expect(await firstWelcome).toMatchObject({ t: "welcome", agentId });
	await cursorEventually(() => f.store.getWalCursor(agentId)?.sequence, 1);
	const usage = f.store.getWalUsage(agentId);
	for (let index = 0; index < 3_000; index += 1) {
		f.store.appendAudit({
			id: `unrelated-audit-${index}`,
			agentId,
			hostname: "fixture",
			eventType: "audit_replay_summary",
			severity: "info",
			occurredAt: Date.now() + index,
			detailJson: '{"source":"server"}',
		});
	}
	const plan = f.db
		.prepare(
			"EXPLAIN QUERY PLAN SELECT detail_json FROM agent_audit_events WHERE agent_id=? AND (CASE WHEN json_valid(detail_json) THEN CAST(json_extract(detail_json,'$.walSequence') AS INTEGER) END) IS NOT NULL ORDER BY (CASE WHEN json_valid(detail_json) THEN CAST(json_extract(detail_json,'$.walSequence') AS INTEGER) END) DESC LIMIT 1",
		)
		.all(agentId) as Array<{ detail: string }>;
	expect(plan.some((step) => step.detail.includes("idx_audit_agent_walseq"))).toBe(true);
	const scan = vi.spyOn(f.store, "listAudit").mockImplementation(() => {
		throw new Error("Legacy handshake must not scan the audit table");
	});
	try {
		const retry = await connect(f.url);
		const welcome = next(retry);
		retry.send(JSON.stringify(legacyHello(f.secret, all)));
		expect(await welcome).toMatchObject({ t: "welcome", agentId });
		const rollback = await connect(f.url);
		const closed = new Promise<number>((resolve) => rollback.once("close", (code) => resolve(code)));
		rollback.send(JSON.stringify(legacyHello(f.secret, [])));
		expect(await closed).toBe(1008);
		expect(scan).not.toHaveBeenCalled();
	} finally {
		scan.mockRestore();
	}
	expect(f.store.getWalCursor(agentId)).toEqual({ sequence: 1, signature: all[0]?.signature });
	expect(f.store.getWalUsage(agentId)).toBe(usage);
	expect(f.store.getAudit(all[0]?.eventId ?? "")?.eventType).toBe("host_shutdown");
});

it("fails closed if the indexed top WAL anchor is malformed rather than trusting an older sequence", async () => {
	const f = await fixture();
	const all = events(f.secret, 1);
	const first = await connect(f.url);
	const firstWelcome = next(first);
	first.send(JSON.stringify(legacyHello(f.secret, all)));
	expect(await firstWelcome).toMatchObject({ t: "welcome", agentId });
	await cursorEventually(() => f.store.getWalCursor(agentId)?.sequence, 1);
	f.store.appendAudit({
		id: "malformed-wal-anchor",
		agentId,
		hostname: "fixture",
		eventType: "audit_replay_summary",
		severity: "info",
		occurredAt: Date.now(),
		detailJson: '{"walSequence":"2","walSignature":"not-a-signature"}',
	});
	const retry = await connect(f.url);
	const closed = new Promise<number>((resolve) => retry.once("close", (code) => resolve(code)));
	retry.send(JSON.stringify(legacyHello(f.secret, all)));
	expect(await closed).toBe(1008);
	expect(f.store.getWalCursor(agentId)).toEqual({ sequence: 1, signature: all[0]?.signature });
});

it("does not let legacy v1 informational WAL records consume the high alert quota", async () => {
	const notifications: string[] = [];
	const f = await fixture((kind) => notifications.push(kind));
	const all = events(f.secret, 21, (index) => (index === 21 ? "abnormal_exit_attempt" : "host_shutdown"));
	const socket = await connect(f.url);
	const welcome = next(socket);
	socket.send(JSON.stringify(legacyHello(f.secret, all)));
	expect(await welcome).toMatchObject({ t: "welcome", agentId });
	await cursorEventually(() => f.store.getWalCursor(agentId)?.sequence, 21);
	for (const event of all) expect(f.store.getAudit(event.eventId)?.eventType).toBe(event.eventType);
	expect(notifications).toEqual(["abnormal_exit_attempt"]);
	expect(f.store.listAudit(agentId, { limit: 30 })).toHaveLength(21);
});

it("accepts a valid legacy signed WAL above 7 MiB while retaining the 8 MiB frame boundary", async () => {
	const f = await fixture();
	const padding = "x".repeat(1_800);
	const all = events(f.secret, 1_024, "host_shutdown", {
		evidenceA: padding,
		evidenceB: padding,
		evidenceC: padding,
		evidenceD: padding,
	});
	const addedBytes = all.reduce((sum, event) => sum + Buffer.byteLength(JSON.stringify(event)) + 1, 0);
	const frameJson = JSON.stringify(legacyHello(f.secret, all));
	expect(addedBytes).toBeGreaterThan(7 * 1024 * 1024);
	expect(Buffer.byteLength(frameJson)).toBeLessThanOrEqual(8 * 1024 * 1024);
	expect(decodeAgentUpFrame(frameJson)).toBeDefined();
	const socket = await connect(f.url);
	const welcome = next(socket);
	socket.send(frameJson);
	expect(await welcome).toMatchObject({ t: "welcome", agentId });
	expect(f.store.getWalCursor(agentId)).toEqual({ sequence: all.length, signature: all.at(-1)?.signature });
	expect(f.store.getWalUsage(agentId)).toBe(addedBytes);
	expect(f.store.getAudit(all.at(-1)?.eventId ?? "")?.eventType).toBe("host_shutdown");
}, 20_000);

it("charges a signed live alert against the persistent per-agent WAL byte budget", async () => {
	const f = await fixture();
	const event = events(f.secret, 1, "guard_detected_kill")[0];
	if (!event) throw new Error("Missing fixture event");
	f.db.prepare("UPDATE check_agents SET wal_ack_bytes=? WHERE id=?").run(MAX_AGENT_WAL_BYTES - 1, agentId);
	const socket = await connect(f.url);
	const welcome = next(socket);
	socket.send(JSON.stringify(legacyHello(f.secret, [])));
	expect(await welcome).toMatchObject({ t: "welcome", agentId });
	const closed = new Promise<number>((resolve) => socket.once("close", (code) => resolve(code)));
	socket.send(JSON.stringify(liveAlert(event, 1, "", event.signature)));
	expect(await closed).toBe(1008);
	expect(f.store.getAudit(event.eventId)).toBeNull();
	expect(f.store.getWalUsage(agentId)).toBe(MAX_AGENT_WAL_BYTES - 1);
	expect(f.store.getWalCursor(agentId)).toEqual({ sequence: 0, signature: "" });
});

it("rejects a duplicate live event ID signed at a different WAL sequence without advancing it", async () => {
	const f = await fixture();
	const event = events(f.secret, 1, "guard_detected_kill")[0];
	if (!event) throw new Error("Missing fixture event");
	const socket = await connect(f.url);
	const welcome = next(socket);
	socket.send(JSON.stringify(legacyHello(f.secret, [])));
	expect(await welcome).toMatchObject({ t: "welcome", agentId });
	socket.send(JSON.stringify(liveAlert(event, 1, "", event.signature)));
	await auditEventually(() => f.store.getAudit(event.eventId));
	const usage = f.store.getWalUsage(agentId);
	const secondSignature = createHmac("sha256", f.secret)
		.update("SENTINEL-AUDIT-v1\n")
		.update(
			JSON.stringify({
				seq: 2,
				prev: event.signature,
				agentId,
				eventId: event.eventId,
				eventType: event.eventType,
				occurredAt: event.occurredAt,
				detail: event.detail,
			}),
		)
		.digest("hex");
	const closed = new Promise<number>((resolve) => socket.once("close", (code) => resolve(code)));
	socket.send(JSON.stringify(liveAlert(event, 2, event.signature, secondSignature)));
	expect(await closed).toBe(1008);
	expect(f.store.getWalUsage(agentId)).toBe(usage);
	expect(f.store.getAudit(event.eventId)?.detailJson).toContain('"walSequence":1');
	expect(f.store.highestObservedWal(agentId)).toEqual({ sequence: 1, signature: event.signature });
});

it("rejects HMAC-valid live alerts with reserved metadata or fractional numbers before persistence", async () => {
	for (const detail of [
		{ action: "fixture", reportSource: "spoofed" },
		{ action: "fixture", ratio: 0.5 },
	]) {
		const f = await fixture();
		const event = events(f.secret, 1, "guard_detected_kill")[0];
		if (!event) throw new Error("Missing fixture event");
		const frame = signedLiveAlert(f.secret, event, detail);
		expect(decodeAgentUpFrame(JSON.stringify(frame))).toBeUndefined();
		const socket = await connect(f.url);
		const welcome = next(socket);
		socket.send(JSON.stringify(legacyHello(f.secret, [])));
		expect(await welcome).toMatchObject({ t: "welcome", agentId });
		const closed = new Promise<number>((resolve) => socket.once("close", (code) => resolve(code)));
		socket.send(JSON.stringify(frame));
		expect(await closed).toBe(1008);
		expect(f.store.getAudit(event.eventId)).toBeNull();
		expect(f.store.getWalUsage(agentId)).toBe(0);
	}
});

it("rejects a live event if a distinct Guard HTTP event already occupies the same WAL sequence", async () => {
	const f = await fixture();
	const guard = events(f.secret, 1, "guard_detected_kill")[0];
	if (!guard) throw new Error("Missing fixture guard event");
	const socket = await connect(f.url);
	const welcome = next(socket);
	socket.send(JSON.stringify(legacyHello(f.secret, [])));
	expect(await welcome).toMatchObject({ t: "welcome", agentId });
	const guardDetailJson = JSON.stringify({
		...guard.detail,
		walSequence: 1,
		walPrevious: "",
		walSignature: guard.signature,
		reportSource: "guard_http",
	});
	expect(f.store.reserveGuardWalBudget(agentId, Buffer.byteLength(guardDetailJson))).toBe(true);
	f.store.appendAudit({
		id: guard.eventId,
		agentId,
		hostname: "fixture",
		eventType: guard.eventType,
		severity: "critical",
		occurredAt: guard.occurredAt,
		detailJson: guardDetailJson,
	});
	const liveEvent = { ...guard, eventId: "different-live-event" };
	const frame = signedLiveAlert(f.secret, liveEvent, liveEvent.detail);
	expect(decodeAgentUpFrame(JSON.stringify(frame))).toBeDefined();
	const usage = f.store.getWalUsage(agentId);
	const closed = new Promise<number>((resolve) => socket.once("close", (code) => resolve(code)));
	socket.send(JSON.stringify(frame));
	expect(await closed).toBe(1008);
	expect(f.store.getAudit(liveEvent.eventId)).toBeNull();
	expect(f.store.getAudit(guard.eventId)?.eventType).toBe("guard_detected_kill");
	expect(f.store.getWalUsage(agentId)).toBe(usage);
	expect(f.store.highestObservedWal(agentId)).toEqual({ sequence: 1, signature: guard.signature });
});

it("rolls back legacy pending WAL, cursor, and notifications when its byte budget is exhausted", async () => {
	const notifications: string[] = [];
	const f = await fixture((kind) => notifications.push(kind));
	const all = events(f.secret, 1, "guard_detected_kill");
	f.db.prepare("UPDATE check_agents SET wal_ack_bytes=? WHERE id=?").run(MAX_AGENT_WAL_BYTES - 1, agentId);
	const socket = await connect(f.url);
	const closed = new Promise<number>((resolve) => socket.once("close", (code) => resolve(code)));
	socket.send(JSON.stringify(legacyHello(f.secret, all)));
	expect(await closed).toBe(1008);
	expect(f.store.getAudit(all[0]?.eventId ?? "")).toBeNull();
	expect(f.store.getWalCursor(agentId)).toEqual({ sequence: 0, signature: "" });
	expect(f.store.getWalUsage(agentId)).toBe(MAX_AGENT_WAL_BYTES - 1);
	expect(notifications).toEqual([]);
});

it("rolls back a legacy replay when its summary alone exceeds the remaining budget", async () => {
	const notifications: string[] = [];
	const f = await fixture((kind) => notifications.push(kind));
	const all = events(f.secret, 21, "abnormal_exit_attempt");
	const eventBytes = all.reduce((sum, event) => sum + Buffer.byteLength(JSON.stringify(event)) + 1, 0);
	f.db.prepare("UPDATE check_agents SET wal_ack_bytes=? WHERE id=?").run(MAX_AGENT_WAL_BYTES - eventBytes - 1, agentId);
	const socket = await connect(f.url);
	const closed = new Promise<number>((resolve) => socket.once("close", (code) => resolve(code)));
	socket.send(JSON.stringify(legacyHello(f.secret, all)));
	expect(await closed).toBe(1008);
	expect(f.store.getWalCursor(agentId)).toEqual({ sequence: 0, signature: "" });
	expect(f.store.getAudit(all[0]?.eventId ?? "")).toBeNull();
	expect(f.store.getAudit(all.at(-1)?.eventId ?? "")).toBeNull();
	expect(f.store.getWalUsage(agentId)).toBe(MAX_AGENT_WAL_BYTES - eventBytes - 1);
	expect(notifications).toEqual([]);
});

it("rolls back a v2 replay batch and its notifications when the summary exceeds the remaining budget", async () => {
	const notifications: string[] = [];
	const f = await fixture((kind) => notifications.push(kind));
	const all = events(f.secret, 21, "abnormal_exit_attempt");
	const eventBytes = all.reduce((sum, event) => sum + Buffer.byteLength(JSON.stringify(event)) + 1, 0);
	f.db.prepare("UPDATE check_agents SET wal_ack_bytes=? WHERE id=?").run(MAX_AGENT_WAL_BYTES - eventBytes - 1, agentId);
	const socket = await connect(f.url);
	const ack = next(socket);
	socket.send(JSON.stringify(hello(f.secret, all)));
	expect(await ack).toMatchObject({ t: "audit_ack", sequence: 0 });
	const closed = new Promise<number>((resolve) => socket.once("close", (code) => resolve(code)));
	socket.send(JSON.stringify({ t: "audit_batch", startSequence: 1, previous: "", events: all }));
	expect(await closed).toBe(1008);
	expect(f.store.getWalCursor(agentId)).toEqual({ sequence: 0, signature: "" });
	expect(f.store.getAudit(all[0]?.eventId ?? "")).toBeNull();
	expect(f.store.getAudit(all.at(-1)?.eventId ?? "")).toBeNull();
	expect(f.store.getWalUsage(agentId)).toBe(MAX_AGENT_WAL_BYTES - eventBytes - 1);
	expect(notifications).toEqual([]);
});

it("does not charge a v2 replay again for an already committed live WAL event", async () => {
	const f = await fixture();
	const event = events(f.secret, 1, "guard_detected_kill")[0];
	if (!event) throw new Error("Missing fixture event");
	const live = await connect(f.url);
	const welcome = next(live);
	live.send(JSON.stringify(legacyHello(f.secret, [])));
	expect(await welcome).toMatchObject({ t: "welcome", agentId });
	live.send(JSON.stringify(liveAlert(event, 1, "", event.signature)));
	await auditEventually(() => f.store.getAudit(event.eventId));
	await cursorEventually(() => f.store.getWalCursor(agentId)?.sequence, 1);
	const usage = f.store.getWalUsage(agentId);
	const replay = await connect(f.url);
	const ack = next(replay);
	replay.send(JSON.stringify(hello(f.secret, [event])));
	expect(await ack).toMatchObject({ t: "audit_ack", sequence: 1, signature: event.signature });
	expect(await next(replay)).toMatchObject({ t: "welcome", agentId });
	expect(f.store.getWalCursor(agentId)).toEqual({ sequence: 1, signature: event.signature });
	expect(f.store.getWalUsage(agentId)).toBe(usage);
	expect(f.store.listAudit(agentId)).toHaveLength(1);
});
