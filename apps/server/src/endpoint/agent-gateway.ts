/** Authenticated, bounded reverse WebSocket gateway for the read-only check agent. */
import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { type RawData, WebSocket } from "ws";
import type { AgentAuditEvent, AgentToken, CheckAgent, createAgentStore } from "../agent-store.js";
import {
	type AgentDownFrame,
	type AgentUpFrame,
	DEVICE_MAX_FRAME_BYTES,
	DEVICE_MAX_STREAM_BYTES,
	decodeAgentUpFrame,
	encodeAgentFrame,
	PendingRequests,
	StreamAssembler,
} from "./agent-protocol.js";

export const AGENT_HEARTBEAT_MS = 10_000;
export const AGENT_STALE_MS = 35_000;
const HANDSHAKE_MS = 10_000;
const HOST_SHUTDOWN_GRACE_MS = 5 * 60_000;
const DEFAULT_REQUEST_MS = 30_000;
const SCOPES = ["os_pkg", "java_jar", "python_pip", "node_npm", "ports_procs"] as const;
const PROBES = ["process_cmdlines", "service_version", "config_grep", "port_listen_check"] as const;

export type AgentScope = (typeof SCOPES)[number];
export type ProbeKey = (typeof PROBES)[number];
export type AgentRequestResult = { ok: true; data: Buffer } | { ok: false; error: string };
export type AgentStore = ReturnType<typeof createAgentStore>;
type Hello = Extract<AgentUpFrame, { t: "hello" }>;
type ExitVerify = Extract<AgentUpFrame, { t: "exit_verify" }>;
type AgentAlert = Extract<AgentUpFrame, { t: "guard_alert" | "abnormal_exit_attempt" }>;

export interface AgentGatewayOptions {
	store: AgentStore;
	verifyExit?: (agentId: string, frame: ExitVerify) => AgentDownFrame | Promise<AgentDownFrame>;
	onAudit?: (event: AgentAuditEvent) => void | Promise<void>;
	onPresenceChange?: (agent: CheckAgent) => void;
	onError?: (error: Error) => void;
	offlineExitEnabled?: boolean;
}

interface Session {
	socket: WebSocket;
	token: AgentToken;
	agentId?: string;
	lastHeartbeatAt: number;
	hostShutdownUntil: number;
	exitPermitExpiresAt: number;
	walSequence: number;
	walSignature: string;
	offlineMarked: boolean;
	superseded: boolean;
	handshakeTimer: ReturnType<typeof setTimeout>;
	serial: Promise<void>;
}
interface RequestState {
	agentId: string;
	kind: "sbom" | "probe";
	totalBytes?: number;
	done: boolean;
}

function asText(data: RawData): string {
	if (Buffer.isBuffer(data)) return data.toString("utf8");
	if (data instanceof ArrayBuffer) return Buffer.from(data).toString("utf8");
	return Buffer.concat(data).toString("utf8");
}
function asError(error: unknown): Error {
	return error instanceof Error ? error : new Error("Agent gateway failure");
}
function object(value: unknown): Record<string, unknown> | null {
	return typeof value === "object" && value !== null && !Array.isArray(value)
		? (value as Record<string, unknown>)
		: null;
}
function canonicalDetail(detail: Record<string, unknown>): Record<string, unknown> {
	return Object.fromEntries(Object.entries(detail).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
}
function signedPayload(
	agentId: string,
	sequence: number,
	previous: string,
	event: { eventId: string; eventType: string; occurredAt: number; detail: Record<string, unknown> },
): string {
	// Go encoding/json escapes HTML punctuation and sorts map keys; field order is fixed by its signedFields struct.
	return JSON.stringify({
		seq: sequence,
		prev: previous,
		agentId,
		eventId: event.eventId,
		eventType: event.eventType,
		occurredAt: event.occurredAt,
		detail: canonicalDetail(event.detail),
	}).replace(/[<>&\u2028\u2029]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`);
}
function verifyWalSignature(secret: Buffer, payload: string, signature: string): boolean {
	const expected = createHmac("sha256", secret).update("SENTINEL-AUDIT-v1\n").update(payload).digest();
	const supplied = Buffer.from(signature, "hex");
	return supplied.length === expected.length && timingSafeEqual(supplied, expected);
}
function severity(eventType: string): AgentAuditEvent["severity"] {
	if (eventType === "guard_detected_kill" || eventType === "abnormal_offline" || eventType === "tamper_detected")
		return "critical";
	if (eventType === "abnormal_exit_attempt" || eventType === "offline_exit_reported") return "high";
	if (eventType === "exit_code_wrong") return "medium";
	return "info";
}
function originalDetail(detailJson: string): Record<string, unknown> | null {
	let parsed: unknown;
	try {
		parsed = JSON.parse(detailJson);
	} catch {
		return null;
	}
	const value = object(parsed);
	if (!value) return null;
	return Object.fromEntries(
		Object.entries(value).filter(
			([key]) => key !== "reportSource" && key !== "walSignature" && key !== "walSequence" && key !== "walPrevious",
		),
	);
}

export class AgentGateway {
	readonly #options: AgentGatewayOptions;
	readonly #sessions = new Map<string, Session>();
	readonly #allSockets = new Set<Session>();
	readonly #pending = new PendingRequests<AgentRequestResult>();
	readonly #streams = new StreamAssembler();
	readonly #requests = new Map<string, RequestState>();
	readonly #timer: ReturnType<typeof setInterval>;
	#disposed = false;

	constructor(options: AgentGatewayOptions) {
		this.#options = options;
		this.#timer = setInterval(() => {
			void this.sweepStale().catch((error: unknown) => this.#report(error));
		}, 1_000);
		this.#timer.unref();
	}

	/** The server calls this before upgrade; neither the plaintext token nor hash is echoed. */
	authorizeToken(token: string): AgentToken | null {
		return this.#disposed ? null : this.#options.store.authenticateToken(token);
	}

	accept(socket: WebSocket, authorizedToken: AgentToken): void {
		if (this.#disposed || this.#options.store.getToken(authorizedToken.id)?.revoked !== false) {
			socket.close(1008, "Enrollment token unavailable");
			return;
		}
		const session: Session = {
			socket,
			token: authorizedToken,
			lastHeartbeatAt: Date.now(),
			hostShutdownUntil: 0,
			exitPermitExpiresAt: 0,
			walSequence: 0,
			walSignature: "",
			offlineMarked: false,
			superseded: false,
			handshakeTimer: setTimeout(() => socket.close(1008, "Hello required"), HANDSHAKE_MS),
			serial: Promise.resolve(),
		};
		this.#allSockets.add(session);
		socket.on("message", (raw, isBinary) => {
			session.serial = session.serial
				.then(async () => {
					if (isBinary) throw new Error("Binary agent frame rejected");
					const text = asText(raw);
					if (Buffer.byteLength(text) > DEVICE_MAX_FRAME_BYTES) throw new Error("Oversized agent frame");
					const frame = decodeAgentUpFrame(text);
					if (!frame) throw new Error("Invalid agent frame");
					if (!session.agentId) {
						if (frame.t !== "hello") throw new Error("Hello required");
						await this.#hello(session, frame);
						return;
					}
					if (this.#sessions.get(session.agentId) !== session) return;
					if (frame.t === "hello") throw new Error("Duplicate hello");
					await this.#frame(session, frame);
				})
				.catch((error: unknown) => {
					this.#report(error);
					if (socket.readyState === WebSocket.OPEN) socket.close(1008, "Invalid agent frame");
				});
		});
		socket.on("close", () => {
			void session.serial.then(() => this.#closed(session)).catch((error: unknown) => this.#report(error));
		});
		socket.on("error", (error) => this.#report(error));
	}

	async #hello(session: Session, frame: Hello): Promise<void> {
		const store = this.#options.store;
		let agent = store.getAgent(frame.agentId);
		if (agent && agent.tokenId !== session.token.id) throw new Error("Agent identity belongs to another token");
		if (!agent && frame.pendingAudits.length) throw new Error("Unenrolled agent cannot submit signed audit WAL");
		if (agent && !this.#verifyPendingAudits(agent.id, frame.pendingAudits))
			throw new Error("Invalid or rolled-back audit WAL");
		// The first secret is provisioned through welcome and never appears in list/detail APIs.
		const firstSecret = agent ? undefined : randomBytes(32);
		if (!agent && firstSecret) {
			agent = store.createAgent({
				id: frame.agentId,
				hostname: frame.hostname,
				displayName: frame.hostname,
				osType: frame.osType,
				osDistro: frame.osDistro,
				osArch: frame.osArch,
				ipAddrs: frame.ipAddrs,
				agentVersion: frame.agentVersion,
				guardEnabled: frame.guardEnabled,
				lastBootId: frame.bootId,
				tokenId: session.token.id,
				deviceSecret: firstSecret,
			});
		}
		if (!agent) throw new Error("Unable to enroll agent");
		for (const [index, pending] of frame.pendingAudits.entries()) {
			await this.#recordEvent(agent, pending.eventId, pending.eventType, pending.occurredAt, pending.detail, {
				reportSource: "pending_wal",
				walSequence: index + 1,
				walSignature: pending.signature,
			});
		}
		if (session.socket.readyState !== WebSocket.OPEN) {
			if (firstSecret) {
				firstSecret.fill(0);
				store.deleteAgent(agent.id);
			}
			return;
		}
		const previous = this.#sessions.get(agent.id);
		if (previous && previous !== session) {
			previous.superseded = true;
			this.#failRequests(agent.id, "Agent reconnected");
			previous.socket.close(1000, "Replaced by new connection");
		}
		const updated = store.updateAgent(agent.id, {
			hostname: frame.hostname,
			osType: frame.osType,
			osDistro: frame.osDistro,
			osArch: frame.osArch,
			ipAddrs: frame.ipAddrs,
			agentVersion: frame.agentVersion,
			guardEnabled: frame.guardEnabled,
			lastBootId: frame.bootId,
			lastHeartbeatAt: Date.now(),
			protectionState: "protected",
			online: true,
			stale: false,
		});
		if (!updated) throw new Error("Agent disappeared during handshake");
		session.agentId = agent.id;
		session.lastHeartbeatAt = updated.lastHeartbeatAt;
		session.walSequence = frame.pendingAudits.length;
		session.walSignature = frame.pendingAudits.at(-1)?.signature ?? "";
		this.#sessions.set(agent.id, session);
		clearTimeout(session.handshakeTimer);
		const welcome: AgentDownFrame = {
			t: "welcome",
			agentId: agent.id,
			serverTime: Date.now(),
			offlineExitEnabled: this.#options.offlineExitEnabled ?? true,
			...(firstSecret ? { deviceSecret: firstSecret.toString("base64") } : {}),
		};
		const sent = this.#send(session, welcome, () => {
			if (firstSecret && this.#sessions.get(agent.id) === session) store.deleteAgent(agent.id);
		});
		firstSecret?.fill(0);
		if (!sent) {
			if (firstSecret) store.deleteAgent(agent.id);
			throw new Error("Unable to send welcome");
		}
		this.#presence(updated);
	}

	#verifyPendingAudits(agentId: string, pending: Hello["pendingAudits"]): boolean {
		const store = this.#options.store;
		const secret = store.decryptDeviceSecret(agentId);
		if (!secret) return false;
		try {
			let anchorSequence = 0;
			let anchorSignature = "";
			for (let offset = 0; ; offset += 500) {
				const page = store.listAudit(agentId, { limit: 500, offset });
				for (const audit of page) {
					const detail = object(JSON.parse(audit.detailJson) as unknown);
					if (
						detail &&
						typeof detail.walSequence === "number" &&
						Number.isSafeInteger(detail.walSequence) &&
						detail.walSequence > anchorSequence &&
						typeof detail.walSignature === "string"
					) {
						anchorSequence = detail.walSequence;
						anchorSignature = detail.walSignature;
					}
				}
				if (page.length < 500) break;
			}
			if (
				anchorSequence > pending.length ||
				(anchorSequence > 0 && pending[anchorSequence - 1]?.signature !== anchorSignature)
			)
				return false;
			let previous = "";
			const seen = new Set<string>();
			for (const [index, event] of pending.entries()) {
				if (seen.has(event.eventId)) return false;
				seen.add(event.eventId);
				if (Object.values(event.detail).some((value) => typeof value === "number" && !Number.isSafeInteger(value)))
					return false;
				const prior = store.getAudit(event.eventId);
				const priorDetail = prior ? originalDetail(prior.detailJson) : null;
				if (
					prior &&
					(!priorDetail ||
						prior.agentId !== agentId ||
						prior.eventType !== event.eventType ||
						prior.occurredAt !== event.occurredAt ||
						JSON.stringify(canonicalDetail(priorDetail)) !== JSON.stringify(canonicalDetail(event.detail)))
				)
					return false;
				const payload = signedPayload(agentId, index + 1, previous, event);
				if (!verifyWalSignature(secret, payload, event.signature)) return false;
				previous = event.signature;
			}
			return true;
		} catch {
			return false;
		} finally {
			secret.fill(0);
		}
	}

	async #frame(session: Session, frame: Exclude<AgentUpFrame, Hello>): Promise<void> {
		const agentId = session.agentId;
		if (!agentId) return;
		switch (frame.t) {
			case "hb": {
				session.lastHeartbeatAt = Date.now();
				const updated = this.#options.store.updateAgent(agentId, {
					lastHeartbeatAt: session.lastHeartbeatAt,
					online: true,
					stale: false,
				});
				if (updated) this.#presence(updated);
				return;
			}
			case "sbom_report": {
				const request = this.#requests.get(frame.reqId);
				if (!request || request.agentId !== agentId || request.kind !== "sbom" || request.totalBytes !== undefined)
					throw new Error("Unexpected SBOM report");
				request.totalBytes = frame.totalBytes;
				return;
			}
			case "data": {
				const request = this.#requests.get(frame.reqId);
				if (
					!request ||
					request.agentId !== agentId ||
					request.done ||
					(request.kind === "sbom" && request.totalBytes === undefined)
				)
					throw new Error("Unexpected agent data");
				const pushed = this.#streams.push(frame.reqId, frame.seq, frame.b64);
				if (!pushed.ok) throw new Error(pushed.error);
				request.done = frame.done;
				return;
			}
			case "result": {
				const request = this.#requests.get(frame.reqId);
				if (!request || request.agentId !== agentId) throw new Error("Unexpected agent result");
				this.#requests.delete(frame.reqId);
				if (!frame.ok) {
					this.#streams.discard(frame.reqId);
					this.#pending.fail(frame.reqId, { ok: false, error: frame.error ?? "Agent request failed" });
					return;
				}
				const bytes = this.#streams.bytesOf(frame.reqId);
				if (
					!request.done ||
					bytes === undefined ||
					bytes > DEVICE_MAX_STREAM_BYTES ||
					(request.kind === "sbom" && bytes !== request.totalBytes)
				) {
					this.#streams.discard(frame.reqId);
					throw new Error("Incomplete agent stream");
				}
				const data = this.#streams.take(frame.reqId);
				this.#pending.fail(frame.reqId, { ok: true, data: data ?? Buffer.alloc(0) });
				return;
			}
			case "exit_verify": {
				const reply = this.#options.verifyExit
					? await this.#options.verifyExit(agentId, frame)
					: { t: "exit_denied" as const, reqId: frame.reqId, reason: "Exit approval is unavailable" };
				if (reply.t !== "exit_approved" && reply.t !== "exit_denied")
					throw new Error("Invalid exit verification reply");
				if (reply.reqId !== frame.reqId) throw new Error("Mismatched exit verification reply");
				if (
					!this.#send(session, reply, () => {
						if (reply.t === "exit_approved") this.#options.store.updateAgent(agentId, { protectionState: "protected" });
					})
				) {
					if (reply.t === "exit_approved") this.#options.store.updateAgent(agentId, { protectionState: "protected" });
					throw new Error("Unable to send exit verification reply");
				}
				if (reply.t === "exit_approved") session.exitPermitExpiresAt = reply.exitPermit.expiresAt;
				return;
			}
			case "abnormal_exit_attempt":
			case "guard_alert":
				await this.#alert(session, frame);
				return;
		}
	}

	async #alert(session: Session, frame: AgentAlert): Promise<void> {
		const agentId = session.agentId;
		const agent = agentId ? this.#options.store.getAgent(agentId) : null;
		if (!agent) throw new Error("Agent disappeared during audit");
		const { walSequence, walPrevious, walSignature, ...detail } = frame.detail;
		const hostShutdown = frame.t === "guard_alert" && detail.eventType === "host_shutdown" && detail.source === "agent";
		const eventType = hostShutdown
			? "host_shutdown"
			: frame.t === "guard_alert"
				? "guard_detected_kill"
				: "abnormal_exit_attempt";
		const signed = walSequence !== undefined || walPrevious !== undefined || walSignature !== undefined;
		if (signed) {
			if (
				typeof walSequence !== "number" ||
				!Number.isSafeInteger(walSequence) ||
				walSequence !== session.walSequence + 1 ||
				typeof walPrevious !== "string" ||
				walPrevious !== session.walSignature ||
				typeof walSignature !== "string" ||
				!/^[a-f0-9]{64}$/.test(walSignature)
			)
				throw new Error("Invalid live audit WAL chain");
			const secret = this.#options.store.decryptDeviceSecret(agent.id);
			if (!secret) throw new Error("Missing device secret");
			try {
				if (
					!verifyWalSignature(
						secret,
						signedPayload(agent.id, walSequence, walPrevious, {
							eventId: frame.eventId,
							eventType,
							occurredAt: frame.occurredAt,
							detail,
						}),
						walSignature,
					)
				)
					throw new Error("Invalid live audit WAL signature");
			} finally {
				secret.fill(0);
			}
			session.walSequence = walSequence;
			session.walSignature = walSignature;
		} else if (hostShutdown) {
			throw new Error("Unsigned host shutdown cannot suppress offline alert");
		}
		await this.#recordEvent(
			agent,
			frame.eventId,
			eventType,
			frame.occurredAt,
			signed ? detail : { ...detail, signalOrAction: frame.signalOrAction, actorUser: frame.actorUser },
			{ reportSource: "agent_ws", ...(signed ? { walSequence, walSignature } : {}) },
		);
		if (hostShutdown) session.hostShutdownUntil = Date.now() + HOST_SHUTDOWN_GRACE_MS;
	}

	async #recordEvent(
		agent: CheckAgent,
		eventId: string,
		eventType: string,
		occurredAt: number,
		detail: Record<string, unknown>,
		metadata: Record<string, unknown>,
	): Promise<void> {
		const prior = this.#options.store.getAudit(eventId);
		if (prior) {
			const priorDetail = originalDetail(prior.detailJson);
			if (
				!priorDetail ||
				prior.agentId !== agent.id ||
				prior.eventType !== eventType ||
				prior.occurredAt !== occurredAt ||
				JSON.stringify(canonicalDetail(priorDetail)) !== JSON.stringify(canonicalDetail(detail))
			)
				throw new Error("Audit event ID conflicts with immutable event");
			return;
		}
		const saved = this.#options.store.appendAudit({
			id: eventId,
			agentId: agent.id,
			hostname: agent.hostname,
			eventType,
			severity: severity(eventType),
			detailJson: JSON.stringify({ ...detail, ...metadata }),
			occurredAt,
		});
		this.#notifyAudit(saved);
	}

	#notifyAudit(event: AgentAuditEvent): void {
		try {
			void Promise.resolve(this.#options.onAudit?.(event)).catch((error: unknown) => this.#report(error));
		} catch (error) {
			this.#report(error);
		}
	}

	#send(session: Session, frame: AgentDownFrame, onFailure?: () => void): boolean {
		if (session.socket.readyState !== WebSocket.OPEN || session.socket.bufferedAmount > DEVICE_MAX_FRAME_BYTES)
			return false;
		const encoded = encodeAgentFrame(frame);
		if (!encoded.ok) return false;
		try {
			session.socket.send(encoded.text, (error) => {
				if (!error) return;
				this.#report(error);
				try {
					onFailure?.();
				} catch (failure) {
					this.#report(failure);
				}
				session.socket.terminate();
			});
			return true;
		} catch (error) {
			this.#report(error);
			return false;
		}
	}

	async #closed(session: Session): Promise<void> {
		clearTimeout(session.handshakeTimer);
		this.#allSockets.delete(session);
		const agentId = session.agentId;
		if (!agentId || this.#sessions.get(agentId) !== session) return;
		this.#sessions.delete(agentId);
		this.#failRequests(agentId, "Agent disconnected");
		if (this.#disposed || session.superseded) return;
		const agent = this.#options.store.getAgent(agentId);
		if (!agent) return;
		const now = Date.now();
		if (agent.protectionState === "exit_authorized" && now >= session.exitPermitExpiresAt) {
			this.#options.store.updateAgent(agentId, { protectionState: "protected" });
		}
		if (
			now < session.hostShutdownUntil ||
			(agent.protectionState === "exit_authorized" && now < session.exitPermitExpiresAt)
		) {
			const updated = this.#options.store.updateAgent(agentId, { online: false, stale: false });
			if (updated) this.#presence(updated);
			return;
		}
		await this.#markAbnormal(session, "websocket_closed");
	}

	async #markAbnormal(session: Session, reason: "websocket_closed" | "heartbeat_stale"): Promise<void> {
		const agentId = session.agentId;
		if (!agentId || session.offlineMarked) return;
		const agent = this.#options.store.getAgent(agentId);
		if (!agent) return;
		if (agent.protectionState !== "protected") {
			const updated = this.#options.store.updateAgent(agentId, { online: false, stale: true });
			if (updated) this.#presence(updated);
			return;
		}
		session.offlineMarked = true;
		try {
			const saved = this.#options.store.appendAudit({
				agentId,
				hostname: agent.hostname,
				eventType: "abnormal_offline",
				severity: "critical",
				detailJson: JSON.stringify({ reason, lastHeartbeatAt: session.lastHeartbeatAt, detectedAt: Date.now() }),
				occurredAt: Date.now(),
			});
			const updated = this.#options.store.updateAgent(agentId, {
				protectionState: "abnormal_offline",
				online: false,
				stale: true,
			});
			if (!updated) throw new Error("Unable to mark agent abnormal_offline");
			this.#presence(updated);
			this.#notifyAudit(saved);
		} catch (error) {
			session.offlineMarked = false;
			throw error;
		}
	}

	/** Public for deterministic tests; production performs the same check every second. */
	async sweepStale(now = Date.now()): Promise<void> {
		for (const session of this.#sessions.values()) {
			const agentId = session.agentId;
			if (!agentId || session.offlineMarked || now - session.lastHeartbeatAt < AGENT_STALE_MS) continue;
			const agent = this.#options.store.getAgent(agentId);
			if (agent?.protectionState === "exit_authorized" && now >= session.exitPermitExpiresAt) {
				this.#options.store.updateAgent(agentId, { protectionState: "protected" });
			}
			if (
				now >= session.hostShutdownUntil &&
				!(agent?.protectionState === "exit_authorized" && now < session.exitPermitExpiresAt)
			)
				await this.#markAbnormal(session, "heartbeat_stale");
			session.socket.terminate();
		}
	}

	#failRequests(agentId: string, error: string): void {
		this.#pending.failAgent(agentId, { ok: false, error });
		for (const [reqId, request] of this.#requests) {
			if (request.agentId !== agentId) continue;
			this.#requests.delete(reqId);
			this.#streams.discard(reqId);
		}
	}

	#request(
		agentId: string,
		frame: AgentDownFrame,
		kind: "sbom" | "probe",
		timeoutMs: number,
	): Promise<AgentRequestResult> {
		const session = this.#sessions.get(agentId);
		if (!session || session.offlineMarked || session.socket.readyState !== WebSocket.OPEN)
			return Promise.resolve({ ok: false, error: "Agent is offline" });
		if ([...this.#requests.values()].some((request) => request.agentId === agentId))
			return Promise.resolve({ ok: false, error: "Agent is busy" });
		if (
			!Number.isSafeInteger(timeoutMs) ||
			timeoutMs < 1 ||
			timeoutMs > 300_000 ||
			(frame.t !== "sbom_collect" && frame.t !== "readonly_probe")
		)
			return Promise.resolve({ ok: false, error: "Invalid agent request" });
		return new Promise((resolve) => {
			this.#requests.set(frame.reqId, { agentId, kind, done: false });
			this.#pending.add(frame.reqId, agentId, {
				timeoutMs,
				timeoutValue: { ok: false, error: "Agent request timed out" },
				resolve,
				onTimeout: () => {
					this.#requests.delete(frame.reqId);
					this.#streams.discard(frame.reqId);
				},
			});
			if (!this.#send(session, frame)) {
				this.#requests.delete(frame.reqId);
				this.#streams.discard(frame.reqId);
				this.#pending.fail(frame.reqId, { ok: false, error: "Agent request could not be sent" });
			}
		});
	}

	collectSbom(agentId: string, scopes: string[], timeoutMs = DEFAULT_REQUEST_MS): Promise<AgentRequestResult> {
		if (
			!scopes.length ||
			scopes.length > SCOPES.length ||
			new Set(scopes).size !== scopes.length ||
			!scopes.every((scope) => SCOPES.some((allowed) => allowed === scope))
		)
			return Promise.resolve({ ok: false, error: "Invalid SBOM scopes" });
		return this.#request(
			agentId,
			{ t: "sbom_collect", reqId: randomUUID(), scopes: scopes as AgentScope[] },
			"sbom",
			timeoutMs,
		);
	}

	executeReadOnly(
		agentId: string,
		probeKey: string,
		params: Record<string, unknown>,
		timeoutMs = DEFAULT_REQUEST_MS,
	): Promise<AgentRequestResult> {
		if (!PROBES.some((allowed) => allowed === probeKey))
			return Promise.resolve({ ok: false, error: "Invalid read-only probe" });
		return this.#request(
			agentId,
			{
				t: "readonly_probe",
				reqId: randomUUID(),
				probeKey: probeKey as ProbeKey,
				params: params as Extract<AgentDownFrame, { t: "readonly_probe" }>["params"],
				timeoutMs,
			},
			"probe",
			timeoutMs,
		);
	}

	sendExitGrant(agentId: string, notice: Extract<AgentDownFrame, { t: "exit_grant_notice" }>): boolean {
		const session = this.#sessions.get(agentId);
		return session ? this.#send(session, notice) : false;
	}

	online(agentId: string): boolean {
		const session = this.#sessions.get(agentId);
		return !!session && !session.offlineMarked && session.socket.readyState === WebSocket.OPEN;
	}

	disconnectToken(tokenId: string): void {
		for (const session of this.#allSockets) if (session.token.id === tokenId) session.socket.terminate();
	}

	dispose(): void {
		if (this.#disposed) return;
		this.#disposed = true;
		clearInterval(this.#timer);
		for (const session of this.#allSockets) {
			clearTimeout(session.handshakeTimer);
			session.socket.terminate();
		}
		this.#allSockets.clear();
		for (const agentId of this.#sessions.keys()) {
			this.#failRequests(agentId, "Gateway stopped");
			const updated = this.#options.store.updateAgent(agentId, { online: false, stale: false });
			if (updated) this.#presence(updated);
		}
		this.#sessions.clear();
		this.#streams.clear();
		this.#pending.clear();
	}

	#report(error: unknown): void {
		this.#options.onError?.(asError(error));
	}

	#presence(agent: CheckAgent): void {
		try {
			this.#options.onPresenceChange?.(agent);
		} catch (error) {
			this.#report(error);
		}
	}
}
