/** Authenticated, bounded reverse WebSocket gateway for the read-only check agent. */
import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { type RawData, WebSocket } from "ws";
import {
	type AgentAuditEvent,
	type AgentToken,
	type CheckAgent,
	type createAgentStore,
	MAX_AGENT_WAL_BYTES,
	MAX_AGENT_WAL_EVENTS,
	type WalCursor,
} from "../agent-store.js";
import { collectAllPages } from "../lib/pagination.js";
import { isPlainObject } from "../lib/text-sanitize.js";
import {
	AGENT_MAX_GLOBAL_STREAM_BYTES,
	AGENT_MAX_PROBE_STREAM_BYTES,
	AGENT_MAX_SBOM_STREAM_BYTES,
	type AgentDownFrame,
	type AgentUpFrame,
	ALL_PROBE_KEYS,
	ALL_SBOM_SCOPES,
	DEVICE_MAX_FRAME_BYTES,
	decodeAgentUpFrame,
	encodeAgentFrame,
	PendingRequests,
	StreamAssembler,
} from "./agent-protocol.js";
import { guardCorroboratesLatestClaim, isGuardConfirmedShutdown } from "./shutdown-proof.js";
import { AGENT_STALE_MS, auditEventSeverity, verifyWalSignature } from "./wal-crypto.js";

export { AGENT_STALE_MS };
export const AGENT_HEARTBEAT_MS = 10_000;
const HANDSHAKE_MS = 10_000;
const HOST_SHUTDOWN_GRACE_MS = 5 * 60_000;
const HOST_SHUTDOWN_EVIDENCE_WAIT_MS = 3_000;
const APPROVED_EXIT_GRACE_MS = 15_000;
const DEFAULT_REQUEST_MS = 30_000;
const DEFAULT_SBOM_REQUEST_MS = 120_000;
const DEFAULT_FULL_DISK_PROBE_MS = 90_000;
const DEFAULT_MAX_TOTAL_SOCKETS = 512;
const DEFAULT_MAX_SOCKETS_PER_TOKEN = 32;
const DEFAULT_MAX_PENDING_HANDSHAKES = 64;
const DEFAULT_MAX_AGENTS_PER_TOKEN = 64;
const MAX_QUEUED_FRAMES_PER_SOCKET = 64;
const DEFAULT_MAX_QUEUED_BYTES_PER_SOCKET = 16 * 1024 * 1024;
const DEFAULT_MAX_QUEUED_BYTES_TOTAL = 64 * 1024 * 1024;
const MAX_HEARTBEATS_PER_10S = 15;
const MAX_ALERTS_PER_MINUTE = 20;
const MAX_REPLAY_NOTIFICATIONS = 20;
const MAX_EXIT_VERIFY_PER_MINUTE = 15;
const DEFAULT_MAX_HANDSHAKES_PER_TOKEN_PER_MIN = 120;
const DEFAULT_MAX_HANDSHAKES_PER_AGENT_PER_MIN = 20;
const DEFAULT_MAX_ABNORMAL_AUDITS_PER_5MIN = 5;
const ABNORMAL_AUDIT_WINDOW_MS = 5 * 60_000;
const HELLO_PROOF_SKEW_MS = 5 * 60_000;
const MAX_REPLAY_NONCES = 4096;
const SCOPES = ALL_SBOM_SCOPES;
const PROBES = ALL_PROBE_KEYS;

export type AgentScope = (typeof SCOPES)[number];
export type ProbeKey = (typeof PROBES)[number];
export type AgentRequestResult = { ok: true; data: Buffer } | { ok: false; error: string };
export type AgentStore = ReturnType<typeof createAgentStore>;
type Hello = Extract<AgentUpFrame, { t: "hello" }>;
type ExitVerify = Extract<AgentUpFrame, { t: "exit_verify" }>;
type AgentAlert = Extract<AgentUpFrame, { t: "guard_alert" | "abnormal_exit_attempt" }>;
type AuditBatch = Extract<AgentUpFrame, { t: "audit_batch" }>;

export interface AgentGatewayOptions {
	store: AgentStore;
	verifyExit?: (agentId: string, frame: ExitVerify) => AgentDownFrame | Promise<AgentDownFrame>;
	onAudit?: (event: AgentAuditEvent) => void | Promise<void>;
	onPresenceChange?: (agent: CheckAgent) => void;
	onError?: (error: Error) => void;
	offlineExitEnabled?: boolean;
	maxTotalSockets?: number;
	maxSocketsPerToken?: number;
	maxPendingHandshakes?: number;
	maxAgentsPerToken?: number;
	maxGlobalStreamBytes?: number;
	maxHandshakesPerTokenPerMin?: number;
	maxHandshakesPerAgentPerMin?: number;
	maxAbnormalAuditsPer5Min?: number;
	maxQueuedBytesPerSocket?: number;
	maxQueuedBytesTotal?: number;
}

interface Session {
	socket: WebSocket;
	token: AgentToken;
	agentId?: string;
	bootId?: string;
	lastHeartbeatAt: number;
	hostShutdownUntil: number;
	hostShutdownClaimAt: number;
	exitPermitExpiresAt: number;
	exitPermitAuthId: string;
	exitPermitNonce: string;
	walSequence: number;
	walSignature: string;
	guardWalSequence: number;
	guardWalSignature: string;
	offlineMarked: boolean;
	superseded: boolean;
	revoked: boolean;
	handshakeTimer: ReturnType<typeof setTimeout>;
	serial: Promise<void>;
	queuedFrames: number;
	queuedBytes: number;
	hbWindow: number[];
	alertWindow: number[];
	exitVerifyWindow: number[];
	sync?: {
		agent: CheckAgent;
		hello: Hello;
		tip: WalCursor;
		cursor: WalCursor;
		startedAt: number;
		bytes: number;
		events: number;
		notified: number;
		critical: number;
		suppressed: number;
	};
}
interface RequestState {
	agentId: string;
	kind: "sbom" | "probe";
	totalBytes?: number;
	done: boolean;
}
interface PendingShutdown {
	session: Session;
	expiresAt: number;
}

function asText(data: RawData): string {
	if (Buffer.isBuffer(data)) return data.toString("utf8");
	if (data instanceof ArrayBuffer) return Buffer.from(data).toString("utf8");
	return Buffer.concat(data).toString("utf8");
}
function rawBytes(data: RawData): number {
	if (Buffer.isBuffer(data)) return data.length;
	if (data instanceof ArrayBuffer) return data.byteLength;
	return data.reduce((sum, chunk) => sum + chunk.length, 0);
}
function asError(error: unknown): Error {
	return error instanceof Error ? error : new Error("Agent gateway failure");
}
function object(value: unknown): Record<string, unknown> | null {
	return isPlainObject(value) ? value : null;
}
function canonicalDetail(detail: Record<string, unknown>): Record<string, unknown> {
	return Object.fromEntries(Object.entries(detail).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
}
function verifyHelloProof(
	secret: Buffer,
	agentId: string,
	bootId: string,
	proof: NonNullable<Hello["authProof"]>,
	tip?: WalCursor,
): boolean {
	const payload = tip
		? `SENTINEL-HELLO-v2|${agentId}|${bootId}|${proof.ts}|${proof.nonce}|${tip.sequence}|${tip.signature}`
		: `SENTINEL-HELLO-v1|${agentId}|${bootId}|${proof.ts}|${proof.nonce}`;
	const expected = createHmac("sha256", secret).update(payload).digest();
	const supplied = Buffer.from(proof.sig, "hex");
	return supplied.length === expected.length && timingSafeEqual(supplied, expected);
}
function withinRateLimit(timestamps: number[], now: number, windowMs: number, limit: number): boolean {
	const cutoff = now - windowMs;
	let keep = 0;
	while (keep < timestamps.length && (timestamps[keep] ?? 0) <= cutoff) keep += 1;
	if (keep > 0) timestamps.splice(0, keep);
	if (timestamps.length >= limit) return false;
	timestamps.push(now);
	return true;
}
function agentWalEventType(claimed: string): string {
	return claimed === "host_shutdown" || claimed === "abnormal_exit_attempt" ? claimed : "agent_guard_claim";
}
function guardSessionHash(store: ReturnType<typeof createAgentStore>, agentId: string): string | null {
	const nonce = store.getGuardSessionNonce(agentId);
	return nonce && /^[a-f0-9]{32}$/.test(nonce) ? createHash("sha256").update(nonce).digest("hex") : null;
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
			([key]) =>
				key !== "reportSource" &&
				key !== "walSignature" &&
				key !== "walSequence" &&
				key !== "walPrevious" &&
				key !== "claimedEventType",
		),
	);
}

export class AgentGateway {
	readonly #options: AgentGatewayOptions;
	readonly #sessions = new Map<string, Session>();
	readonly #pendingShutdown = new Map<string, PendingShutdown>();
	readonly #pendingGuardExit = new Map<string, PendingShutdown>();
	readonly #allSockets = new Set<Session>();
	readonly #pending = new PendingRequests<AgentRequestResult>();
	readonly #streams: StreamAssembler;
	readonly #requests = new Map<string, RequestState>();
	readonly #usedHelloNonces = new Map<string, number>();
	readonly #tokenHandshakeWindows = new Map<string, number[]>();
	readonly #agentHandshakeWindows = new Map<string, number[]>();
	readonly #abnormalAuditWindows = new Map<string, number[]>();
	readonly #timer: ReturnType<typeof setInterval>;
	readonly #maxTotalSockets: number;
	readonly #maxSocketsPerToken: number;
	readonly #maxPendingHandshakes: number;
	readonly #maxAgentsPerToken: number;
	readonly #maxHandshakesPerTokenPerMin: number;
	readonly #maxHandshakesPerAgentPerMin: number;
	readonly #maxAbnormalAuditsPer5Min: number;
	readonly #maxQueuedBytesPerSocket: number;
	readonly #maxQueuedBytesTotal: number;
	#queuedBytesTotal = 0;
	readonly #startedAt: number;
	#lastPersistedSweepAt = 0;
	#disposed = false;

	constructor(options: AgentGatewayOptions) {
		this.#options = options;
		this.#startedAt = Date.now();
		this.#maxTotalSockets = options.maxTotalSockets ?? DEFAULT_MAX_TOTAL_SOCKETS;
		this.#maxSocketsPerToken = options.maxSocketsPerToken ?? DEFAULT_MAX_SOCKETS_PER_TOKEN;
		this.#maxPendingHandshakes = options.maxPendingHandshakes ?? DEFAULT_MAX_PENDING_HANDSHAKES;
		this.#maxAgentsPerToken = options.maxAgentsPerToken ?? DEFAULT_MAX_AGENTS_PER_TOKEN;
		this.#maxHandshakesPerTokenPerMin = options.maxHandshakesPerTokenPerMin ?? DEFAULT_MAX_HANDSHAKES_PER_TOKEN_PER_MIN;
		this.#maxHandshakesPerAgentPerMin = options.maxHandshakesPerAgentPerMin ?? DEFAULT_MAX_HANDSHAKES_PER_AGENT_PER_MIN;
		this.#maxAbnormalAuditsPer5Min = options.maxAbnormalAuditsPer5Min ?? DEFAULT_MAX_ABNORMAL_AUDITS_PER_5MIN;
		this.#maxQueuedBytesPerSocket = options.maxQueuedBytesPerSocket ?? DEFAULT_MAX_QUEUED_BYTES_PER_SOCKET;
		this.#maxQueuedBytesTotal = options.maxQueuedBytesTotal ?? DEFAULT_MAX_QUEUED_BYTES_TOTAL;
		if (
			!Number.isSafeInteger(this.#maxQueuedBytesPerSocket) ||
			this.#maxQueuedBytesPerSocket < 1 ||
			!Number.isSafeInteger(this.#maxQueuedBytesTotal) ||
			this.#maxQueuedBytesTotal < 1
		)
			throw new Error("Invalid agent queued-byte limit");
		this.#streams = new StreamAssembler(options.maxGlobalStreamBytes ?? AGENT_MAX_GLOBAL_STREAM_BYTES);
		this.#timer = setInterval(() => {
			void this.sweepStale().catch((error: unknown) => this.#report(error));
		}, 1_000);
		this.#timer.unref();
	}

	/** The server calls this before upgrade; neither the plaintext token nor hash is echoed. */
	authorizeToken(token: string): AgentToken | null {
		return this.#disposed ? null : this.#options.store.authenticateToken(token);
	}

	/** Called only after a signed HTTP WAL segment and contiguous cursor commit together. */
	acceptSignedGuardWalCursor(
		agentId: string,
		tokenId: string,
		previous: WalCursor,
		next: WalCursor,
		grantShutdownGrace: boolean,
	): boolean {
		if (this.#disposed) return false;
		const pending = this.#pendingShutdown.get(agentId);
		const session =
			this.#sessions.get(agentId) ?? (pending && Date.now() < pending.expiresAt ? pending.session : undefined);
		const durable = this.#options.store.getGuardWalCursor(agentId);
		if (
			!session ||
			session.offlineMarked ||
			session.token.id !== tokenId ||
			session.guardWalSequence !== previous.sequence ||
			session.guardWalSignature !== previous.signature ||
			next.sequence <= previous.sequence ||
			next.sequence > previous.sequence + 128 ||
			!durable ||
			durable.sequence !== next.sequence ||
			durable.signature !== next.signature
		)
			return false;
		if (grantShutdownGrace) {
			const tail = this.#options.store.findAuditByGuardWalSequence(agentId, next.sequence);
			if (!tail || tail.eventType !== "host_shutdown") return false;
			const currentAgent = this.#options.store.getAgent(agentId);
			const currentGuardSessionNonce = this.#options.store.getGuardSessionNonce(agentId);
			let detail: unknown;
			try {
				detail = JSON.parse(tail.detailJson);
			} catch {
				return false;
			}
			const parsed = object(detail);
			if (
				!parsed ||
				parsed.source !== "guard" ||
				parsed.reportSource !== "guard_http_v2" ||
				parsed.guardKeyVersion !== 2 ||
				!currentGuardSessionNonce ||
				parsed.guardSessionNonce !== currentGuardSessionNonce ||
				parsed.guardWalSignature !== next.signature ||
				typeof parsed.bootId !== "string" ||
				!session.bootId ||
				parsed.bootId !== session.bootId ||
				currentAgent?.lastBootId !== session.bootId
			)
				return false;
		}
		// The signed permit (online or offline-code) can be consumed near its own expiry. Once an exact
		// current-session Guard confirmation arrives, only the Guard's short child-exit grace may suppress
		// disconnect alerts, preventing unbounded exit_authorized windows.
		const guardNonce = this.#options.store.getGuardSessionNonce(agentId);
		if (guardNonce) {
			for (let sequence = previous.sequence + 1; sequence <= next.sequence; sequence += 1) {
				const event = this.#options.store.findAuditByGuardWalSequence(agentId, sequence);
				if (!event || event.eventType !== "exit_authorized") continue;
				let parsed: unknown;
				try {
					parsed = JSON.parse(event.detailJson);
				} catch {
					continue;
				}
				const detail = object(parsed);
				if (
					detail?.grantConfirmed !== true ||
					detail.reportSource !== "guard_http_v2" ||
					detail.bootId !== session.bootId ||
					detail.guardSessionNonce !== guardNonce ||
					typeof detail.authId !== "string" ||
					typeof detail.permitNonce !== "string"
				)
					continue;
				const matchesOnlinePermit =
					Boolean(session.exitPermitAuthId && session.exitPermitNonce) &&
					detail.authId === session.exitPermitAuthId &&
					detail.permitNonce === session.exitPermitNonce;
				const matchesOfflineExit = detail.authId.startsWith("offline-");
				if (matchesOnlinePermit || matchesOfflineExit) {
					session.exitPermitAuthId = detail.authId;
					session.exitPermitNonce = detail.permitNonce;
					session.exitPermitExpiresAt = Date.now() + APPROVED_EXIT_GRACE_MS;
				}
			}
		}
		session.guardWalSequence = next.sequence;
		session.guardWalSignature = next.signature;
		if (grantShutdownGrace) {
			session.hostShutdownUntil = Date.now() + HOST_SHUTDOWN_GRACE_MS;
			if (pending?.session === session) {
				this.#pendingShutdown.delete(agentId);
				const updated = this.#options.store.updateAgent(agentId, { online: false, stale: false });
				if (updated) this.#presence(updated);
			}
		}
		return true;
	}

	/** A matching, current-session Guard proof ends the one-time exit grace. */
	revokeConfirmedExitWindow(
		agentId: string,
		proof: { bootId: string; authId: string; permitNonce: string; guardSessionHash: string },
	): void {
		const session = this.#sessions.get(agentId);
		if (
			!session ||
			session.bootId !== proof.bootId ||
			proof.guardSessionHash !== guardSessionHash(this.#options.store, agentId) ||
			session.exitPermitAuthId !== proof.authId ||
			session.exitPermitNonce !== proof.permitNonce
		)
			return;
		session.exitPermitExpiresAt = 0;
		session.exitPermitAuthId = "";
		session.exitPermitNonce = "";
	}

	accept(socket: WebSocket, authorizedToken: AgentToken): void {
		if (this.#disposed || this.#options.store.getToken(authorizedToken.id)?.revoked !== false) {
			socket.close(1008, "Enrollment token unavailable");
			return;
		}
		let tokenSockets = 0;
		let pendingHandshakes = 0;
		for (const existing of this.#allSockets) {
			if (existing.token.id === authorizedToken.id) tokenSockets += 1;
			if (!existing.agentId) pendingHandshakes += 1;
		}
		if (
			this.#allSockets.size >= this.#maxTotalSockets ||
			tokenSockets >= this.#maxSocketsPerToken ||
			pendingHandshakes >= this.#maxPendingHandshakes
		) {
			socket.close(1013, "Agent connection limit reached");
			return;
		}
		const session: Session = {
			socket,
			token: authorizedToken,
			lastHeartbeatAt: Date.now(),
			hostShutdownUntil: 0,
			hostShutdownClaimAt: 0,
			exitPermitExpiresAt: 0,
			exitPermitAuthId: "",
			exitPermitNonce: "",
			walSequence: 0,
			walSignature: "",
			guardWalSequence: 0,
			guardWalSignature: "",
			offlineMarked: false,
			superseded: false,
			revoked: false,
			handshakeTimer: setTimeout(() => socket.close(1008, "Hello required"), HANDSHAKE_MS),
			serial: Promise.resolve(),
			queuedFrames: 0,
			queuedBytes: 0,
			hbWindow: [],
			alertWindow: [],
			exitVerifyWindow: [],
		};
		this.#allSockets.add(session);
		socket.on("message", (raw, isBinary) => {
			const bytes = rawBytes(raw);
			if (
				session.queuedFrames >= MAX_QUEUED_FRAMES_PER_SOCKET ||
				session.queuedBytes + bytes > this.#maxQueuedBytesPerSocket ||
				this.#queuedBytesTotal + bytes > this.#maxQueuedBytesTotal
			) {
				if (socket.readyState === WebSocket.OPEN) socket.close(1009, "Agent frame queue limit exceeded");
				return;
			}
			session.queuedFrames += 1;
			session.queuedBytes += bytes;
			this.#queuedBytesTotal += bytes;
			session.serial = session.serial
				.then(async () => {
					this.#assertSessionTokenCurrent(session);
					if (isBinary) throw new Error("Binary agent frame rejected");
					const text = asText(raw);
					if (Buffer.byteLength(text) > DEVICE_MAX_FRAME_BYTES) throw new Error("Oversized agent frame");
					const frame = decodeAgentUpFrame(text);
					if (!frame) throw new Error("Invalid agent frame");
					if (session.sync) {
						if (frame.t !== "audit_batch") throw new Error("Audit sync requires a bounded batch");
						await this.#auditBatch(session, frame);
						return;
					}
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
				})
				.finally(() => {
					session.queuedFrames = Math.max(0, session.queuedFrames - 1);
					session.queuedBytes = Math.max(0, session.queuedBytes - bytes);
					this.#queuedBytesTotal = Math.max(0, this.#queuedBytesTotal - bytes);
				});
		});
		socket.on("close", () => {
			void session.serial.then(() => this.#closed(session)).catch((error: unknown) => this.#report(error));
		});
		socket.on("error", (error) => this.#report(error));
	}

	#assertSessionTokenCurrent(session: Session): void {
		if (this.#disposed || session.revoked || this.#options.store.getToken(session.token.id)?.revoked !== false)
			throw new Error("Agent enrollment token revoked");
	}

	#consumeHelloProof(
		agentId: string,
		bootId: string,
		proof: NonNullable<Hello["authProof"]>,
		tip?: WalCursor,
	): boolean {
		const now = Date.now();
		if (Math.abs(now - proof.ts) > HELLO_PROOF_SKEW_MS) return false;
		const replayKey = `${agentId}:${proof.nonce}`;
		for (const [key, expiresAt] of this.#usedHelloNonces) {
			if (expiresAt <= now) this.#usedHelloNonces.delete(key);
		}
		if (this.#usedHelloNonces.has(replayKey)) return false;
		const secret = this.#options.store.decryptDeviceSecret(agentId);
		if (!secret) return false;
		try {
			if (!verifyHelloProof(secret, agentId, bootId, proof, tip)) return false;
		} finally {
			secret.fill(0);
		}
		if (this.#usedHelloNonces.size >= MAX_REPLAY_NONCES) {
			const oldest = this.#usedHelloNonces.keys().next().value;
			if (oldest !== undefined) this.#usedHelloNonces.delete(oldest);
		}
		this.#usedHelloNonces.set(replayKey, now + HELLO_PROOF_SKEW_MS);
		return true;
	}

	#consumeWindow(map: Map<string, number[]>, key: string, now: number, windowMs: number, limit: number): boolean {
		const bucket = map.get(key) ?? [];
		const ok = withinRateLimit(bucket, now, windowMs, limit);
		map.set(key, bucket);
		if (map.size > MAX_REPLAY_NONCES) {
			const oldest = map.keys().next().value;
			if (oldest !== undefined) map.delete(oldest);
		}
		return ok;
	}

	async #hello(session: Session, frame: Hello): Promise<void> {
		const now = Date.now();
		if (
			!this.#consumeWindow(
				this.#tokenHandshakeWindows,
				session.token.id,
				now,
				60_000,
				this.#maxHandshakesPerTokenPerMin,
			)
		) {
			throw new Error("Token handshake rate limit exceeded");
		}
		const store = this.#options.store;
		if (session.token.boundAgentId && session.token.boundAgentId !== frame.agentId)
			throw new Error("Agent token is bound to another device");
		const agent = store.getAgent(frame.agentId);
		// A bearer enrollment token is not a delivery receipt for a device key. A
		// first welcome can be lost after the database commit, leaving an identity
		// whose secret the endpoint never received. Require explicit, recoverable
		// HTTP pre-enrollment instead of creating an identity from a token-only hello.
		if (!agent) throw new Error("Agent identity requires administrator pre-enrollment");
		if (agent.tokenId !== session.token.id) throw new Error("Agent identity belongs to another token");
		if (store.countAgentsByToken(session.token.id) > this.#maxAgentsPerToken)
			throw new Error("Enrollment quota exceeded for token");
		let proofVerified = false;
		if (frame.authProof) {
			if (!this.#consumeHelloProof(agent.id, frame.bootId, frame.authProof, frame.walTip)) {
				throw new Error("Invalid or replayed hello authProof");
			}
			proofVerified = true;
		}
		// Every enrolled agent possesses a unique 32-byte deviceSecret; verify authProof
		// BEFORE pending WAL replay so unauthenticated peers cannot amplify DB/HMAC work.
		if (!proofVerified) {
			throw new Error("Enrolled agent requires valid device-secret authProof");
		}
		if (frame.syncVersion !== 2 && !this.#verifyPendingAudits(agent.id, frame.pendingAudits))
			throw new Error("Invalid or rolled-back audit WAL");
		// Never spend another device's handshake allowance on a claimed agentId.
		// Token ownership and the device-secret proof must both succeed first.
		if (
			!this.#consumeWindow(this.#agentHandshakeWindows, agent.id, Date.now(), 60_000, this.#maxHandshakesPerAgentPerMin)
		) {
			throw new Error("Agent handshake rate limit exceeded");
		}
		if (frame.syncVersion === 2) {
			const tip = frame.walTip;
			if (!tip) throw new Error("Missing WAL tip");
			if (tip.sequence > MAX_AGENT_WAL_EVENTS) throw new Error("Agent WAL event quota exceeded");
			const cursor = store.getWalCursor(agent.id);
			if (!cursor) throw new Error("Missing WAL cursor");
			const observed = store.highestObservedWal(agent.id);
			if (
				tip.sequence < cursor.sequence ||
				tip.sequence < observed.sequence ||
				(tip.sequence === cursor.sequence && tip.signature !== cursor.signature) ||
				(tip.sequence === observed.sequence && tip.signature !== observed.signature)
			)
				throw new Error("Agent WAL rolled back behind persisted audit");
			clearTimeout(session.handshakeTimer);
			session.handshakeTimer = setTimeout(() => {
				if (session.socket.readyState === WebSocket.OPEN) session.socket.close(1008, "Audit sync timeout");
			}, 10 * 60_000);
			session.handshakeTimer.unref();
			session.sync = {
				agent,
				hello: frame,
				tip,
				cursor,
				startedAt: Date.now(),
				bytes: 0,
				events: 0,
				notified: 0,
				critical: 0,
				suppressed: 0,
			};
			if (!this.#send(session, { t: "audit_ack", ...cursor })) throw new Error("Unable to send WAL cursor");
			if (tip.sequence === cursor.sequence) {
				delete session.sync;
				this.#completeHello(session, frame, agent, cursor);
			}
			return;
		}
		const legacyCursor = {
			sequence: frame.pendingAudits.length,
			signature: frame.pendingAudits.at(-1)?.signature ?? "",
		};
		const notifications: AgentAuditEvent[] = [];
		let replaySummary: AgentAuditEvent | undefined;
		store.transaction(() => {
			let severe = 0;
			let critical = 0;
			let addedBytes = 0;
			for (const [index, pending] of frame.pendingAudits.entries()) {
				const storedType = agentWalEventType(pending.eventType);
				const saved = this.#recordEvent(
					agent,
					pending.eventId,
					storedType,
					pending.occurredAt,
					pending.detail,
					{
						reportSource: "pending_wal",
						walSequence: index + 1,
						walSignature: pending.signature,
						...(storedType === "agent_guard_claim" ? { claimedEventType: pending.eventType } : {}),
					},
					false,
				);
				if (!saved) continue;
				addedBytes += Buffer.byteLength(JSON.stringify(pending)) + 1;
				if (saved.severity === "critical") critical += 1;
				if (saved.severity !== "high" && saved.severity !== "critical") continue;
				severe += 1;
				if (severe <= MAX_REPLAY_NOTIFICATIONS) notifications.push(saved);
			}
			const currentCursor = store.getWalCursor(agent.id);
			if (!currentCursor) throw new Error("Missing legacy WAL cursor");
			if (addedBytes > 0 && legacyCursor.sequence <= currentCursor.sequence)
				throw new Error("Legacy WAL contains unaccounted audit events");
			if (
				legacyCursor.sequence > currentCursor.sequence &&
				!store.advanceWalCursor(agent.id, currentCursor, legacyCursor, addedBytes)
			) {
				throw new Error("Unable to persist legacy WAL cursor");
			}
			replaySummary = this.#appendReplaySummary(
				agent,
				frame.pendingAudits.length,
				critical,
				Math.max(0, severe - MAX_REPLAY_NOTIFICATIONS),
			);
		});
		for (const event of notifications) this.#notifyAudit(event);
		if (replaySummary) this.#notifyAudit(replaySummary);
		this.#completeHello(session, frame, agent, legacyCursor);
	}

	#completeHello(session: Session, frame: Hello, agent: CheckAgent, cursor: WalCursor): void {
		const store = this.#options.store;
		if (session.socket.readyState !== WebSocket.OPEN) {
			return;
		}
		const previous = this.#sessions.get(agent.id);
		if (previous && previous !== session) {
			previous.superseded = true;
			this.#failRequests(agent.id, "Agent reconnected");
			previous.socket.close(1000, "Replaced by new connection");
		}
		// A fresh hello must advance beyond any shutdown audit recorded earlier in
		// this manager clock tick without adding a scan to the handshake path.
		const helloAt = Math.max(Date.now(), agent.lastHelloAt + 1);
		const heartbeatAt = Math.max(helloAt + 1, agent.lastHeartbeatAt + 1);
		const guardHeartbeat = store.getGuardHeartbeatState(agent.id);
		const isFirstHelloAfterProvision =
			agent.lastHelloAt === 0 &&
			guardHeartbeat !== null &&
			guardHeartbeat.provisionedAt > 0 &&
			guardHeartbeat.lastReceivedAt === 0 &&
			guardHeartbeat.staleAlertedAt === 0;
		const effectiveProvisionedAt = isFirstHelloAfterProvision ? helloAt : (guardHeartbeat?.provisionedAt ?? 0);
		const guardStale =
			guardHeartbeat !== null &&
			effectiveProvisionedAt > 0 &&
			heartbeatAt - Math.max(effectiveProvisionedAt, guardHeartbeat.lastReceivedAt) >= AGENT_STALE_MS;
		const updated = store.transaction(() => {
			if (isFirstHelloAfterProvision) {
				store.armGuardHeartbeatGraceOnFirstHello(agent.id, helloAt);
			}
			const current = store.updateAgent(agent.id, {
				hostname: frame.hostname,
				osType: frame.osType,
				osDistro: frame.osDistro,
				osArch: frame.osArch,
				ipAddrs: frame.ipAddrs,
				agentVersion: frame.agentVersion,
				guardEnabled: frame.guardEnabled,
				lastBootId: frame.bootId,
				lastHeartbeatAt: heartbeatAt,
				lastHelloAt: helloAt,
				protectionState: "protected",
				online: true,
				stale: guardStale,
			});
			if (!current) throw new Error("Agent disappeared during handshake");
			store.rotateGuardSessionNonce(agent.id);
			return current;
		});
		if (!updated) throw new Error("Agent disappeared during handshake");
		this.#pendingShutdown.delete(agent.id);
		this.#pendingGuardExit.delete(agent.id);
		session.agentId = agent.id;
		session.bootId = frame.bootId;
		session.lastHeartbeatAt = updated.lastHeartbeatAt;
		session.walSequence = cursor.sequence;
		session.walSignature = cursor.signature;
		const guardCursor = store.getGuardWalCursor(agent.id);
		if (!guardCursor) throw new Error("Missing Guard WAL cursor");
		session.guardWalSequence = guardCursor.sequence;
		session.guardWalSignature = guardCursor.signature;
		this.#sessions.set(agent.id, session);
		clearTimeout(session.handshakeTimer);
		const welcome: AgentDownFrame = {
			t: "welcome",
			agentId: agent.id,
			serverTime: Date.now(),
			offlineExitEnabled: this.#options.offlineExitEnabled ?? true,
		};
		if (!this.#send(session, welcome)) throw new Error("Unable to send welcome");
		store.touchToken(session.token.id);
		this.#presence(updated);
	}

	async #auditBatch(session: Session, batch: AuditBatch): Promise<void> {
		const sync = session.sync;
		if (!sync) throw new Error("Unexpected WAL batch");
		if (Date.now() - sync.startedAt > 10 * 60_000) throw new Error("WAL sync deadline exceeded");
		if (batch.startSequence !== sync.cursor.sequence + 1 || batch.previous !== sync.cursor.signature)
			throw new Error("WAL batch does not extend acknowledged cursor");
		const endSequence = batch.startSequence + batch.events.length - 1;
		if (!Number.isSafeInteger(endSequence) || endSequence > sync.tip.sequence)
			throw new Error("WAL batch exceeds declared tip");
		const batchBytes = Buffer.byteLength(JSON.stringify(batch)) + 1;
		if (sync.events + batch.events.length > MAX_AGENT_WAL_EVENTS || sync.bytes + batchBytes > MAX_AGENT_WAL_BYTES)
			throw new Error("WAL sync session quota exceeded");
		const secret = this.#options.store.decryptDeviceSecret(sync.agent.id);
		if (!secret) throw new Error("Missing device secret for WAL sync");
		let previous = batch.previous;
		try {
			for (const [index, event] of batch.events.entries()) {
				if (event.occurredAt > Date.now() + HELLO_PROOF_SKEW_MS) throw new Error("Future WAL audit timestamp rejected");
				if (Object.values(event.detail).some((value) => typeof value === "number" && !Number.isSafeInteger(value)))
					throw new Error("Unsafe WAL audit detail rejected");
				if (
					!verifyWalSignature(secret, {
						seq: batch.startSequence + index,
						prev: previous,
						agentId: sync.agent.id,
						eventId: event.eventId,
						eventType: event.eventType,
						occurredAt: event.occurredAt,
						detail: event.detail,
						signature: event.signature,
					})
				)
					throw new Error("Invalid WAL batch HMAC");
				previous = event.signature;
			}
		} finally {
			secret.fill(0);
		}
		if (endSequence === sync.tip.sequence && previous !== sync.tip.signature)
			throw new Error("WAL batch does not reach authenticated tip");
		const store = this.#options.store;
		const saved: AgentAuditEvent[] = [];
		let replaySummary: AgentAuditEvent | undefined;
		const nextCursor = { sequence: endSequence, signature: previous };
		store.transaction(() => {
			let addedBytes = 0;
			const current = store.getWalCursor(sync.agent.id);
			if (!current || current.sequence !== sync.cursor.sequence || current.signature !== sync.cursor.signature)
				throw new Error("WAL cursor changed during sync");
			for (const [index, event] of batch.events.entries()) {
				const sequence = batch.startSequence + index;
				const storedType = agentWalEventType(event.eventType);
				const bySequence = store.findAuditByWalSequence(sync.agent.id, sequence);
				if (bySequence && bySequence.id !== event.eventId) throw new Error("Conflicting immutable WAL sequence");
				const prior = store.getAudit(event.eventId);
				if (prior) {
					const detail = originalDetail(prior.detailJson);
					const metadata = object(JSON.parse(prior.detailJson) as unknown);
					if (
						!detail ||
						!metadata ||
						prior.agentId !== sync.agent.id ||
						(prior.eventType !== storedType && prior.eventType !== event.eventType) ||
						prior.occurredAt !== event.occurredAt ||
						metadata.walSequence !== sequence ||
						metadata.walSignature !== event.signature ||
						JSON.stringify(canonicalDetail(detail)) !== JSON.stringify(canonicalDetail(event.detail))
					)
						throw new Error("Conflicting immutable WAL event");
					continue;
				}
				saved.push(
					store.appendAudit({
						id: event.eventId,
						agentId: sync.agent.id,
						hostname: sync.agent.hostname,
						eventType: storedType,
						severity: auditEventSeverity(storedType),
						detailJson: JSON.stringify({
							...event.detail,
							walSequence: sequence,
							walSignature: event.signature,
							walPrevious: index === 0 ? batch.previous : batch.events[index - 1]?.signature,
							reportSource: "pending_wal_v2",
							...(storedType === "agent_guard_claim" ? { claimedEventType: event.eventType } : {}),
						}),
						occurredAt: event.occurredAt,
					}),
				);
				addedBytes += Buffer.byteLength(JSON.stringify(event)) + 1;
			}
			if (!store.advanceWalCursor(sync.agent.id, sync.cursor, nextCursor, addedBytes))
				throw new Error("Unable to persist WAL cursor");
			if (nextCursor.sequence === sync.tip.sequence) {
				const severe = saved.filter((event) => event.severity === "high" || event.severity === "critical").length;
				const critical = sync.critical + saved.filter((event) => event.severity === "critical").length;
				const suppressed = sync.suppressed + Math.max(0, sync.notified + severe - MAX_REPLAY_NOTIFICATIONS);
				replaySummary = this.#appendReplaySummary(sync.agent, sync.events + batch.events.length, critical, suppressed);
			}
		});
		sync.cursor = nextCursor;
		sync.events += batch.events.length;
		sync.bytes += batchBytes;
		for (const event of saved) {
			if (event.severity !== "high" && event.severity !== "critical") continue;
			if (event.severity === "critical") sync.critical += 1;
			if (sync.notified < MAX_REPLAY_NOTIFICATIONS) {
				this.#notifyAudit(event);
				sync.notified += 1;
			} else {
				sync.suppressed += 1;
			}
		}
		if (replaySummary) this.#notifyAudit(replaySummary);
		if (!this.#send(session, { t: "audit_ack", ...nextCursor })) throw new Error("Unable to send WAL ACK");
		if (nextCursor.sequence === sync.tip.sequence) {
			delete session.sync;
			this.#completeHello(session, sync.hello, sync.agent, nextCursor);
		}
	}

	#verifyPendingAudits(agentId: string, pending: Hello["pendingAudits"]): boolean {
		const store = this.#options.store;
		const secret = store.decryptDeviceSecret(agentId);
		if (!secret) return false;
		try {
			// The old scan selected the maximum positive persisted WAL sequence.
			// The indexed lookup returns that same anchor for valid records and rejects
			// malformed top records instead of silently trusting an older anchor.
			const anchor = store.highestObservedWal(agentId);
			if (
				anchor.sequence > pending.length ||
				(anchor.sequence > 0 && pending[anchor.sequence - 1]?.signature !== anchor.signature)
			)
				return false;
			let previous = "";
			const seen = new Set<string>();
			const maxAllowedOccurredAt = Date.now() + HELLO_PROOF_SKEW_MS;
			for (const [index, event] of pending.entries()) {
				if (seen.has(event.eventId)) return false;
				seen.add(event.eventId);
				if (event.occurredAt > maxAllowedOccurredAt) return false;
				if (Object.values(event.detail).some((value) => typeof value === "number" && !Number.isSafeInteger(value)))
					return false;
				const prior = store.getAudit(event.eventId);
				const priorDetail = prior ? originalDetail(prior.detailJson) : null;
				if (
					prior &&
					(!priorDetail ||
						prior.agentId !== agentId ||
						(prior.eventType !== agentWalEventType(event.eventType) && prior.eventType !== event.eventType) ||
						prior.occurredAt !== event.occurredAt ||
						JSON.stringify(canonicalDetail(priorDetail)) !== JSON.stringify(canonicalDetail(event.detail)))
				)
					return false;
				if (
					!verifyWalSignature(secret, {
						seq: index + 1,
						prev: previous,
						agentId,
						eventId: event.eventId,
						eventType: event.eventType,
						occurredAt: event.occurredAt,
						detail: event.detail,
						signature: event.signature,
					})
				)
					return false;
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
		const now = Date.now();
		switch (frame.t) {
			case "hb": {
				if (!withinRateLimit(session.hbWindow, now, 10_000, MAX_HEARTBEATS_PER_10S))
					throw new Error("Heartbeat rate limit exceeded");
				session.lastHeartbeatAt = Math.max(now, session.lastHeartbeatAt + 1);
				const guardHeartbeat = this.#options.store.getGuardHeartbeatState(agentId);
				const guardStale =
					guardHeartbeat !== null &&
					guardHeartbeat.provisionedAt > 0 &&
					now - Math.max(guardHeartbeat.provisionedAt, guardHeartbeat.lastReceivedAt) >= AGENT_STALE_MS;
				const updated = this.#options.store.updateAgent(agentId, {
					lastHeartbeatAt: session.lastHeartbeatAt,
					online: true,
					stale: guardStale,
				});
				if (updated) this.#presence(updated);
				return;
			}
			case "sbom_report": {
				const request = this.#requests.get(frame.reqId);
				if (
					!request ||
					request.agentId !== agentId ||
					request.kind !== "sbom" ||
					request.totalBytes !== undefined ||
					frame.totalBytes > AGENT_MAX_SBOM_STREAM_BYTES
				)
					throw new Error("Unexpected or oversized SBOM report");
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
				const limitBytes =
					request.kind === "probe"
						? AGENT_MAX_PROBE_STREAM_BYTES
						: Math.max(1, Math.min(request.totalBytes ?? AGENT_MAX_SBOM_STREAM_BYTES, AGENT_MAX_SBOM_STREAM_BYTES));
				const pushed = this.#streams.push(frame.reqId, frame.seq, frame.b64, { limitBytes });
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
				const maxAllowed = request.kind === "probe" ? AGENT_MAX_PROBE_STREAM_BYTES : AGENT_MAX_SBOM_STREAM_BYTES;
				const bytes = this.#streams.bytesOf(frame.reqId);
				if (
					!request.done ||
					bytes === undefined ||
					bytes > maxAllowed ||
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
				if (!withinRateLimit(session.exitVerifyWindow, now, 60_000, MAX_EXIT_VERIFY_PER_MINUTE))
					throw new Error("Exit verification rate limit exceeded");
				const reply = this.#options.verifyExit
					? await this.#options.verifyExit(agentId, frame)
					: { t: "exit_denied" as const, reqId: frame.reqId, reason: "Exit approval is unavailable" };
				this.#assertSessionTokenCurrent(session);
				if (reply.t !== "exit_approved" && reply.t !== "exit_denied")
					throw new Error("Invalid exit verification reply");
				if (reply.reqId !== frame.reqId) throw new Error("Mismatched exit verification reply");
				if (!this.#send(session, reply)) {
					throw new Error("Unable to send exit verification reply");
				}
				if (reply.t === "exit_approved") {
					session.exitPermitExpiresAt = reply.exitPermit.expiresAt;
					session.exitPermitAuthId = reply.exitPermit.authId;
					session.exitPermitNonce = reply.exitPermit.nonce;
				}
				return;
			}
			case "abnormal_exit_attempt":
			case "guard_alert":
				if (!withinRateLimit(session.alertWindow, now, 60_000, MAX_ALERTS_PER_MINUTE))
					throw new Error("Alert rate limit exceeded");
				await this.#alert(session, frame);
				return;
		}
	}

	async #alert(session: Session, frame: AgentAlert): Promise<void> {
		const agentId = session.agentId;
		const agent = agentId ? this.#options.store.getAgent(agentId) : null;
		if (!agent) throw new Error("Agent disappeared during audit");
		if (frame.occurredAt > Date.now() + HELLO_PROOF_SKEW_MS) {
			throw new Error("Alert timestamp exceeds allowed clock skew");
		}
		const { walSequence, walPrevious, walSignature, ...detail } = frame.detail;
		const hostShutdown = frame.t === "guard_alert" && detail.eventType === "host_shutdown" && detail.source === "agent";
		const explicitGuardType =
			frame.t === "guard_alert" && (detail.eventType === "tamper_detected" || detail.eventType === "abnormal_offline")
				? detail.eventType
				: null;
		const eventType = hostShutdown
			? "host_shutdown"
			: explicitGuardType
				? explicitGuardType
				: frame.t === "guard_alert"
					? "guard_detected_kill"
					: "abnormal_exit_attempt";
		const storedEventType = frame.t === "guard_alert" && !hostShutdown ? "agent_guard_claim" : eventType;
		if (walSequence === undefined && walPrevious === undefined && walSignature === undefined) {
			throw new Error("Unsigned live audit alert rejected");
		}
		if (
			typeof walSequence !== "number" ||
			!Number.isSafeInteger(walSequence) ||
			walSequence > MAX_AGENT_WAL_EVENTS ||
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
				!verifyWalSignature(secret, {
					seq: walSequence,
					prev: walPrevious,
					agentId: agent.id,
					eventId: frame.eventId,
					eventType,
					occurredAt: frame.occurredAt,
					detail,
					signature: walSignature,
				})
			)
				throw new Error("Invalid live audit WAL signature");
		} finally {
			secret.fill(0);
		}
		let saved: AgentAuditEvent | null = null;
		this.#options.store.transaction(() => {
			const currentCursor = this.#options.store.getWalCursor(agent.id);
			if (
				!currentCursor ||
				currentCursor.sequence !== session.walSequence ||
				currentCursor.signature !== session.walSignature
			)
				throw new Error("Live audit does not extend the durable WAL cursor");
			const bySequence = this.#options.store.findAuditByWalSequence(agent.id, walSequence);
			if (bySequence && bySequence.id !== frame.eventId) throw new Error("Conflicting immutable WAL sequence");
			const metadata = {
				reportSource: "agent_ws",
				walSequence,
				walSignature,
				...(storedEventType === "agent_guard_claim" ? { claimedEventType: eventType } : {}),
			};
			saved = this.#recordEvent(agent, frame.eventId, storedEventType, frame.occurredAt, detail, metadata, false);
			if (saved) {
				const persistedBytes = Buffer.byteLength(JSON.stringify({ ...detail, ...metadata }));
				if (!this.#options.store.reserveAgentAuditBudget(agent.id, persistedBytes))
					throw new Error("Agent live audit quota exceeded");
			}
			if (
				!this.#options.store.advanceWalCursor(
					agent.id,
					currentCursor,
					{ sequence: walSequence, signature: walSignature },
					0,
				)
			)
				throw new Error("Unable to persist live audit WAL cursor");
		});
		session.walSequence = walSequence;
		session.walSignature = walSignature;
		if (saved && frame.t !== "guard_alert") this.#notifyAudit(saved);
		if (hostShutdown) {
			// A signed Agent claim is not independent Guard evidence. Defer a close only
			// briefly while the Guard's separate HTTPS report can catch up.
			session.hostShutdownClaimAt = Date.now();
		} else {
			this.#presence(agent);
		}
	}

	#appendReplaySummary(
		agent: CheckAgent,
		replayedEvents: number,
		criticalEvents: number,
		suppressedAlerts: number,
	): AgentAuditEvent | undefined {
		if (suppressedAlerts <= 0) return undefined;
		const detailJson = JSON.stringify({
			replayedEvents,
			criticalEvents,
			suppressedAlerts,
			offlineReason: `审计补报 ${replayedEvents} 条，其中严重事件 ${criticalEvents} 条；已汇总 ${suppressedAlerts} 条通知`,
		});
		if (!this.#options.store.reserveAgentAuditBudget(agent.id, Buffer.byteLength(detailJson)))
			throw new Error("Agent audit quota exceeded by replay summary");
		return this.#options.store.appendAudit({
			agentId: agent.id,
			hostname: agent.hostname,
			eventType: "audit_replay_summary",
			severity: "high",
			detailJson,
			occurredAt: Date.now(),
		});
	}

	#recordEvent(
		agent: CheckAgent,
		eventId: string,
		eventType: string,
		occurredAt: number,
		detail: Record<string, unknown>,
		metadata: Record<string, unknown>,
		notify = true,
	): AgentAuditEvent | null {
		const prior = this.#options.store.getAudit(eventId);
		if (prior) {
			const priorDetail = originalDetail(prior.detailJson);
			const priorMetadata = object(JSON.parse(prior.detailJson) as unknown);
			if (
				!priorDetail ||
				!priorMetadata ||
				prior.agentId !== agent.id ||
				(prior.eventType !== eventType &&
					!(
						eventType === "agent_guard_claim" &&
						prior.eventType === metadata.claimedEventType &&
						priorMetadata.reportSource === metadata.reportSource
					)) ||
				prior.occurredAt !== occurredAt ||
				priorMetadata.walSequence !== metadata.walSequence ||
				priorMetadata.walSignature !== metadata.walSignature ||
				JSON.stringify(canonicalDetail(priorDetail)) !== JSON.stringify(canonicalDetail(detail))
			)
				throw new Error("Audit event ID conflicts with immutable event");
			return null;
		}
		const saved = this.#options.store.appendAudit({
			id: eventId,
			agentId: agent.id,
			hostname: agent.hostname,
			eventType,
			severity: auditEventSeverity(eventType),
			detailJson: JSON.stringify({ ...detail, ...metadata }),
			occurredAt,
		});
		if (notify) this.#notifyAudit(saved);
		return saved;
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
		if (
			agent.protectionState === "exit_authorized" &&
			session.exitPermitExpiresAt > 0 &&
			now >= session.exitPermitExpiresAt
		) {
			this.#options.store.updateAgent(agentId, { protectionState: "protected" });
		}
		if (
			now < session.hostShutdownUntil ||
			(agent.protectionState === "exit_authorized" &&
				(session.exitPermitExpiresAt === 0 || now < session.exitPermitExpiresAt))
		) {
			const updated = this.#options.store.updateAgent(agentId, { online: false, stale: false });
			if (updated) this.#presence(updated);
			return;
		}
		if (agent.protectionState === "protected" && now < session.exitPermitExpiresAt) {
			// A delivered permit is not authorization. Wait briefly for the independent
			// Guard WAL, then alert if it never arrives.
			this.#pendingGuardExit.set(agentId, { session, expiresAt: now + 3_000 });
			const updated = this.#options.store.updateAgent(agentId, { online: false, stale: false });
			if (updated) this.#presence(updated);
			return;
		}
		if (session.hostShutdownClaimAt > 0 && now - session.hostShutdownClaimAt <= HOST_SHUTDOWN_EVIDENCE_WAIT_MS) {
			this.#pendingShutdown.set(agentId, { session, expiresAt: now + HOST_SHUTDOWN_EVIDENCE_WAIT_MS });
			const updated = this.#options.store.updateAgent(agentId, { online: false, stale: false });
			if (updated) this.#presence(updated);
			return;
		}
		await this.#markAbnormal(session, "websocket_closed");
	}

	async #markAbnormal(
		session: Session,
		reason: "websocket_closed" | "heartbeat_stale" | "shutdown_unverified" | "exit_unverified",
	): Promise<void> {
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
			const now = Date.now();
			const shouldEmitAudit = this.#consumeWindow(
				this.#abnormalAuditWindows,
				agentId,
				now,
				ABNORMAL_AUDIT_WINDOW_MS,
				this.#maxAbnormalAuditsPer5Min,
			);
			const saved = shouldEmitAudit
				? this.#options.store.appendAudit({
						agentId,
						hostname: agent.hostname,
						eventType: "abnormal_offline",
						severity: "critical",
						detailJson: JSON.stringify({
							reason,
							bootId: session.bootId,
							guardSessionHash: guardSessionHash(this.#options.store, agentId),
							lastHeartbeatAt: session.lastHeartbeatAt,
							detectedAt: now,
							...(reason === "shutdown_unverified"
								? { offlineReason: "终端申报关机，但守护进程未能在限定时间内完成独立佐证，离线待核实" }
								: reason === "exit_unverified"
									? { offlineReason: "终端收到退出许可后断连，但独立守护进程未在限定时间内签名确认，按异常退出处理" }
									: {}),
						}),
						occurredAt: now,
					})
				: null;
			const updated = this.#options.store.updateAgent(agentId, {
				protectionState: "abnormal_offline",
				online: false,
				stale: true,
			});
			if (!updated) throw new Error("Unable to mark agent abnormal_offline");
			this.#presence(updated);
			if (saved) this.#notifyAudit(saved);
		} catch (error) {
			session.offlineMarked = false;
			throw error;
		}
	}

	/** Public for deterministic tests; production performs the same check every second. */
	async sweepStale(now = Date.now()): Promise<void> {
		for (const [agentId, session] of this.#sessions) {
			if (session.exitPermitExpiresAt === 0 || now < session.exitPermitExpiresAt) continue;
			const agent = this.#options.store.getAgent(agentId);
			if (agent?.protectionState !== "exit_authorized") continue;
			const restored = this.#options.store.updateAgent(agentId, { protectionState: "protected" });
			if (restored) this.#presence(restored);
			session.exitPermitExpiresAt = 0;
			session.exitPermitAuthId = "";
			session.exitPermitNonce = "";
		}
		for (const [agentId, pending] of this.#pendingGuardExit) {
			if (now < pending.expiresAt) continue;
			this.#pendingGuardExit.delete(agentId);
			if (this.#sessions.has(agentId)) continue;
			const agent = this.#options.store.getAgent(agentId);
			if (agent?.protectionState === "exit_authorized") continue;
			await this.#markAbnormal(pending.session, "exit_unverified");
		}
		// Agent hello/hb is not evidence that its independent Guard is still alive.
		// A durable one-shot claim avoids duplicate critical alerts across manager restarts.
		for (const [agentId] of this.#sessions) {
			const agent = this.#options.store.getAgent(agentId);
			const guard = this.#options.store.getGuardHeartbeatState(agentId);
			if (!agent || !guard || guard.provisionedAt === 0 || !agent.online || agent.protectionState !== "protected")
				continue;
			const lastProofAt = Math.max(guard.provisionedAt, guard.lastReceivedAt);
			if (now - lastProofAt < AGENT_STALE_MS) continue;
			const saved = this.#options.store.transaction(() => {
				if (!this.#options.store.claimGuardHeartbeatStale(agentId, now, now - AGENT_STALE_MS)) return null;
				return this.#options.store.appendAudit({
					agentId,
					hostname: agent.hostname,
					eventType: "guard_heartbeat_stale",
					severity: "critical",
					occurredAt: now,
					detailJson: JSON.stringify({
						reason: "independent_guard_heartbeat_missing",
						lastGuardHeartbeatAt: guard.lastReceivedAt,
						lastAgentHeartbeatAt: agent.lastHeartbeatAt,
					}),
				});
			});
			if (saved) {
				const updated = this.#options.store.getAgent(agentId);
				if (updated) this.#presence(updated);
				this.#notifyAudit(saved);
			}
		}
		for (const [agentId, pending] of this.#pendingShutdown) {
			if (now < pending.expiresAt) continue;
			this.#pendingShutdown.delete(agentId);
			if (this.#sessions.has(agentId) || pending.session.hostShutdownUntil > now) continue;
			await this.#markAbnormal(pending.session, "shutdown_unverified");
		}
		for (const session of this.#sessions.values()) {
			const agentId = session.agentId;
			if (!agentId || session.offlineMarked || now - session.lastHeartbeatAt < AGENT_STALE_MS) continue;
			const agent = this.#options.store.getAgent(agentId);
			if (
				agent?.protectionState === "exit_authorized" &&
				session.exitPermitExpiresAt > 0 &&
				now >= session.exitPermitExpiresAt
			) {
				this.#options.store.updateAgent(agentId, { protectionState: "protected" });
			}
			if (
				session.hostShutdownClaimAt > 0 &&
				now - session.hostShutdownClaimAt <= HOST_SHUTDOWN_EVIDENCE_WAIT_MS &&
				now >= session.hostShutdownUntil
			) {
				this.#sessions.delete(agentId);
				this.#failRequests(agentId, "Agent heartbeat stale during shutdown verification");
				this.#pendingShutdown.set(agentId, {
					session,
					expiresAt: session.hostShutdownClaimAt + HOST_SHUTDOWN_EVIDENCE_WAIT_MS,
				});
				const updated = this.#options.store.updateAgent(agentId, { online: false, stale: false });
				if (updated) this.#presence(updated);
				session.socket.terminate();
				continue;
			}
			if (
				now >= session.hostShutdownUntil &&
				!(
					agent?.protectionState === "exit_authorized" &&
					(session.exitPermitExpiresAt === 0 || now < session.exitPermitExpiresAt)
				)
			)
				await this.#markAbnormal(session, "heartbeat_stale");
			session.socket.terminate();
		}
		// Any previously-connected agent left offline without an authorized exit (e.g. failed to
		// reconnect after manager restart, or did not return within the host-shutdown grace window)
		// must also be explicitly marked abnormal_offline.
		if (
			!this.#disposed &&
			now - this.#startedAt >= AGENT_STALE_MS &&
			Math.abs(now - this.#lastPersistedSweepAt) >= 5_000
		) {
			this.#lastPersistedSweepAt = now;
			await this.#sweepPersistedOffline(now);
		}
	}

	async #sweepPersistedOffline(now: number): Promise<void> {
		const store = this.#options.store;
		for (const agent of collectAllPages((offset) => store.listAgents({ limit: 200, offset }))) {
			if (this.#sessions.has(agent.id)) continue;
			if (this.#pendingShutdown.has(agent.id)) continue;
			if (this.#pendingGuardExit.has(agent.id)) continue;
			if ([...this.#allSockets].some((session) => session.sync?.agent.id === agent.id)) continue;
			if (agent.online || agent.protectionState !== "protected" || agent.lastHeartbeatAt <= 0) continue;
			const recent = store.listAudit(agent.id, { limit: 10 });
			const guardSessionNonce = store.getGuardSessionNonce(agent.id) ?? "";
			const latestClaim = recent.find(
				(ev) => ev.eventType === "host_shutdown" && !isGuardConfirmedShutdown(ev, agent.lastBootId, guardSessionNonce),
			);
			const latestShutdown = recent.find(
				(ev) =>
					isGuardConfirmedShutdown(ev, agent.lastBootId, guardSessionNonce) &&
					ev.recordedAt >= agent.lastHeartbeatAt &&
					guardCorroboratesLatestClaim(ev, latestClaim),
			);
			if (
				latestShutdown &&
				now >= latestShutdown.recordedAt &&
				now - latestShutdown.recordedAt < HOST_SHUTDOWN_GRACE_MS &&
				Math.abs(latestShutdown.recordedAt - latestShutdown.occurredAt) <= HOST_SHUTDOWN_GRACE_MS &&
				agent.lastHeartbeatAt <= latestShutdown.recordedAt
			) {
				continue;
			}
			const unverifiedClaim =
				!latestShutdown &&
				latestClaim &&
				latestClaim.recordedAt + 1 >= agent.lastHeartbeatAt &&
				now - latestClaim.recordedAt <= HOST_SHUTDOWN_GRACE_MS;
			const reason = latestShutdown
				? "host_shutdown_not_recovered"
				: unverifiedClaim
					? "shutdown_unverified"
					: "reconnect_timeout_after_manager_start";
			const shouldEmitAudit = this.#consumeWindow(
				this.#abnormalAuditWindows,
				agent.id,
				now,
				ABNORMAL_AUDIT_WINDOW_MS,
				this.#maxAbnormalAuditsPer5Min,
			);
			const saved = shouldEmitAudit
				? store.appendAudit({
						agentId: agent.id,
						hostname: agent.hostname,
						eventType: "abnormal_offline",
						severity: "critical",
						detailJson: JSON.stringify({
							reason,
							bootId: agent.lastBootId,
							guardSessionHash: guardSessionHash(store, agent.id),
							lastHeartbeatAt: agent.lastHeartbeatAt,
							detectedAt: now,
							offlineReason: latestShutdown
								? "宿主机关机或重启后超时未恢复在线"
								: unverifiedClaim
									? "关机申报未获得当前启动周期的有效守护佐证，离线待核实"
									: "未获管理端授权离线且超时未重连",
						}),
						occurredAt: now,
					})
				: null;
			const updated = store.updateAgent(agent.id, {
				protectionState: "abnormal_offline",
				online: false,
				stale: true,
			});
			if (updated) this.#presence(updated);
			if (saved) this.#notifyAudit(saved);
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

	collectSbom(agentId: string, scopes: string[], timeoutMs = DEFAULT_SBOM_REQUEST_MS): Promise<AgentRequestResult> {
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
		timeoutMs?: number,
	): Promise<AgentRequestResult> {
		if (!PROBES.some((allowed) => allowed === probeKey))
			return Promise.resolve({ ok: false, error: "Invalid read-only probe" });
		const effectiveTimeoutMs =
			timeoutMs ??
			(probeKey === "file_indicator_check" || probeKey === "config_audit" || probeKey === "software_inventory_search"
				? DEFAULT_FULL_DISK_PROBE_MS
				: DEFAULT_REQUEST_MS);
		return this.#request(
			agentId,
			{
				t: "readonly_probe",
				reqId: randomUUID(),
				probeKey: probeKey as ProbeKey,
				params: params as Extract<AgentDownFrame, { t: "readonly_probe" }>["params"],
				timeoutMs: effectiveTimeoutMs,
			},
			"probe",
			effectiveTimeoutMs,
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
		for (const session of this.#allSockets) {
			if (session.token.id !== tokenId) continue;
			// Mark synchronously: queued frames drain before the socket close handler,
			// and must not mutate audit/WAL state after administrator revocation.
			session.revoked = true;
			session.socket.terminate();
		}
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
		this.#pendingShutdown.clear();
		this.#pendingGuardExit.clear();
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
