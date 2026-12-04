/** Endpoint-only WebSocket frames and bounded transport primitives. */
import { isIP } from "node:net";
import { z } from "zod";

export const DEVICE_MAX_FRAME_BYTES = 8 * 1024 * 1024;
export const DEVICE_MAX_STREAM_BYTES = 256 * 1024 * 1024;
export const DEVICE_PUSH_CHUNK_BYTES = 512 * 1024;

const id = z
	.string()
	.min(1)
	.max(160)
	.regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]*$/);
const name = z.string().min(1).max(256);
const description = z.string().min(1).max(2048);
const timestamp = z.number().int().nonnegative();
const signature = z.string().regex(/^[a-f0-9]{64}$/);
const code = z.string().regex(/^[0-9]{8}$/);
const challenge = z.string().regex(/^[A-Z0-9]{6}$/);
const detailValue = z.union([z.string().max(2048), z.number().finite(), z.boolean(), z.null()]);
const details = z.record(id, detailValue).refine((value) => Object.keys(value).length <= 32);
const base64 = z
	.string()
	.max(DEVICE_MAX_FRAME_BYTES)
	.refine((value) => value.length % 4 === 0 && Buffer.from(value, "base64").toString("base64") === value);
const auditKind = z.enum([
	"abnormal_exit_attempt",
	"guard_detected_kill",
	"abnormal_offline",
	"exit_code_wrong",
	"exit_authorized",
	"offline_exit_reported",
	"host_shutdown",
	"tamper_detected",
]);
const pendingAudit = z.strictObject({
	eventId: id,
	eventType: auditKind,
	occurredAt: timestamp,
	detail: details,
	signature,
});
const alert = {
	eventId: id,
	signalOrAction: name,
	actorUser: name,
	occurredAt: timestamp,
	detail: details,
};
const scope = z.enum(["os_pkg", "java_jar", "python_pip", "node_npm", "ports_procs"]);
const scopes = z
	.array(scope)
	.min(1)
	.max(5)
	.refine((value) => new Set(value).size === value.length);
const probeKey = z.enum(["process_cmdlines", "service_version", "config_grep", "port_listen_check"]);

export const exitPermitSchema = z.strictObject({
	agentId: id,
	authId: id,
	expiresAt: timestamp,
	nonce: id,
	signature,
});
export type ExitPermit = z.infer<typeof exitPermitSchema>;

const hello = z.strictObject({
	t: z.literal("hello"),
	agentId: id,
	hostname: name,
	osType: z.enum(["windows", "linux", "kylinos"]),
	osDistro: name,
	osArch: z.enum(["amd64", "arm64"]),
	ipAddrs: z.array(z.string().refine((value) => isIP(value) !== 0)).max(128),
	agentVersion: name,
	guardEnabled: z.boolean(),
	bootId: id,
	pendingAudits: z.array(pendingAudit).max(1024),
});
const heartbeat = z.strictObject({
	t: z.literal("hb"),
	guardAlive: z.literal(true),
	cpuPct: z.number().finite().min(0).max(100),
	memMb: z.number().finite().nonnegative(),
	ts: timestamp,
});
const sbomReport = z.strictObject({
	t: z.literal("sbom_report"),
	reqId: id,
	totalBytes: timestamp.max(DEVICE_MAX_STREAM_BYTES),
});
const data = z.strictObject({
	t: z.literal("data"),
	reqId: id,
	seq: timestamp,
	b64: base64,
	done: z.boolean(),
});
const result = z
	.strictObject({
		t: z.literal("result"),
		reqId: id,
		ok: z.boolean(),
		error: description.optional(),
	})
	.refine((value) => !value.ok || value.error === undefined);
const exitVerifyOnline = z.strictObject({
	t: z.literal("exit_verify"),
	reqId: id,
	authId: id.optional(),
	code,
	mode: z.literal("online"),
});
const exitVerifyOffline = z.strictObject({
	t: z.literal("exit_verify"),
	reqId: id,
	authId: id.optional(),
	code,
	mode: z.literal("offline_challenge"),
	challenge,
});
const abnormalExitAttempt = z.strictObject({ t: z.literal("abnormal_exit_attempt"), ...alert });
const guardAlert = z.strictObject({ t: z.literal("guard_alert"), ...alert });

export const agentUpFrameSchema = z.union([
	hello,
	heartbeat,
	sbomReport,
	data,
	result,
	exitVerifyOnline,
	exitVerifyOffline,
	abnormalExitAttempt,
	guardAlert,
]);
export type AgentUpFrame = z.infer<typeof agentUpFrameSchema>;

const welcome = z.strictObject({
	t: z.literal("welcome"),
	agentId: id,
	serverTime: timestamp,
	offlineExitEnabled: z.boolean(),
	deviceSecret: base64.refine((value) => Buffer.from(value, "base64").length === 32).optional(),
});
const sbomCollect = z.strictObject({ t: z.literal("sbom_collect"), reqId: id, scopes });
const readonlyProbe = z.strictObject({
	t: z.literal("readonly_probe"),
	reqId: id,
	probeKey,
	params: details,
	timeoutMs: z.number().int().min(1).max(300_000),
});
const exitGrantNotice = z.strictObject({
	t: z.literal("exit_grant_notice"),
	authId: id,
	expiresAt: timestamp,
});
const exitApproved = z.strictObject({
	t: z.literal("exit_approved"),
	reqId: id,
	exitPermit: exitPermitSchema,
});
const exitDenied = z.strictObject({
	t: z.literal("exit_denied"),
	reqId: id,
	reason: description,
	lockedUntil: timestamp.optional(),
});
export const agentDownFrameSchema = z.union([
	welcome,
	sbomCollect,
	readonlyProbe,
	exitGrantNotice,
	exitApproved,
	exitDenied,
]);
export type AgentDownFrame = z.infer<typeof agentDownFrameSchema>;

export function isAgentUpFrame(value: unknown): value is AgentUpFrame {
	return agentUpFrameSchema.safeParse(value).success;
}
export function isAgentDownFrame(value: unknown): value is AgentDownFrame {
	return agentDownFrameSchema.safeParse(value).success;
}

/** Reject before JSON.parse so whitespace and multibyte text count against 8 MiB. */
export function decodeAgentUpFrame(text: string): AgentUpFrame | undefined {
	if (Buffer.byteLength(text) > DEVICE_MAX_FRAME_BYTES) return undefined;
	try {
		const parsed: unknown = JSON.parse(text);
		const checked = agentUpFrameSchema.safeParse(parsed);
		return checked.success ? checked.data : undefined;
	} catch {
		return undefined;
	}
}
export function decodeAgentDownFrame(text: string): AgentDownFrame | undefined {
	if (Buffer.byteLength(text) > DEVICE_MAX_FRAME_BYTES) return undefined;
	try {
		const parsed: unknown = JSON.parse(text);
		const checked = agentDownFrameSchema.safeParse(parsed);
		return checked.success ? checked.data : undefined;
	} catch {
		return undefined;
	}
}

export type FrameEncoding = { ok: true; text: string } | { ok: false; error: string };
export function encodeFrame(frame: unknown): FrameEncoding {
	try {
		const text: unknown = JSON.stringify(frame);
		if (typeof text !== "string") return { ok: false, error: "Frame is not JSON-serializable" };
		if (Buffer.byteLength(text) > DEVICE_MAX_FRAME_BYTES)
			return { ok: false, error: `Frame exceeds ${DEVICE_MAX_FRAME_BYTES} bytes` };
		return { ok: true, text };
	} catch {
		return { ok: false, error: "Frame is not JSON-serializable" };
	}
}
export function encodeAgentFrame(frame: unknown): FrameEncoding {
	const up = agentUpFrameSchema.safeParse(frame);
	if (up.success) return encodeFrame(up.data);
	const down = agentDownFrameSchema.safeParse(frame);
	return down.success ? encodeFrame(down.data) : { ok: false, error: "Invalid agent frame" };
}

interface StreamState {
	chunks: Buffer[];
	bytes: number;
	nextSeq: number;
}
export type PushChunkResult = { ok: true; chunk: Buffer } | { ok: false; error: string };

/** One reqId is one ordered stream; bad chunks never advance its state. */
export class StreamAssembler {
	private readonly streams = new Map<string, StreamState>();

	push(
		reqId: string,
		seq: number,
		b64: string,
		options: { buffer?: boolean; limitBytes?: number } = {},
	): PushChunkResult {
		if (!id.safeParse(reqId).success || !Number.isSafeInteger(seq) || seq < 0)
			return { ok: false, error: "Invalid stream identity or sequence" };
		if (!base64.safeParse(b64).success || !encodeFrame({ t: "data", reqId, seq, b64, done: false }).ok)
			return { ok: false, error: "Invalid or oversized base64 frame" };
		const limit = options.limitBytes ?? DEVICE_MAX_STREAM_BYTES;
		if (!Number.isSafeInteger(limit) || limit < 1 || limit > DEVICE_MAX_STREAM_BYTES)
			return { ok: false, error: "Invalid stream limit" };
		const current: StreamState = this.streams.get(reqId) ?? { chunks: [], bytes: 0, nextSeq: 0 };
		if (seq !== current.nextSeq)
			return { ok: false, error: `Out-of-order chunk: expected ${current.nextSeq}, received ${seq}` };
		const chunk = Buffer.from(b64, "base64");
		if (current.bytes + chunk.length > limit) return { ok: false, error: `Stream exceeds ${limit} bytes` };
		current.bytes += chunk.length;
		current.nextSeq += 1;
		if (options.buffer !== false) current.chunks.push(chunk);
		this.streams.set(reqId, current);
		return { ok: true, chunk };
	}

	take(reqId: string): Buffer | undefined {
		const state = this.streams.get(reqId);
		if (!state) return undefined;
		this.streams.delete(reqId);
		return state.chunks.length ? Buffer.concat(state.chunks) : Buffer.alloc(0);
	}
	discard(reqId: string): void {
		this.streams.delete(reqId);
	}
	bytesOf(reqId: string): number | undefined {
		return this.streams.get(reqId)?.bytes;
	}
	clear(): void {
		this.streams.clear();
	}
	get size(): number {
		return this.streams.size;
	}
}

export interface PendingRequest<T> {
	agentId: string;
	resolve: (value: T) => void;
	timer: ReturnType<typeof setTimeout>;
	onData?: (chunk: Buffer) => void;
}

/** Every pending request has one timer and can be failed immediately on disconnect. */
export class PendingRequests<T> {
	private readonly entries = new Map<string, PendingRequest<T>>();

	add(
		reqId: string,
		agentId: string,
		options: {
			timeoutMs: number;
			timeoutValue: T;
			resolve: (value: T) => void;
			onData?: (chunk: Buffer) => void;
			onTimeout?: () => void;
		},
	): void {
		if (!id.safeParse(reqId).success || !id.safeParse(agentId).success)
			throw new Error("Invalid pending request identity");
		if (!Number.isSafeInteger(options.timeoutMs) || options.timeoutMs < 1 || options.timeoutMs > 2_147_483_647)
			throw new Error("Invalid pending request timeout");
		if (this.entries.has(reqId)) throw new Error(`Duplicate pending request: ${reqId}`);
		const timer = setTimeout(() => {
			if (!this.entries.delete(reqId)) return;
			try {
				options.onTimeout?.();
			} finally {
				options.resolve(options.timeoutValue);
			}
		}, options.timeoutMs);
		this.entries.set(reqId, {
			agentId,
			resolve: options.resolve,
			timer,
			...(options.onData ? { onData: options.onData } : {}),
		});
	}
	get(reqId: string): PendingRequest<T> | undefined {
		return this.entries.get(reqId);
	}
	settle(reqId: string): PendingRequest<T> | undefined {
		const entry = this.entries.get(reqId);
		if (!entry) return undefined;
		this.entries.delete(reqId);
		clearTimeout(entry.timer);
		return entry;
	}
	fail(reqId: string, value: T): boolean {
		const entry = this.settle(reqId);
		if (!entry) return false;
		entry.resolve(value);
		return true;
	}
	failAgent(agentId: string, value: T): number {
		let count = 0;
		for (const [reqId, entry] of this.entries) {
			if (entry.agentId !== agentId) continue;
			this.entries.delete(reqId);
			clearTimeout(entry.timer);
			entry.resolve(value);
			count += 1;
		}
		return count;
	}
	has(reqId: string): boolean {
		return this.entries.has(reqId);
	}
	get size(): number {
		return this.entries.size;
	}
	clear(): void {
		for (const entry of this.entries.values()) clearTimeout(entry.timer);
		this.entries.clear();
	}
}
