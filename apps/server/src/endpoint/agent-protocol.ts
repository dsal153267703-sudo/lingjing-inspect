/** Endpoint-only WebSocket frames and bounded transport primitives. */
import { isIP } from "node:net";
import { z } from "zod";
import { hasUnsafeControlChar, SAFE_ID_REGEX } from "../lib/text-sanitize.js";

export const DEVICE_MAX_FRAME_BYTES = 8 * 1024 * 1024;
export const DEVICE_MAX_STREAM_BYTES = 256 * 1024 * 1024;
export const AGENT_MAX_SBOM_STREAM_BYTES = 32 * 1024 * 1024;
export const AGENT_MAX_PROBE_STREAM_BYTES = 2 * 1024 * 1024;
export const AGENT_MAX_GLOBAL_STREAM_BYTES = 64 * 1024 * 1024;
export const DEVICE_PUSH_CHUNK_BYTES = 512 * 1024;
export const AGENT_AUDIT_BATCH_BYTES = 1 * 1024 * 1024;
export const AGENT_AUDIT_BATCH_EVENTS = 256;

const controlChars = /[\p{Cc}]/u;

export const safeIdSchema = z.string().min(1).max(160).regex(SAFE_ID_REGEX);
const id = safeIdSchema;
const name = z
	.string()
	.min(1)
	.max(256)
	.refine((value) => !controlChars.test(value), "Control characters are not allowed");
const description = z
	.string()
	.min(1)
	.max(2048)
	.refine((value) => !hasUnsafeControlChar(value), "Unsafe control characters are not allowed");
const timestamp = z.number().int().nonnegative();
const signature = z.string().regex(/^[a-f0-9]{64}$/);
const code = z.string().regex(/^[0-9]{8}$/);
const challenge = z.string().regex(/^[A-Z0-9]{6}$/);
const detailValue = z.union([
	z
		.string()
		.max(2048)
		.refine((value) => !hasUnsafeControlChar(value), "Unsafe control characters are not allowed"),
	z.number().finite(),
	z.boolean(),
	z.null(),
]);
const details = z.record(id, detailValue).refine((value) => Object.keys(value).length <= 32);
const auditDetails = details.refine(
	(value) =>
		Object.entries(value).every(
			([key, item]) =>
				!["walSequence", "walSignature", "walPrevious", "reportSource"].includes(key) &&
				(typeof item !== "number" || Number.isSafeInteger(item)),
		),
	"Signed WAL detail must be an unambiguous safe integer map without reserved metadata",
);
const liveAuditDetails = details.refine(
	(value) =>
		!Object.hasOwn(value, "reportSource") &&
		Object.values(value).every((item) => typeof item !== "number" || Number.isSafeInteger(item)),
	"Live WAL detail cannot override persisted metadata or contain ambiguous numbers",
);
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
	detail: auditDetails,
	signature,
});
const walCursorFields = {
	sequence: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER),
	signature: z.union([z.literal(""), signature]),
};
const walCursor = z
	.strictObject(walCursorFields)
	.refine((value) => (value.sequence === 0) === (value.signature === ""));
const alert = {
	eventId: id,
	signalOrAction: name,
	actorUser: name,
	occurredAt: timestamp,
	detail: liveAuditDetails,
};
export const ALL_SBOM_SCOPES = [
	"os_pkg",
	"middleware_runtime",
	"java_jar",
	"python_pip",
	"node_npm",
	"web_frameworks",
	"os_config",
	"ports_procs",
] as const;
export const sbomScopeSchema = z.enum(ALL_SBOM_SCOPES);
export const sbomScopesSchema = z
	.array(sbomScopeSchema)
	.min(1)
	.max(ALL_SBOM_SCOPES.length)
	.refine((value) => new Set(value).size === value.length);
const scopes = sbomScopesSchema;
export const ALL_PROBE_KEYS = [
	"process_cmdlines",
	"service_version",
	"config_grep",
	"port_listen_check",
	"software_inventory_search",
	"config_audit",
	"file_indicator_check",
	"readonly_command",
] as const;
export const probeKeySchema = z.enum(ALL_PROBE_KEYS);
const probeKey = probeKeySchema;

export const exitPermitSchema = z.strictObject({
	agentId: id,
	authId: id,
	expiresAt: timestamp,
	nonce: id,
	signature,
});
export type ExitPermit = z.infer<typeof exitPermitSchema>;

const helloAuthProof = z.strictObject({
	ts: timestamp,
	nonce: id,
	sig: signature,
});

const hello = z
	.strictObject({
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
		authProof: helloAuthProof.optional(),
		syncVersion: z.literal(2).optional(),
		walTip: walCursor.optional(),
	})
	.refine((value) =>
		value.syncVersion === 2
			? value.walTip !== undefined && value.pendingAudits.length === 0 && value.authProof !== undefined
			: value.walTip === undefined,
	);
const auditBatch = z
	.strictObject({
		t: z.literal("audit_batch"),
		startSequence: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
		previous: z.union([z.literal(""), signature]),
		events: z.array(pendingAudit).min(1).max(AGENT_AUDIT_BATCH_EVENTS),
	})
	.refine((value) => Buffer.byteLength(JSON.stringify(value)) <= AGENT_AUDIT_BATCH_BYTES);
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
		sha256: signature.optional(),
		jobKind: z.enum(["sbom", "probe"]).optional(),
	})
	.refine((value) => (!value.ok || value.error === undefined) && (value.ok || value.sha256 === undefined));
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
	auditBatch,
]);
export type AgentUpFrame = z.infer<typeof agentUpFrameSchema>;

const welcome = z.strictObject({
	t: z.literal("welcome"),
	agentId: id,
	serverTime: timestamp,
	offlineExitEnabled: z.boolean(),
});
const auditAck = z
	.strictObject({ t: z.literal("audit_ack"), ...walCursorFields })
	.refine((value) => (value.sequence === 0) === (value.signature === ""));
const sbomCollect = z.strictObject({ t: z.literal("sbom_collect"), reqId: id, scopes });
const readonlyCommandSubject = z
	.string()
	.min(1)
	.max(512)
	.refine((value) => value.trim() === value && !hasUnsafeControlChar(value), "Unsafe command subject");
const absoluteReadOnlyFile = readonlyCommandSubject.refine((value) => {
	if (
		/[?*|<>;&`$%]/.test(value) ||
		value.includes("..") ||
		value.includes("//") ||
		value.includes("\\\\") ||
		value.split(/[\\/]/).some((part) => part === "." || part === "..")
	)
		return false;
	if (
		/(^|[\\/._-])(shadow|gshadow|id_rsa|id_ed25519|id_ecdsa|id_dsa|htpasswd|netrc|pgpass|credentials?|secrets?|master\.key|private|ntds\.dit|sam|security|truststore|keytab|wallet)([\\/._-]|$)|\.(key|pem|pfx|p12|p8|ppk|jks|keystore|kdbx|kdb|keytab|env)$/i.test(
			value,
		)
	)
		return false;
	const linux = ["/etc", "/opt", "/srv", "/usr/local", "/var/www"].some((root) => value.startsWith(`${root}/`));
	const windows = ["C:\\ProgramData", "C:\\Program Files", "C:\\Program Files (x86)"].some((root) =>
		value.toLowerCase().startsWith(`${root.toLowerCase()}\\`),
	);
	return (
		(linux || windows) &&
		/^(?:[A-Za-z0-9][A-Za-z0-9._ -]{0,127}\.(?:conf|cfg|ini|xml|yml|yaml|properties|txt|json|toml|config|defs)|os-release|sshd_config)$/i.test(
			value.split(/[\\/]/).at(-1) ?? "",
		)
	);
}, "A bounded configuration file under a fixed local root is required");
const readonlyCommandParams = z.union([
	z.strictObject({
		commandId: z.literal("package_version"),
		subject: readonlyCommandSubject
			.regex(/^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$/)
			.refine((value) => !value.includes("..")),
	}),
	z.strictObject({
		commandId: z.literal("file_grep"),
		subject: absoluteReadOnlyFile,
		pattern: z
			.string()
			.min(1)
			.max(128)
			.refine((value) => !hasUnsafeControlChar(value), "Unsafe file search pattern"),
		expect: z.enum(["must_match", "must_not_match", "report_only"]).optional(),
	}),
]);
const readonlyProbe = z
	.strictObject({
		t: z.literal("readonly_probe"),
		reqId: id,
		probeKey,
		params: details,
		timeoutMs: z.number().int().min(1).max(300_000),
	})
	.superRefine((frame, context) => {
		if (frame.probeKey !== "readonly_command") return;
		if (readonlyCommandParams.safeParse(frame.params).success) return;
		context.addIssue({ code: "custom", path: ["params"], message: "Invalid read-only command template" });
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
const jobAck = z.strictObject({
	t: z.literal("job_ack"),
	reqId: id,
	sha256: z.union([z.literal(""), signature]),
	status: z.enum(["accepted", "duplicate", "rejected"]),
});
export const agentDownFrameSchema = z.union([
	welcome,
	sbomCollect,
	readonlyProbe,
	exitGrantNotice,
	exitApproved,
	exitDenied,
	auditAck,
	jobAck,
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
	private readonly maxTotalBytes: number;
	private totalBytes = 0;

	constructor(maxTotalBytes = AGENT_MAX_GLOBAL_STREAM_BYTES) {
		this.maxTotalBytes = maxTotalBytes;
	}

	push(
		reqId: string,
		seq: number,
		b64: string,
		options: { buffer?: boolean; limitBytes?: number } = {},
	): PushChunkResult {
		if (!SAFE_ID_REGEX.test(reqId) || !Number.isSafeInteger(seq) || seq < 0)
			return { ok: false, error: "Invalid stream identity or sequence" };
		if (
			typeof b64 !== "string" ||
			b64.length > DEVICE_MAX_FRAME_BYTES ||
			b64.length % 4 !== 0 ||
			Buffer.byteLength(b64) + reqId.length + 64 > DEVICE_MAX_FRAME_BYTES
		)
			return { ok: false, error: "Invalid or oversized base64 frame" };
		const chunk = Buffer.from(b64, "base64");
		if (chunk.toString("base64") !== b64) return { ok: false, error: "Invalid or oversized base64 frame" };
		const limit = options.limitBytes ?? DEVICE_MAX_STREAM_BYTES;
		if (!Number.isSafeInteger(limit) || limit < 1 || limit > DEVICE_MAX_STREAM_BYTES)
			return { ok: false, error: "Invalid stream limit" };
		const current: StreamState = this.streams.get(reqId) ?? { chunks: [], bytes: 0, nextSeq: 0 };
		if (seq !== current.nextSeq)
			return { ok: false, error: `Out-of-order chunk: expected ${current.nextSeq}, received ${seq}` };
		if (current.bytes + chunk.length > limit) return { ok: false, error: `Stream exceeds ${limit} bytes` };
		const shouldBuffer = options.buffer !== false;
		if (shouldBuffer && this.totalBytes + chunk.length > this.maxTotalBytes)
			return { ok: false, error: `Global stream buffer exceeds ${this.maxTotalBytes} bytes` };
		current.bytes += chunk.length;
		current.nextSeq += 1;
		if (shouldBuffer) {
			current.chunks.push(chunk);
			this.totalBytes += chunk.length;
		}
		this.streams.set(reqId, current);
		return { ok: true, chunk };
	}

	take(reqId: string): Buffer | undefined {
		const state = this.streams.get(reqId);
		if (!state) return undefined;
		this.streams.delete(reqId);
		const buffered = state.chunks.reduce((sum, part) => sum + part.length, 0);
		this.totalBytes = Math.max(0, this.totalBytes - buffered);
		return state.chunks.length ? Buffer.concat(state.chunks) : Buffer.alloc(0);
	}
	discard(reqId: string): void {
		const state = this.streams.get(reqId);
		if (!state) return;
		const buffered = state.chunks.reduce((sum, part) => sum + part.length, 0);
		this.totalBytes = Math.max(0, this.totalBytes - buffered);
		this.streams.delete(reqId);
	}
	bytesOf(reqId: string): number | undefined {
		return this.streams.get(reqId)?.bytes;
	}
	clear(): void {
		this.streams.clear();
		this.totalBytes = 0;
	}
	get size(): number {
		return this.streams.size;
	}
	get bufferedBytes(): number {
		return this.totalBytes;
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
