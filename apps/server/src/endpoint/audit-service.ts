/** Token-bound guard ingress and administrator-only endpoint operations. */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { lstatSync } from "node:fs";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { Readable } from "node:stream";
import { isDeepStrictEqual } from "node:util";
import {
	type AgentAuditEvent,
	type AgentToken,
	type CheckAgent,
	type createAgentStore,
	MAX_AGENT_WAL_EVENTS,
	type Page,
	type WalCursor,
} from "../agent-store.js";
import { openRegularFileStreamNoFollow } from "../lib/fs-safe.js";
import { boundedPage as boundedPageLimit } from "../lib/pagination.js";
import { hasUnsafeControlChar, SAFE_ID_REGEX } from "../lib/text-sanitize.js";
import { type AgentDownFrame, ALL_PROBE_KEYS, ALL_SBOM_SCOPES } from "./agent-protocol.js";
import type { AgentExitAuth } from "./exit-auth.js";
import { guardCorroboratesLatestClaim, isGuardConfirmedShutdown } from "./shutdown-proof.js";
import { AGENT_STALE_MS, auditEventSeverity, verifyGuardBearer, verifyWalSignature } from "./wal-crypto.js";

type Store = ReturnType<typeof createAgentStore>;
type AgentResult = { ok: boolean; data?: Buffer; error?: string };
type ProbeKey = Extract<AgentDownFrame, { t: "readonly_probe" }>["probeKey"];
type Scope = Extract<AgentDownFrame, { t: "sbom_collect" }>["scopes"][number];

export interface AuditGateway {
	collectSbom(agentId: string, scopes: Scope[], timeoutMs?: number): Promise<AgentResult>;
	executeReadOnly(
		agentId: string,
		probeKey: ProbeKey,
		params: Record<string, string | number | boolean | null>,
		timeoutMs?: number,
	): Promise<AgentResult>;
	sendExitGrant(agentId: string, notice: Extract<AgentDownFrame, { t: "exit_grant_notice" }>): boolean;
	disconnectToken(tokenId: string): void;
	acceptSignedGuardWalCursor(
		agentId: string,
		tokenId: string,
		previous: WalCursor,
		next: WalCursor,
		grantShutdownGrace: boolean,
	): boolean;
	revokeConfirmedExitWindow(
		agentId: string,
		proof: { bootId: string; authId: string; permitNonce: string; guardSessionHash: string },
	): void;
}

export type GuardHttpEventType =
	| "guard_detected_kill"
	| "tamper_detected"
	| "abnormal_offline"
	| "abnormal_exit_attempt"
	| "host_shutdown";
export type GuardBatchEventType = GuardHttpEventType | "exit_code_wrong" | "exit_authorized" | "offline_exit_reported";

const GUARD_HTTP_EVENT_TYPES = new Set<string>([
	"guard_detected_kill",
	"tamper_detected",
	"abnormal_offline",
	"abnormal_exit_attempt",
	"host_shutdown",
]);
const GUARD_BATCH_EVENT_TYPES = new Set<string>([
	...GUARD_HTTP_EVENT_TYPES,
	"exit_code_wrong",
	"exit_authorized",
	"offline_exit_reported",
]);
const MAX_GUARD_BATCH_EVENTS = 128;
const MAX_GUARD_BATCH_BYTES = 512 * 1024;

export interface GuardEvent {
	agentId: string;
	/** Present only on the independently authenticated Guard WAL. */
	guardKeyVersion?: 2;
	eventId: string;
	eventType: GuardBatchEventType;
	occurredAt: number;
	detail: Record<string, string | number | boolean | null>;
	signature: string;
	walSequence: number;
	walPrevious: string;
}

export interface GuardEventBatch {
	agentId: string;
	events: GuardEvent[];
}

export class EndpointAuthenticationError extends Error {}
export class InvalidGuardEventError extends Error {}
export class ImmutableAuditConflictError extends Error {}
export class InvalidGuardSignatureError extends Error {}

const id = SAFE_ID_REGEX;
const secretName = /token|secret|password|^code$|^code_?hash$/i;
const MAX_GUARD_FUTURE_SKEW_MS = 5 * 60_000;
const GUARD_HEARTBEAT_SKEW_MS = 60_000;
const HOST_SHUTDOWN_REPORT_WINDOW_MS = 5 * 60_000;
const platforms = new Set(["linux-amd64", "linux-arm64", "windows-amd64"]);
const scopes = new Set<Scope>(ALL_SBOM_SCOPES);
const probeKeys = new Set<ProbeKey>(ALL_PROBE_KEYS);

function object(value: unknown): value is Record<string, unknown> {
	return (
		typeof value === "object" &&
		value !== null &&
		!Array.isArray(value) &&
		Object.getPrototypeOf(value) === Object.prototype
	);
}
function validDetail(value: unknown): value is GuardEvent["detail"] {
	if (!object(value) || Object.keys(value).length > 32) return false;
	return Object.entries(value).every(
		([key, item]) =>
			id.test(key) &&
			!secretName.test(key) &&
			key !== "reportSource" &&
			key !== "walSignature" &&
			key !== "walSequence" &&
			key !== "walPrevious" &&
			key !== "guardWalSequence" &&
			key !== "guardWalPrevious" &&
			key !== "guardWalSignature" &&
			key !== "guardKeyVersion" &&
			key !== "grantConfirmed" &&
			key !== "managerExitWindowRevoked" &&
			key !== "legacyWalSequence" &&
			key !== "legacyWalPrevious" &&
			key !== "legacyWalSignature" &&
			key !== "claimedEventType" &&
			(item === null ||
				typeof item === "boolean" ||
				(typeof item === "string" && item.length <= 2048 && !hasUnsafeControlChar(item)) ||
				(typeof item === "number" && Number.isSafeInteger(item))),
	);
}
export function parseGuardEvent(
	value: unknown,
	allowedTypes: ReadonlySet<string> = GUARD_HTTP_EVENT_TYPES,
): GuardEvent | null {
	if (
		!object(value) ||
		Object.keys(value).some(
			(key) =>
				![
					"agentId",
					"eventId",
					"eventType",
					"occurredAt",
					"detail",
					"signature",
					"walSequence",
					"walPrevious",
					"guardKeyVersion",
				].includes(key),
		)
	)
		return null;
	if (
		typeof value.agentId !== "string" ||
		!id.test(value.agentId) ||
		typeof value.eventId !== "string" ||
		!id.test(value.eventId) ||
		typeof value.eventType !== "string" ||
		!allowedTypes.has(value.eventType) ||
		typeof value.occurredAt !== "number" ||
		!Number.isSafeInteger(value.occurredAt) ||
		value.occurredAt < 0 ||
		!validDetail(value.detail) ||
		typeof value.signature !== "string" ||
		!/^[a-f0-9]{64}$/.test(value.signature) ||
		typeof value.walSequence !== "number" ||
		!Number.isSafeInteger(value.walSequence) ||
		value.walSequence < 1 ||
		value.walSequence > MAX_AGENT_WAL_EVENTS ||
		typeof value.walPrevious !== "string" ||
		(value.walSequence === 1 ? value.walPrevious !== "" : !/^[a-f0-9]{64}$/.test(value.walPrevious)) ||
		(value.guardKeyVersion !== undefined && value.guardKeyVersion !== 2)
	)
		return null;
	return value as unknown as GuardEvent;
}

export function parseGuardBatch(value: unknown): GuardEventBatch | null {
	if (
		!object(value) ||
		Object.keys(value).length !== 2 ||
		!Object.hasOwn(value, "agentId") ||
		!Object.hasOwn(value, "events") ||
		typeof value.agentId !== "string" ||
		!id.test(value.agentId) ||
		!Array.isArray(value.events) ||
		value.events.length < 1 ||
		value.events.length > MAX_GUARD_BATCH_EVENTS ||
		Buffer.byteLength(JSON.stringify(value)) > MAX_GUARD_BATCH_BYTES
	)
		return null;
	const events: GuardEvent[] = [];
	for (const raw of value.events) {
		const event = parseGuardEvent(raw, GUARD_BATCH_EVENT_TYPES);
		if (!event || event.agentId !== value.agentId) return null;
		events.push(event);
	}
	return { agentId: value.agentId, events };
}

/** Reproduce Go auditlog.signedFields encoding and domain-separated HMAC. */
function verifyGuardSignature(secret: Buffer, event: GuardEvent): boolean {
	return verifyWalSignature(secret, {
		seq: event.walSequence,
		prev: event.walPrevious,
		agentId: event.agentId,
		eventId: event.eventId,
		eventType: event.eventType,
		occurredAt: event.occurredAt,
		detail: event.detail,
		signature: event.signature,
	});
}

function matchesPersistedGuardEventV2(previous: AgentAuditEvent, event: GuardEvent): boolean {
	let detail: unknown;
	try {
		detail = JSON.parse(previous.detailJson);
	} catch {
		return false;
	}
	return (
		previous.agentId === event.agentId &&
		previous.eventType === event.eventType &&
		previous.occurredAt === event.occurredAt &&
		object(detail) &&
		detail.reportSource === "guard_http_v2" &&
		detail.guardKeyVersion === 2 &&
		detail.guardWalSignature === event.signature &&
		detail.guardWalSequence === event.walSequence &&
		detail.guardWalPrevious === event.walPrevious &&
		isDeepStrictEqual(
			Object.fromEntries(
				Object.entries(detail).filter(
					([key]) =>
						![
							"reportSource",
							"guardKeyVersion",
							"guardWalSignature",
							"guardWalSequence",
							"guardWalPrevious",
							"grantConfirmed",
						].includes(key),
				),
			),
			event.detail,
		)
	);
}

function matchesPersistedGuardEvent(previous: AgentAuditEvent, event: GuardEvent): boolean {
	let detail: unknown;
	try {
		detail = JSON.parse(previous.detailJson);
	} catch {
		return false;
	}
	return (
		previous.agentId === event.agentId &&
		previous.eventType === "legacy_guard_claim" &&
		previous.occurredAt === event.occurredAt &&
		object(detail) &&
		detail.reportSource === "legacy_untrusted" &&
		detail.claimedEventType === event.eventType &&
		detail.legacyWalSignature === event.signature &&
		detail.legacyWalSequence === event.walSequence &&
		detail.legacyWalPrevious === event.walPrevious &&
		isDeepStrictEqual(
			Object.fromEntries(
				Object.entries(detail).filter(
					([key]) =>
						![
							"legacyWalSignature",
							"legacyWalSequence",
							"legacyWalPrevious",
							"reportSource",
							"claimedEventType",
						].includes(key),
				),
			),
			event.detail,
		)
	);
}

interface AuditRow {
	id: string;
	agent_id: string;
	hostname: string;
	event_type: string;
	severity: AgentAuditEvent["severity"];
	detail_json: string;
	notified: number;
	occurred_at: number;
	recorded_at: number;
}
function auditRow(row: object): AgentAuditEvent {
	const item = row as AuditRow;
	return {
		id: item.id,
		agentId: item.agent_id,
		hostname: item.hostname,
		eventType: item.event_type,
		severity: item.severity,
		detailJson: item.detail_json,
		notified: item.notified !== 0,
		occurredAt: item.occurred_at,
		recordedAt: item.recorded_at,
	};
}

function omitGuardSessionNonce(value: unknown): unknown {
	if (Array.isArray(value)) return value.map(omitGuardSessionNonce);
	if (value !== null && typeof value === "object") {
		return Object.fromEntries(
			Object.entries(value)
				.filter(([key]) => key !== "guardSessionNonce")
				.map(([key, item]) => [key, omitGuardSessionNonce(item)]),
		);
	}
	return value;
}

/** Preserve signed audit evidence in SQLite; only redact the manager-facing view. */
export function redactAuditDetailJson(detailJson: string): string {
	if (!detailJson.includes("guardSessionNonce")) return detailJson;
	try {
		const parsed: unknown = JSON.parse(detailJson);
		return JSON.stringify(omitGuardSessionNonce(parsed));
	} catch {
		// Malformed historical evidence must fail closed instead of leaking a session nonce.
		return '{"redacted":"invalid audit detail"}';
	}
}

export function redactAuditEvent(event: AgentAuditEvent): AgentAuditEvent {
	const detailJson = redactAuditDetailJson(event.detailJson);
	return detailJson === event.detailJson ? event : { ...event, detailJson };
}
function boundedPage(options: Page = {}): Required<Page> {
	return boundedPageLimit(options, 50, 500);
}

export interface DerivedAgentOfflineStatus {
	offlineReason: string;
	killerApp: string | null;
	abnormalMarked: boolean;
	abnormalRecovered: boolean;
	abnormalCount: number;
	lastAbnormalAt: number | null;
}

export interface CheckAgentView extends CheckAgent, DerivedAgentOfflineStatus {
	guardProvisioned: boolean;
	guardVerified: boolean;
	guardHeartbeatAt: number | null;
	guardStale: boolean;
}

const ABNORMAL_AUDIT_TYPES = new Set([
	"guard_detected_kill",
	"guard_heartbeat_stale",
	"abnormal_exit_attempt",
	"abnormal_offline",
	"tamper_detected",
]);

function readDetailString(detail: Record<string, unknown>, keys: readonly string[]): string | null {
	for (const candidate of keys) {
		const value = detail[candidate];
		if (typeof value === "string" && value.trim()) return value.trim();
	}
	return null;
}

function formatSignalReason(signalOrAction: string): string {
	switch (signalOrAction) {
		case "signal_killed":
			return "被外部进程发送强杀信号 (SIGKILL) 终止";
		case "signal_terminated":
			return "被外部进程发送终止信号 (SIGTERM) 停止";
		case "signal_interrupt":
			return "被中断信号 (SIGINT) 停止";
		case "exit_code_0_without_permit":
			return "未经管理端授权异常退出";
		case "exit_code_1":
			return "被外部进程强制结束 (退出码 1)";
		case "exit_code_-1073741510":
		case "exit_code_3221225786":
			return "控制台窗口被强行关闭";
		case "agent_unresponsive_restart":
			return "客户端进程无响应或疑似挂起，守护进程已自动强制重启";
		case "offline_watchdog_restart":
			return "客户端持续掉线超时，守护进程已在主机自动重启客户端";
		case "guard_process_lost":
			return "守护进程失联，客户端已自动退出以触发重启恢复";
		case "websocket_closed":
			return "未获管理端授权，客户端连接异常断开";
		case "heartbeat_stale":
			return "未获管理端授权，客户端心跳超时掉线";
		case "reconnect_timeout_after_manager_start":
			return "管理端重启后客户端超时未重连（未获授权离线）";
		case "host_shutdown_not_recovered":
			return "宿主机关机或重启后超时未恢复在线";
		case "unauthorized Windows SCM stop":
			return "未获管理端授权尝试通过 Windows 服务管理器停止守护服务";
		default:
			return `被外部进程强制终止 (${signalOrAction})`;
	}
}

export function extractAuditOfflineInfo(event: AgentAuditEvent): {
	killerApp: string | null;
	offlineReason: string;
} {
	let detail: Record<string, unknown> = {};
	try {
		const parsed: unknown = JSON.parse(event.detailJson);
		if (object(parsed)) detail = parsed;
	} catch {
		detail = {};
	}
	const killerApp = readDetailString(detail, [
		"killerApp",
		"killer_app",
		"killerProcess",
		"terminatingApp",
		"processName",
	]);
	const killerPid =
		typeof detail.killerPid === "number" && Number.isSafeInteger(detail.killerPid) && detail.killerPid > 0
			? detail.killerPid
			: null;
	if (event.eventType === "host_shutdown" && !isGuardConfirmedShutdown(event)) {
		return { killerApp: null, offlineReason: "终端申报关机，待守护进程佐证" };
	}
	const explicitReason = readDetailString(detail, ["offlineReason", "offline_reason"]);
	if (explicitReason) {
		return { killerApp, offlineReason: explicitReason };
	}
	if (killerApp) {
		return {
			killerApp,
			offlineReason: killerPid ? `被「${killerApp}」(PID ${killerPid}) 终止` : `被「${killerApp}」终止`,
		};
	}
	const signalOrAction = readDetailString(detail, ["signalOrAction", "action", "reason"]);
	switch (event.eventType) {
		case "guard_heartbeat_stale":
			return { killerApp: null, offlineReason: "Guard 独立心跳缺失：Agent 仍在线，守护链可能已停止或失联" };
		case "guard_detected_kill":
			return {
				killerApp: null,
				offlineReason: signalOrAction ? formatSignalReason(signalOrAction) : "被外部程序强行终止",
			};
		case "abnormal_exit_attempt":
			return {
				killerApp: null,
				offlineReason: signalOrAction ? `未获授权尝试终止进程 (${signalOrAction})` : "未获授权尝试终止进程",
			};
		case "abnormal_offline":
			return {
				killerApp: null,
				offlineReason: signalOrAction
					? formatSignalReason(signalOrAction)
					: "未获管理端授权，心跳超时或网络中断导致异常离线",
			};
		case "tamper_detected":
			return {
				killerApp: null,
				offlineReason:
					signalOrAction === "heartbeat_stale"
						? "守护心跳中断，疑似进程被挂起或干扰"
						: signalOrAction
							? formatSignalReason(signalOrAction)
							: "检测到异常干预或状态篡改",
			};
		case "host_shutdown":
			return { killerApp: null, offlineReason: "宿主机正常关机或重启" };
		case "exit_authorized":
			return { killerApp: null, offlineReason: "已获管理员授权正常退出" };
		default:
			return { killerApp: null, offlineReason: signalOrAction ?? "状态变更记录" };
	}
}

function pickPrimaryAbnormalEvent(events: readonly AgentAuditEvent[], anchor: AgentAuditEvent): AgentAuditEvent {
	// Prefer a killer-identified or forced-kill event close in time to the anchor
	// so a follow-up heartbeat timeout does not hide the specific terminating application.
	const withKiller = events.find(
		(event) =>
			Math.abs(anchor.occurredAt - event.occurredAt) <= 5 * 60 * 1000 &&
			(extractAuditOfflineInfo(event).killerApp !== null || event.eventType === "guard_detected_kill"),
	);
	return withKiller ?? anchor;
}

export function deriveAgentOfflineReason(
	agent: CheckAgent,
	recentAudits: readonly AgentAuditEvent[],
	guardSessionNonce: string,
): DerivedAgentOfflineStatus {
	const currentGuardNonce = /^[a-f0-9]{32}$/.test(guardSessionNonce) ? guardSessionNonce : "";
	const ackedAt = agent.abnormalAckedAt ?? 0;
	const authEvent = recentAudits.find((event) => {
		if (event.eventType !== "exit_authorized") return false;
		try {
			const detail: unknown = JSON.parse(event.detailJson);
			return object(detail) && detail.reportSource === "guard_http_v2" && detail.grantConfirmed === true;
		} catch {
			return false;
		}
	});
	const shutdownClaim = recentAudits.find(
		(event) =>
			event.eventType === "host_shutdown" && !isGuardConfirmedShutdown(event, agent.lastBootId, currentGuardNonce),
	);
	// A prior boot's Guard report cannot validate a later Agent-only claim.
	const shutdownEvent = recentAudits.find(
		(event) =>
			isGuardConfirmedShutdown(event, agent.lastBootId, currentGuardNonce) &&
			event.recordedAt >= agent.lastHeartbeatAt &&
			guardCorroboratesLatestClaim(event, shutdownClaim),
	);
	const abnormalEvents = recentAudits.filter((event) => ABNORMAL_AUDIT_TYPES.has(event.eventType));
	const effectiveAckFloor =
		agent.protectionState === "exit_authorized" ? Math.max(ackedAt, authEvent?.occurredAt ?? 0) : ackedAt;
	const unackedAbnormal = abnormalEvents.filter((event) => event.occurredAt > effectiveAckFloor);
	const latestAbnormal = abnormalEvents[0] ?? null;
	const latestUnacked = unackedAbnormal[0] ?? null;
	if (
		agent.online &&
		agent.protectionState === "protected" &&
		agent.stale &&
		latestUnacked?.eventType === "guard_heartbeat_stale"
	) {
		return {
			killerApp: null,
			offlineReason: "Guard 独立心跳缺失：Agent 仍在线，守护链可能已停止或失联",
			abnormalMarked: true,
			abnormalRecovered: false,
			abnormalCount: unackedAbnormal.length,
			lastAbnormalAt: latestUnacked.occurredAt,
		};
	}

	if (agent.online && agent.protectionState === "protected") {
		if (!latestUnacked) {
			return {
				killerApp: null,
				offlineReason: "运行正常",
				abnormalMarked: false,
				abnormalRecovered: false,
				abnormalCount: 0,
				lastAbnormalAt: null,
			};
		}
		const info = extractAuditOfflineInfo(pickPrimaryAbnormalEvent(unackedAbnormal, latestUnacked));
		return {
			killerApp: info.killerApp,
			offlineReason: `已在主机自动重启恢复 · 原异常：${info.offlineReason}`,
			abnormalMarked: true,
			abnormalRecovered: true,
			abnormalCount: unackedAbnormal.length,
			lastAbnormalAt: latestUnacked.occurredAt,
		};
	}
	if (agent.protectionState === "exit_authorized") {
		if (latestUnacked) {
			const info = extractAuditOfflineInfo(pickPrimaryAbnormalEvent(unackedAbnormal, latestUnacked));
			return {
				killerApp: info.killerApp,
				offlineReason: info.offlineReason,
				abnormalMarked: true,
				abnormalRecovered: agent.online,
				abnormalCount: unackedAbnormal.length,
				lastAbnormalAt: latestUnacked.occurredAt,
			};
		}
		const info = authEvent
			? extractAuditOfflineInfo(authEvent)
			: { killerApp: null, offlineReason: "已获管理端授权正常退出" };
		return {
			...info,
			abnormalMarked: false,
			abnormalRecovered: false,
			abnormalCount: 0,
			lastAbnormalAt: null,
		};
	}
	if (agent.protectionState === "maintenance") {
		return {
			killerApp: null,
			offlineReason: "维护暂停中",
			abnormalMarked: false,
			abnormalRecovered: false,
			abnormalCount: 0,
			lastAbnormalAt: null,
		};
	}
	if (
		shutdownEvent &&
		agent.protectionState !== "abnormal_offline" &&
		(!latestAbnormal || shutdownEvent.occurredAt >= latestAbnormal.occurredAt)
	) {
		return {
			...extractAuditOfflineInfo(shutdownEvent),
			abnormalMarked: false,
			abnormalRecovered: false,
			abnormalCount: 0,
			lastAbnormalAt: null,
		};
	}
	if (
		!agent.online &&
		agent.protectionState === "protected" &&
		shutdownClaim &&
		!latestAbnormal &&
		shutdownClaim.recordedAt + 1 >= agent.lastHeartbeatAt
	) {
		return {
			killerApp: null,
			offlineReason: "终端申报关机，等待守护进程佐证",
			abnormalMarked: false,
			abnormalRecovered: false,
			abnormalCount: 0,
			lastAbnormalAt: null,
		};
	}
	if (!agent.online && agent.protectionState !== "abnormal_offline" && agent.lastHeartbeatAt === 0 && !latestUnacked) {
		return {
			killerApp: null,
			offlineReason: "待客户端首次上线",
			abnormalMarked: false,
			abnormalRecovered: false,
			abnormalCount: 0,
			lastAbnormalAt: null,
		};
	}
	if (latestAbnormal) {
		const candidateEvents = latestUnacked ? unackedAbnormal : abnormalEvents;
		const anchor = latestUnacked ?? latestAbnormal;
		const info = extractAuditOfflineInfo(pickPrimaryAbnormalEvent(candidateEvents, anchor));
		return {
			killerApp: info.killerApp,
			offlineReason: info.offlineReason,
			abnormalMarked: true,
			abnormalRecovered: agent.online,
			abnormalCount: Math.max(unackedAbnormal.length, 1),
			lastAbnormalAt: anchor.occurredAt,
		};
	}
	if (shutdownEvent) {
		return {
			...extractAuditOfflineInfo(shutdownEvent),
			abnormalMarked: agent.protectionState === "abnormal_offline",
			abnormalRecovered: false,
			abnormalCount: agent.protectionState === "abnormal_offline" ? 1 : 0,
			lastAbnormalAt: agent.protectionState === "abnormal_offline" ? shutdownEvent.occurredAt : null,
		};
	}
	const unauthorizedOffline = !agent.online && agent.lastHeartbeatAt > 0;
	return {
		killerApp: null,
		offlineReason: agent.online ? "运行中" : "未获管理端授权掉线或心跳中断（已标记异常）",
		abnormalMarked: agent.protectionState === "abnormal_offline" || unauthorizedOffline,
		abnormalRecovered: false,
		abnormalCount: agent.protectionState === "abnormal_offline" || unauthorizedOffline ? 1 : 0,
		lastAbnormalAt:
			agent.protectionState === "abnormal_offline" || unauthorizedOffline
				? agent.updatedAt || agent.lastHeartbeatAt || null
				: null,
	};
}

export class AgentAuditService {
	readonly #store: Store;
	readonly #gateway: AuditGateway;
	readonly #exitAuth: AgentExitAuth;
	readonly #downloadsDir: string;
	readonly #onAlert: (event: AgentAuditEvent) => Promise<void> | void;
	readonly #onPresenceChange: (agent: CheckAgent) => void;
	readonly #allAudit;
	readonly #visibleAudit;
	readonly #latestConfirmedGuardExit;

	constructor(
		db: DatabaseSync,
		store: Store,
		options: {
			gateway: AuditGateway;
			exitAuth: AgentExitAuth;
			downloadsDir: string;
			onAlert?: (event: AgentAuditEvent) => Promise<void> | void;
			onPresenceChange?: (agent: CheckAgent) => void;
		},
	) {
		this.#store = store;
		this.#gateway = options.gateway;
		this.#exitAuth = options.exitAuth;
		this.#downloadsDir = options.downloadsDir;
		this.#onAlert = options.onAlert ?? (() => undefined);
		this.#onPresenceChange = options.onPresenceChange ?? (() => undefined);
		this.#allAudit = db.prepare("SELECT * FROM agent_audit_events ORDER BY occurred_at DESC,id LIMIT ? OFFSET ?");
		this.#latestConfirmedGuardExit = db.prepare(`SELECT occurred_at,detail_json FROM agent_audit_events
			WHERE agent_id=? AND event_type='exit_authorized' AND json_valid(detail_json)
			AND json_extract(detail_json,'$.reportSource')='guard_http_v2'
			AND json_extract(detail_json,'$.grantConfirmed')=1
			AND json_extract(detail_json,'$.bootId')=?
			AND json_extract(detail_json,'$.guardSessionNonce')=?
			AND CAST(json_extract(detail_json,'$.guardWalSequence') AS INTEGER)<?
			ORDER BY CAST(json_extract(detail_json,'$.guardWalSequence') AS INTEGER) DESC LIMIT 1`);
		this.#visibleAudit = db.prepare(`SELECT * FROM agent_audit_events
			WHERE agent_id IN (SELECT value FROM json_each(?)) AND (? IS NULL OR agent_id=?)
			ORDER BY occurred_at DESC,id LIMIT ? OFFSET ?`);
	}

	/** Independent Guard credential check; an Agent bearer cannot consume the v2 reporting identity. */
	authenticateGuardBearer(agentId: string, offered: string): boolean {
		if (!id.test(agentId)) return false;
		return this.#store.authenticateGuardBearer(agentId, offered);
	}

	/** Authenticated Guard-only liveness proof; durable monotonic time rejects replay after restart. */
	reportGuardHeartbeat(
		guardBearer: string,
		body: unknown,
	): { lastGuardHeartbeatAt: number; guardSessionNonce: string } {
		if (
			!object(body) ||
			Object.keys(body).length !== 5 ||
			typeof body.agentId !== "string" ||
			!id.test(body.agentId) ||
			typeof body.bootId !== "string" ||
			!id.test(body.bootId) ||
			typeof body.nonce !== "string" ||
			!/^[a-f0-9]{32}$/.test(body.nonce) ||
			typeof body.occurredAt !== "number" ||
			!Number.isSafeInteger(body.occurredAt) ||
			typeof body.signature !== "string" ||
			!/^[a-f0-9]{64}$/.test(body.signature)
		)
			throw new InvalidGuardEventError("Invalid Guard v2 heartbeat");
		const now = Date.now();
		if (Math.abs(now - body.occurredAt) > GUARD_HEARTBEAT_SKEW_MS)
			throw new InvalidGuardEventError("Guard v2 heartbeat clock skew exceeded");
		const agent = this.#store.getAgent(body.agentId);
		const secret = agent ? this.#store.decryptGuardSecret(agent.id) : null;
		if (!agent || !secret) throw new EndpointAuthenticationError("Invalid Guard credential");
		try {
			if (!verifyGuardBearer(secret, guardBearer)) throw new EndpointAuthenticationError("Invalid Guard credential");
			const expected = createHmac("sha256", secret)
				.update(`GUARD_HEARTBEAT_V2|${body.agentId}|${body.bootId}|${body.nonce}|${body.occurredAt}`)
				.digest();
			const offered = Buffer.from(body.signature, "hex");
			if (offered.length !== expected.length || !timingSafeEqual(offered, expected))
				throw new InvalidGuardSignatureError("Invalid Guard v2 heartbeat signature");
		} finally {
			secret.fill(0);
		}
		if (
			agent.lastBootId !== body.bootId ||
			!this.#store.acceptGuardHeartbeat(agent.id, body.bootId, body.nonce, body.occurredAt, now)
		)
			throw new InvalidGuardEventError("Stale, replayed or wrong-boot Guard v2 heartbeat");
		const prior = this.#store.getGuardHeartbeatState(agent.id);
		if (
			agent.online &&
			agent.protectionState === "protected" &&
			agent.stale &&
			prior &&
			prior.staleAlertedAt > 0 &&
			prior.lastReceivedAt > prior.staleAlertedAt
		) {
			const updated = this.#store.updateAgent(agent.id, { stale: false });
			if (updated) {
				try {
					this.#onPresenceChange(updated);
				} catch {
					/* Durable heartbeat survives broadcast failure. */
				}
			}
		}
		const guardSessionNonce = this.#store.getGuardSessionNonce(agent.id);
		if (!guardSessionNonce || !/^[a-f0-9]{32}$/.test(guardSessionNonce))
			throw new InvalidGuardEventError("Guard session is not initialized");
		return { lastGuardHeartbeatAt: now, guardSessionNonce };
	}

	/** Verify the signed WAL segment immediately; the later hello proves full-chain continuity. */
	async reportAbnormalExit(plainToken: string, body: unknown): Promise<AgentAuditEvent | null> {
		const event = parseGuardEvent(body);
		if (!event) throw new InvalidGuardEventError("Invalid guard event");
		if (event.guardKeyVersion === 2) {
			const result = await this.#reportGuardV2Batch(plainToken, { agentId: event.agentId, events: [event] });
			if (result.acceptedEvents === 0) {
				if (event.eventType === "host_shutdown")
					throw new ImmutableAuditConflictError("Replayed Guard host shutdown event");
				return null;
			}
			return this.#store.getAudit(event.eventId);
		}
		if (event.eventType === "host_shutdown")
			throw new InvalidGuardEventError("Guard v2 identity required for host shutdown");
		const now = Date.now();
		if (event.occurredAt > now + MAX_GUARD_FUTURE_SKEW_MS) {
			throw new InvalidGuardEventError("Guard event timestamp exceeds allowed clock skew");
		}
		const token = this.#store.authenticateToken(plainToken);
		const agent = this.#store.getAgent(event.agentId);
		if (!token || !agent || token.id !== agent.tokenId) throw new EndpointAuthenticationError("Invalid endpoint token");
		const previous = this.#store.getAudit(event.eventId);
		if (previous) {
			// A duplicate Agent-owned claim remains idempotent, never a Guard proof.
			if (!matchesPersistedGuardEvent(previous, event)) {
				throw new ImmutableAuditConflictError("Conflicting immutable audit event");
			}
			this.#store.touchToken(token.id);
			return null;
		}
		// A guard can report a high sequence before the ordinary agent. It does
		// not move the contiguous replay cursor, but cannot fork existing rows.
		if (this.#store.findAuditByLegacyGuardWalSequence(agent.id, event.walSequence)) {
			throw new ImmutableAuditConflictError("Conflicting WAL sequence number");
		}
		if (event.walSequence <= (this.#store.getLegacyGuardWalCursor(agent.id)?.sequence ?? 0)) {
			throw new ImmutableAuditConflictError("Rolled-back WAL sequence number");
		}
		const secret = this.#store.decryptDeviceSecret(agent.id);
		if (!secret) throw new InvalidGuardSignatureError("Invalid guard signature");
		try {
			if (!verifyGuardSignature(secret, event)) throw new InvalidGuardSignatureError("Invalid guard signature");
		} finally {
			secret.fill(0);
		}
		const eventSeverity: AgentAuditEvent["severity"] = "info";
		const detailJson = JSON.stringify({
			...event.detail,
			claimedEventType: event.eventType,
			legacyWalSequence: event.walSequence,
			legacyWalPrevious: event.walPrevious,
			legacyWalSignature: event.signature,
			reportSource: "legacy_untrusted",
		});
		const stored = this.#store.transaction(() => {
			if (!this.#store.reserveLegacyGuardAuditBudget(agent.id, Buffer.byteLength(detailJson))) {
				throw new InvalidGuardEventError("Per-agent legacy Guard audit quota exceeded");
			}
			const appended = this.#store.appendAudit({
				id: event.eventId,
				agentId: agent.id,
				hostname: agent.hostname,
				eventType: "legacy_guard_claim",
				severity: eventSeverity,
				occurredAt: event.occurredAt,
				detailJson,
			});
			return appended;
		});
		// Device-secret-signed legacy reports are retained only as untrusted evidence.
		// They cannot alter protection state or trigger a Guard-critical notification.
		this.#store.touchToken(token.id);
		return stored;
	}

	/** A bounded signed WAL catch-up is atomic; only a newly accepted Guard shutdown tail can grant grace. */
	async reportGuardBatch(
		plainToken: string,
		body: unknown,
	): Promise<{ eventId: string; acceptedEvents: number; cursor: WalCursor; graceGranted: boolean }> {
		const batch = parseGuardBatch(body);
		if (!batch) throw new InvalidGuardEventError("Invalid guard WAL batch");
		if (batch.events.some((event) => event.guardKeyVersion === 2)) {
			if (batch.events.some((event) => event.guardKeyVersion !== 2))
				throw new InvalidGuardEventError("Mixed Guard WAL identity versions");
			return this.#reportGuardV2Batch(plainToken, batch);
		}
		if (batch.events.some((event) => event.eventType === "host_shutdown"))
			throw new InvalidGuardEventError("Guard v2 identity required for host shutdown");
		const token = this.#store.authenticateToken(plainToken);
		const agent = this.#store.getAgent(batch.agentId);
		if (!token || !agent || token.id !== agent.tokenId) throw new EndpointAuthenticationError("Invalid endpoint token");
		const now = Date.now();
		const seenIds = new Set<string>();
		let previousEvent: GuardEvent | null = null;
		const secret = this.#store.decryptDeviceSecret(agent.id);
		if (!secret) throw new InvalidGuardSignatureError("Invalid guard signature");
		try {
			for (const event of batch.events) {
				if (
					seenIds.has(event.eventId) ||
					event.occurredAt > now + MAX_GUARD_FUTURE_SKEW_MS ||
					(previousEvent !== null &&
						(event.walSequence !== previousEvent.walSequence + 1 || event.walPrevious !== previousEvent.signature))
				) {
					throw new InvalidGuardEventError("Guard WAL batch contains a duplicate, gap or invalid timestamp");
				}
				if (!verifyGuardSignature(secret, event)) throw new InvalidGuardSignatureError("Invalid guard signature");
				seenIds.add(event.eventId);
				previousEvent = event;
			}
		} finally {
			secret.fill(0);
		}
		const tail = batch.events.at(-1);
		if (!tail) throw new InvalidGuardEventError("Empty guard WAL batch");
		const result = this.#store.transaction(() => {
			const start = this.#store.getLegacyGuardWalCursor(agent.id);
			if (!start) throw new InvalidGuardEventError("Missing durable WAL cursor");
			let cursor = start;
			const saved: AgentAuditEvent[] = [];
			for (const event of batch.events) {
				const bySequence = this.#store.findAuditByLegacyGuardWalSequence(agent.id, event.walSequence);
				const byId = this.#store.getAudit(event.eventId);
				if (event.walSequence <= start.sequence) {
					if (!bySequence || !byId || bySequence.id !== byId.id || !matchesPersistedGuardEvent(byId, event)) {
						throw new ImmutableAuditConflictError("Conflicting immutable WAL batch prefix");
					}
					continue;
				}
				if (event.walSequence !== cursor.sequence + 1 || event.walPrevious !== cursor.signature) {
					throw new InvalidGuardEventError("Guard WAL batch does not extend the durable cursor");
				}
				if (bySequence || byId) {
					if (!bySequence || !byId || bySequence.id !== byId.id || !matchesPersistedGuardEvent(byId, event)) {
						throw new ImmutableAuditConflictError("Conflicting immutable WAL batch event");
					}
				} else {
					const detailJson = JSON.stringify({
						...event.detail,
						claimedEventType: event.eventType,
						legacyWalSequence: event.walSequence,
						legacyWalPrevious: event.walPrevious,
						legacyWalSignature: event.signature,
						reportSource: "legacy_untrusted",
					});
					if (!this.#store.reserveLegacyGuardAuditBudget(agent.id, Buffer.byteLength(detailJson))) {
						throw new InvalidGuardEventError("Per-agent legacy Guard audit quota exceeded");
					}
					const eventSeverity: AgentAuditEvent["severity"] = "info";
					saved.push(
						this.#store.appendAudit({
							id: event.eventId,
							agentId: agent.id,
							hostname: agent.hostname,
							eventType: "legacy_guard_claim",
							severity: eventSeverity,
							occurredAt: event.occurredAt,
							detailJson,
						}),
					);
				}
				const next = { sequence: event.walSequence, signature: event.signature };
				if (!this.#store.advanceLegacyGuardWalCursor(agent.id, cursor, next)) {
					throw new InvalidGuardEventError("Unable to persist guard WAL batch cursor");
				}
				cursor = next;
			}
			return { start, cursor, saved };
		});
		// Agent-owned v1 material can no longer claim Guard authority. Keep only
		// bounded, info-severity historical evidence in its own legacy cursor.
		this.#store.touchToken(token.id);
		return { eventId: tail.eventId, acceptedEvents: result.saved.length, cursor: result.cursor, graceGranted: false };
	}

	/** Guard v2 has a separate credential, WAL cursor and audit provenance from the Agent session. */
	async #reportGuardV2Batch(
		guardBearer: string,
		batch: GuardEventBatch,
	): Promise<{ eventId: string; acceptedEvents: number; cursor: WalCursor; graceGranted: boolean }> {
		const agent = this.#store.getAgent(batch.agentId);
		const secret = agent ? this.#store.decryptGuardSecret(agent.id) : null;
		if (!agent || !secret) throw new EndpointAuthenticationError("Invalid Guard credential");
		const now = Date.now();
		const seenIds = new Set<string>();
		let prior: GuardEvent | null = null;
		try {
			if (!verifyGuardBearer(secret, guardBearer)) throw new EndpointAuthenticationError("Invalid Guard credential");
			for (const event of batch.events) {
				if (
					event.guardKeyVersion !== 2 ||
					seenIds.has(event.eventId) ||
					event.occurredAt > now + MAX_GUARD_FUTURE_SKEW_MS ||
					(prior !== null && (event.walSequence !== prior.walSequence + 1 || event.walPrevious !== prior.signature))
				) {
					throw new InvalidGuardEventError("Guard v2 WAL contains a duplicate, gap or invalid timestamp");
				}
				if (!verifyGuardSignature(secret, event)) throw new InvalidGuardSignatureError("Invalid Guard v2 signature");
				seenIds.add(event.eventId);
				prior = event;
			}
		} finally {
			secret.fill(0);
		}
		const tail = batch.events.at(-1);
		if (!tail) throw new InvalidGuardEventError("Empty Guard v2 WAL batch");
		const currentGuardSessionNonce = this.#store.getGuardSessionNonce(agent.id) ?? "";
		const shutdownTail =
			tail.eventType === "host_shutdown" &&
			tail.detail.source === "guard" &&
			/^[a-f0-9]{32}$/.test(currentGuardSessionNonce) &&
			tail.detail.guardSessionNonce === currentGuardSessionNonce &&
			typeof tail.detail.bootId === "string" &&
			tail.detail.bootId.length > 0 &&
			tail.detail.bootId === agent.lastBootId &&
			Math.abs(now - tail.occurredAt) <= HOST_SHUTDOWN_REPORT_WINDOW_MS;
		const result = this.#store.transaction(() => {
			const start = this.#store.getGuardWalCursor(agent.id);
			if (!start) throw new InvalidGuardEventError("Missing durable Guard WAL cursor");
			let cursor = start;
			const saved: AgentAuditEvent[] = [];
			const corrections: AgentAuditEvent[] = [];
			const historicalVerifications: AgentAuditEvent[] = [];
			const rejectedExitClaims: AgentAuditEvent[] = [];
			const revokedExitWindows: Array<{
				bootId: string;
				authId: string;
				permitNonce: string;
				guardSessionHash: string;
			}> = [];
			let finalExitWindowState: "unchanged" | "authorized" | "revoked" = "unchanged";
			const currentSessionOfflineIds = new Set<string>();
			for (const event of batch.events) {
				const bySequence = this.#store.findAuditByGuardWalSequence(agent.id, event.walSequence);
				const byId = this.#store.getAudit(event.eventId);
				if (event.walSequence <= start.sequence) {
					if (!bySequence || !byId || bySequence.id !== byId.id || !matchesPersistedGuardEventV2(byId, event)) {
						throw new ImmutableAuditConflictError("Conflicting immutable Guard v2 WAL prefix");
					}
					continue;
				}
				if (event.walSequence !== cursor.sequence + 1 || event.walPrevious !== cursor.signature) {
					throw new InvalidGuardEventError("Guard v2 WAL does not extend its own durable cursor");
				}
				if (bySequence || byId) {
					throw new ImmutableAuditConflictError("Conflicting immutable Guard v2 WAL event");
				}
				const exitStatus = event.eventType === "exit_authorized" ? this.#classifyGuardExit(agent, event) : null;
				const exitConfirmed = exitStatus ? exitStatus.confirmed : undefined;
				const historicalOffline = exitStatus?.historicalOffline ?? null;
				if (exitConfirmed) finalExitWindowState = "authorized";
				const exitWindowRevoked = this.#isCurrentConfirmedExitDeadline(agent, event, currentGuardSessionNonce);
				if (exitWindowRevoked) {
					finalExitWindowState = "revoked";
					revokedExitWindows.push({
						bootId: event.detail.bootId as string,
						authId: event.detail.authId as string,
						permitNonce: event.detail.permitNonce as string,
						guardSessionHash: event.detail.guardSessionHash as string,
					});
				}
				if (
					(event.eventType === "guard_detected_kill" || event.eventType === "abnormal_offline") &&
					event.detail.source === "guard" &&
					typeof event.detail.bootId === "string" &&
					event.detail.bootId.length > 0 &&
					event.detail.bootId === agent.lastBootId &&
					/^[a-f0-9]{32}$/.test(currentGuardSessionNonce) &&
					event.detail.guardSessionNonce === currentGuardSessionNonce
				) {
					currentSessionOfflineIds.add(event.eventId);
				}
				const detailJson = JSON.stringify({
					...event.detail,
					guardWalSequence: event.walSequence,
					guardWalPrevious: event.walPrevious,
					guardWalSignature: event.signature,
					guardKeyVersion: 2,
					...(exitConfirmed === undefined ? {} : { grantConfirmed: exitConfirmed }),
					...(exitWindowRevoked ? { managerExitWindowRevoked: true } : {}),
					reportSource: "guard_http_v2",
				});
				if (!this.#store.reserveGuardWalBudget(agent.id, Buffer.byteLength(detailJson))) {
					throw new InvalidGuardEventError("Per-agent signed WAL quota exceeded");
				}
				const severity = auditEventSeverity(event.eventType);
				const appended = this.#store.appendAudit({
					id: event.eventId,
					agentId: agent.id,
					hostname: agent.hostname,
					eventType: event.eventType,
					severity,
					occurredAt: event.occurredAt,
					detailJson,
				});
				saved.push(appended);
				if (event.eventType === "host_shutdown") {
					const correction = this.#recordLateShutdownCorrection(agent, appended);
					if (correction) corrections.push(correction);
				}
				if (historicalOffline) {
					historicalVerifications.push(
						this.#store.appendAudit({
							id: createHash("sha256").update(`HISTORICAL_OFFLINE_EXIT_V2|${event.eventId}`).digest("hex"),
							agentId: agent.id,
							hostname: agent.hostname,
							eventType: "offline_exit_historical_verified",
							severity: "info",
							occurredAt: Date.now(),
							detailJson: JSON.stringify({
								guardEventId: event.eventId,
								reportEventId: historicalOffline.report.id,
								preauditEventId: historicalOffline.preaudit.id,
								bootId: event.detail.bootId,
								currentSessionAuthorized: false,
							}),
						}),
					);
				} else if (exitConfirmed === false) {
					rejectedExitClaims.push(
						this.#store.appendAudit({
							agentId: agent.id,
							hostname: agent.hostname,
							eventType: "guard_exit_claim_rejected",
							severity: "critical",
							occurredAt: Date.now(),
							detailJson: JSON.stringify({
								guardEventId: event.eventId,
								authId: event.detail.authId ?? null,
								reason: "no_matching_admin_approval_boot_or_guard_session",
							}),
						}),
					);
				}
				const next = { sequence: event.walSequence, signature: event.signature };
				if (!this.#store.advanceGuardWalCursor(agent.id, cursor, next)) {
					throw new InvalidGuardEventError("Unable to persist Guard v2 WAL cursor");
				}
				cursor = next;
			}
			// An old Guard WAL tail remains critical evidence, but may not offline a
			// newer live Agent session after a reboot or replacement hello.
			const unexpectedOffline = currentSessionOfflineIds.size > 0;
			const updatedAgent = unexpectedOffline
				? (this.#store.updateAgent(agent.id, { protectionState: "abnormal_offline", online: false, stale: true }) ??
					agent)
				: finalExitWindowState === "authorized"
					? (this.#store.updateAgent(agent.id, { protectionState: "exit_authorized" }) ?? agent)
					: finalExitWindowState === "revoked"
						? (this.#store.updateAgent(agent.id, {
								protectionState: agent.online ? "protected" : "abnormal_offline",
								...(!agent.online ? { stale: true } : {}),
							}) ?? agent)
						: agent;
			return {
				start,
				cursor,
				saved,
				corrections,
				historicalVerifications,
				rejectedExitClaims,
				updatedAgent,
				revokedExitWindows,
			};
		});
		let graceGranted = false;
		const freshShutdown = shutdownTail && result.saved.some((entry) => entry.id === tail.eventId);
		if (result.cursor.sequence > result.start.sequence) {
			graceGranted =
				this.#gateway.acceptSignedGuardWalCursor(agent.id, agent.tokenId, result.start, result.cursor, freshShutdown) &&
				freshShutdown;
		}
		for (const proof of result.revokedExitWindows) this.#gateway.revokeConfirmedExitWindow(agent.id, proof);
		if (result.saved.length > 0) {
			try {
				this.#onPresenceChange(result.updatedAgent);
			} catch {
				/* Durable audit survives broadcast failure. */
			}
		}
		for (const entry of [
			...result.saved,
			...result.corrections,
			...result.historicalVerifications,
			...result.rejectedExitClaims,
		]) {
			try {
				await this.#onAlert(entry);
			} catch {
				/* Durable audit survives notification failure. */
			}
		}
		return { eventId: tail.eventId, acceptedEvents: result.saved.length, cursor: result.cursor, graceGranted };
	}

	/** Neither an issued permit nor a Guard offline-code-use notice is an exit authorization by itself. */
	#matchOfflineExit(
		agent: CheckAgent,
		event: GuardEvent,
	): { report: AgentAuditEvent; preaudit: AgentAuditEvent } | null {
		const { authId, permitNonce, bootId, source, guardSessionNonce } = event.detail;
		if (
			event.eventType !== "exit_authorized" ||
			source !== "guard" ||
			typeof authId !== "string" ||
			!authId.startsWith("offline-") ||
			typeof permitNonce !== "string" ||
			typeof bootId !== "string" ||
			!bootId ||
			(guardSessionNonce !== undefined &&
				(typeof guardSessionNonce !== "string" || !/^[a-f0-9]{32}$/.test(guardSessionNonce)))
		)
			return null;
		const challenge = authId.slice("offline-".length);
		if (!/^[A-Z0-9]{6}$/.test(challenge)) return null;
		const report = this.#store.findGuardOfflineReport(agent.id, authId, permitNonce);
		const preaudit = this.#store.findOfflinePreaudit(agent.id, challenge);
		if (!report || !preaudit) return null;
		let reportDetail: unknown;
		let preauditDetail: unknown;
		try {
			reportDetail = JSON.parse(report.detailJson);
			preauditDetail = JSON.parse(preaudit.detailJson);
		} catch {
			return null;
		}
		if (
			!object(reportDetail) ||
			!object(preauditDetail) ||
			reportDetail.source !== "guard" ||
			reportDetail.bootId !== bootId ||
			reportDetail.guardSessionNonce !== guardSessionNonce ||
			reportDetail.challenge !== challenge ||
			reportDetail.authId !== authId ||
			reportDetail.permitNonce !== permitNonce ||
			typeof reportDetail.window !== "number" ||
			!Number.isSafeInteger(reportDetail.window) ||
			typeof preauditDetail.window !== "number" ||
			!Number.isSafeInteger(preauditDetail.window) ||
			Math.abs(reportDetail.window - preauditDetail.window) > 1 ||
			typeof reportDetail.guardWalSequence !== "number" ||
			!Number.isSafeInteger(reportDetail.guardWalSequence) ||
			event.walSequence <= reportDetail.guardWalSequence ||
			event.walSequence - reportDetail.guardWalSequence > 8 ||
			this.#store
				.listGuardWalRange(agent.id, reportDetail.guardWalSequence + 1, event.walSequence - 1)
				.some((between) =>
					["exit_authorized", "host_shutdown", "guard_detected_kill", "tamper_detected"].includes(between.eventType),
				) ||
			report.occurredAt > event.occurredAt + 3_000 ||
			event.occurredAt - report.occurredAt > 60_000
		)
			return null;
		return { report, preaudit };
	}

	#classifyGuardExit(
		agent: CheckAgent,
		event: GuardEvent,
	): { confirmed: boolean; historicalOffline: { report: AgentAuditEvent; preaudit: AgentAuditEvent } | null } {
		if (event.eventType !== "exit_authorized") return { confirmed: false, historicalOffline: null };
		const { authId, permitNonce, bootId, source } = event.detail;
		if (typeof authId === "string" && authId.startsWith("offline-")) {
			const match = this.#matchOfflineExit(agent, event);
			const guardSessionNonce = this.#store.getGuardSessionNonce(agent.id);
			const currentSessionMatch =
				source === "guard" &&
				bootId === agent.lastBootId &&
				Boolean(guardSessionNonce && /^[a-f0-9]{32}$/.test(guardSessionNonce)) &&
				event.detail.guardSessionNonce === guardSessionNonce &&
				match !== null &&
				match.preaudit.occurredAt >= agent.lastHelloAt;
			if (currentSessionMatch) return { confirmed: true, historicalOffline: null };
			return { confirmed: false, historicalOffline: match };
		}
		const guardSessionNonce = this.#store.getGuardSessionNonce(agent.id);
		if (
			source !== "guard" ||
			bootId !== agent.lastBootId ||
			!guardSessionNonce ||
			!/^[a-f0-9]{32}$/.test(guardSessionNonce) ||
			event.detail.guardSessionNonce !== guardSessionNonce ||
			typeof authId !== "string" ||
			typeof permitNonce !== "string"
		)
			return { confirmed: false, historicalOffline: null };
		const approval = this.#store.getExitAuthorization(authId);
		const issued = this.#store.findIssuedExitPermit(agent.id, authId);
		if (!approval || approval.agentId !== agent.id || approval.status !== "used" || !issued)
			return { confirmed: false, historicalOffline: null };
		let issuedDetail: unknown;
		try {
			issuedDetail = JSON.parse(issued.detailJson);
		} catch {
			return { confirmed: false, historicalOffline: null };
		}
		const confirmed =
			object(issuedDetail) &&
			issuedDetail.authId === authId &&
			issuedDetail.permitNonce === permitNonce &&
			issuedDetail.bootId === bootId &&
			typeof issuedDetail.expiresAt === "number" &&
			Number.isSafeInteger(issuedDetail.expiresAt) &&
			issued.occurredAt >= agent.lastHelloAt &&
			event.occurredAt <= issuedDetail.expiresAt;
		return { confirmed, historicalOffline: null };
	}

	#isCurrentConfirmedExitDeadline(agent: CheckAgent, event: GuardEvent, currentNonce: string): boolean {
		const { source, signalOrAction, bootId, authId, permitNonce, guardSessionHash } = event.detail;
		if (
			event.eventType !== "tamper_detected" ||
			source !== "guard" ||
			signalOrAction !== "permit_exit_deadline_exceeded" ||
			bootId !== agent.lastBootId ||
			!/^[a-f0-9]{32}$/.test(currentNonce) ||
			typeof guardSessionHash !== "string" ||
			guardSessionHash !== createHash("sha256").update(currentNonce).digest("hex") ||
			typeof authId !== "string" ||
			!id.test(authId) ||
			typeof permitNonce !== "string" ||
			!/^[a-f0-9]{32}$/.test(permitNonce)
		)
			return false;
		const row = this.#latestConfirmedGuardExit.get(agent.id, bootId, currentNonce, event.walSequence) as
			| { occurred_at?: unknown; detail_json?: unknown }
			| undefined;
		if (!row || typeof row.occurred_at !== "number" || typeof row.detail_json !== "string") return false;
		let prior: unknown;
		try {
			prior = JSON.parse(row.detail_json);
		} catch {
			return false;
		}
		return (
			object(prior) &&
			prior.authId === authId &&
			prior.permitNonce === permitNonce &&
			prior.bootId === bootId &&
			prior.guardSessionNonce === currentNonce &&
			row.occurred_at <= event.occurredAt
		);
	}

	#recordLateShutdownCorrection(agent: CheckAgent, shutdown: AgentAuditEvent): AgentAuditEvent | null {
		if (!isGuardConfirmedShutdown(shutdown)) return null;
		let detail: unknown;
		try {
			detail = JSON.parse(shutdown.detailJson);
		} catch {
			return null;
		}
		if (
			!object(detail) ||
			typeof detail.bootId !== "string" ||
			typeof detail.guardSessionNonce !== "string" ||
			!/^[a-f0-9]{32}$/.test(detail.guardSessionNonce)
		)
			return null;
		const sessionHash = createHash("sha256").update(detail.guardSessionNonce).digest("hex");
		const candidate = this.#store.findAbnormalForGuardSession(agent.id, detail.bootId, sessionHash);
		if (!candidate || candidate.recordedAt > shutdown.recordedAt) return null;
		// A later genuine power-off must not relabel an unrelated earlier kill.
		// Both timestamps below originate on the same endpoint; manager/VM clock
		// skew therefore cannot manufacture or suppress this correlation.
		const claim = this.#store.findAgentShutdownClaimForCorrection(
			agent.id,
			detail.bootId,
			shutdown.occurredAt,
			candidate.recordedAt,
		);
		if (!claim) return null;
		let candidateDetail: unknown;
		try {
			candidateDetail = JSON.parse(candidate.detailJson);
		} catch {
			return null;
		}
		if (!object(candidateDetail) || candidateDetail.reason !== "shutdown_unverified") return null;
		const id = createHash("sha256").update(`GUARD_SHUTDOWN_CORRECTION_V2|${shutdown.id}`).digest("hex");
		if (this.#store.getAudit(id)) return null;
		return this.#store.appendAudit({
			id,
			agentId: agent.id,
			hostname: agent.hostname,
			eventType: "host_shutdown_late_report",
			severity: "info",
			occurredAt: Date.now(),
			detailJson: JSON.stringify({
				correctsAuditId: candidate.id,
				agentShutdownClaimId: claim.id,
				hostShutdownEventId: shutdown.id,
				bootId: detail.bootId,
				immediateSuppression: false,
			}),
		});
	}

	acknowledgeAbnormal(agentId: string): CheckAgentView {
		const agent = this.#store.getAgent(agentId);
		if (!agent) throw new Error("Agent not found");
		if (!agent.online && agent.protectionState !== "exit_authorized" && agent.protectionState !== "maintenance") {
			throw new Error("终端当前仍处于未授权离线状态，请待终端自动重启恢复在线或完成授权退出后再核销标记");
		}
		const recent = this.#store.listAudit(agentId, { limit: 20 });
		const maxOccurredAt = recent.reduce((acc, ev) => Math.max(acc, ev.occurredAt), 0);
		const ackAt = Math.max(Date.now(), maxOccurredAt);
		const updated = this.#store.updateAgent(agentId, { abnormalAckedAt: ackAt });
		if (!updated) throw new Error("Agent not found");
		try {
			this.#onPresenceChange(updated);
		} catch {
			/* Ignore live broadcast error after durable ack. */
		}
		return this.enrichAgent(updated, recent);
	}

	enrichAgent(agent: CheckAgent, audits?: readonly AgentAuditEvent[]): CheckAgentView {
		const recent = audits ?? this.#store.listAudit(agent.id, { limit: 10 });
		const guard = this.#store.getGuardHeartbeatState(agent.id);
		const guardProvisioned = (guard?.provisionedAt ?? 0) > 0;
		const guardHeartbeatAt = guard && guard.lastReceivedAt > 0 ? guard.lastReceivedAt : null;
		const now = Date.now();
		const guardStale =
			guardProvisioned && now - Math.max(guard?.provisionedAt ?? 0, guard?.lastReceivedAt ?? 0) >= AGENT_STALE_MS;
		// A same-boot reconnect rotates the Guard session nonce. A heartbeat from
		// before that hello cannot prove the newly established protection chain.
		const guardVerified =
			guardHeartbeatAt !== null &&
			guardHeartbeatAt > agent.lastHelloAt &&
			!guardStale &&
			guard?.bootId === agent.lastBootId;
		return {
			...agent,
			...deriveAgentOfflineReason(agent, recent, this.#store.getGuardSessionNonce(agent.id) ?? ""),
			guardProvisioned,
			guardVerified,
			guardHeartbeatAt,
			guardStale,
		};
	}
	listAgents(options: Page = {}): CheckAgentView[] {
		return this.#store.listAgents(boundedPage(options)).map((agent) => this.enrichAgent(agent));
	}
	getAgentDetail(agentId: string) {
		const agent = this.#store.getAgent(agentId);
		if (!agent) throw new Error("Agent not found");
		const audits = this.#store.listAudit(agentId);
		return {
			agent: this.enrichAgent(agent, audits),
			authorizations: this.#store.listExitAuthorizations(agentId),
			audits: audits.map(redactAuditEvent),
		};
	}
	issueToken(label: string, defaultSystemId: string | null = null): { token: string; tokenView: AgentToken } {
		if (!label.trim() || label.length > 128) throw new Error("Invalid token label");
		const token = randomBytes(32).toString("base64url");
		return { token, tokenView: this.#store.createToken({ label: label.trim(), plainToken: token, defaultSystemId }) };
	}
	listTokens(options: Page = {}): AgentToken[] {
		return this.#store.listTokens(boundedPage(options));
	}
	revokeToken(id: string): boolean {
		const changed = this.#store.revokeToken(id);
		if (changed) this.#gateway.disconnectToken(id);
		return changed;
	}
	listAudits(agentId?: string, options: Page = {}): AgentAuditEvent[] {
		const page = boundedPage(options);
		return (
			agentId ? this.#store.listAudit(agentId, page) : this.#allAudit.all(page.limit, page.offset).map(auditRow)
		).map(redactAuditEvent);
	}
	listAuditsVisible(allowedAgentIds: readonly string[], agentId?: string, options: Page = {}): AgentAuditEvent[] {
		const page = boundedPage(options);
		if (allowedAgentIds.length === 0 || (agentId && !allowedAgentIds.includes(agentId))) return [];
		return this.#visibleAudit
			.all(JSON.stringify(allowedAgentIds), agentId ?? null, agentId ?? null, page.limit, page.offset)
			.map(auditRow)
			.map(redactAuditEvent);
	}
	#streamAudits(
		readPage: (offset: number) => AgentAuditEvent[],
		canContinue?: (row: AgentAuditEvent) => boolean,
	): Readable {
		return Readable.from(
			(function* () {
				for (let offset = 0; ; offset += 500) {
					const rows = readPage(offset);
					for (const row of rows) {
						if (canContinue && !canContinue(row)) return;
						yield `${JSON.stringify(row)}\n`;
					}
					if (rows.length < 500) return;
				}
			})(),
			{ highWaterMark: 1 },
		);
	}
	exportAudits(agentId?: string, canContinue?: (row: AgentAuditEvent) => boolean): Readable {
		return this.#streamAudits((offset) => this.listAudits(agentId, { limit: 500, offset }), canContinue);
	}
	exportAuditsVisible(
		allowedAgentIds: readonly string[],
		agentId?: string,
		canContinue?: (row: AgentAuditEvent) => boolean,
	): Readable {
		const visibleIds = [...allowedAgentIds];
		return this.#streamAudits(
			(offset) => this.listAuditsVisible(visibleIds, agentId, { limit: 500, offset }),
			canContinue,
		);
	}
	collectSbom(agentId: string, requestedScopes: Scope[], timeoutMs?: number): Promise<AgentResult> {
		if (
			!this.#store.getAgent(agentId) ||
			requestedScopes.length < 1 ||
			requestedScopes.length > scopes.size ||
			new Set(requestedScopes).size !== requestedScopes.length ||
			requestedScopes.some((scope) => !scopes.has(scope))
		)
			throw new Error("Invalid SBOM request");
		return this.#gateway.collectSbom(agentId, requestedScopes, timeoutMs);
	}
	executeReadonly(
		agentId: string,
		probeKey: ProbeKey,
		params: Record<string, string | number | boolean | null>,
		timeoutMs?: number,
	): Promise<AgentResult> {
		if (!this.#store.getAgent(agentId) || !probeKeys.has(probeKey) || !validDetail(params))
			throw new Error("Invalid readonly probe");
		return this.#gateway.executeReadOnly(agentId, probeKey, params, timeoutMs);
	}
	approveExit(input: { agentId: string; approvedBy: string; reason: string }) {
		const grant = this.#exitAuth.approveOnline(input);
		if (!this.#gateway.sendExitGrant(input.agentId, grant.notice)) {
			this.#store.revokeExitAuthorization(grant.authorization.id);
			throw new Error("Agent is not connected");
		}
		return grant;
	}
	calculateOffline(input: { agentId: string; approvedBy: string; reason: string; challenge: string }) {
		return this.#exitAuth.calculateOffline(input);
	}
	listAuthorizations(agentId: string, options: Page = {}) {
		return this.#exitAuth.listAuthorizations(agentId, boundedPage(options));
	}
	getDownload(platform: string) {
		if (!platforms.has(platform)) throw new Error("Unsupported agent platform");
		const filename = `${platform}.zip`;
		if (!lstatSync(this.#downloadsDir).isDirectory()) throw new Error("Invalid download directory");
		const { bytes, stream } = openRegularFileStreamNoFollow(join(this.#downloadsDir, filename), "agent archive");
		return {
			filename,
			contentType: "application/zip" as const,
			bytes,
			stream,
		};
	}
}
