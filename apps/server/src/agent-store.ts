/** Managed endpoint identity, token, exit authorization, and append-only audit persistence. */
import {
	createCipheriv,
	createDecipheriv,
	createHash,
	createHmac,
	randomBytes,
	randomUUID,
	timingSafeEqual,
} from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { deriveGuardBearer } from "./endpoint/wal-crypto.js";
import { boundedPage } from "./lib/pagination.js";

export type AgentOs = "windows" | "linux" | "kylinos";
export type AgentArch = "amd64" | "arm64";
export type ProtectionState = "protected" | "exit_authorized" | "abnormal_offline" | "maintenance";
export type ExitStatus = "pending" | "used" | "expired" | "locked" | "revoked";
export type ExitMode = "online" | "offline_challenge";
export type AuditSeverity = "critical" | "high" | "medium" | "info";
export const MAX_AGENT_WAL_EVENTS = 2_000_000;
export const MAX_AGENT_WAL_BYTES = 256 * 1024 * 1024;
export const MAX_LEGACY_GUARD_AUDIT_BYTES = 1024 * 1024;
export const AGENT_TOKEN_TOUCH_INTERVAL_MS = 60_000;
const MAX_GUARD_BEARER_DIGESTS = 4_096;

export interface AgentToken {
	id: string;
	label: string;
	defaultSystemId: string | null;
	boundAgentId: string | null;
	revoked: boolean;
	createdAt: number;
	lastUsedAt: number | null;
}
export interface CheckAgent {
	id: string;
	hostname: string;
	displayName: string;
	osType: AgentOs;
	osDistro: string;
	osArch: AgentArch;
	ipAddrs: string[];
	agentVersion: string;
	guardEnabled: boolean;
	protectionState: ProtectionState;
	online: boolean;
	stale: boolean;
	tokenId: string;
	lastHeartbeatAt: number;
	lastHelloAt: number;
	lastBootId: string;
	abnormalAckedAt?: number;
	createdAt: number;
	updatedAt: number;
}
export interface ExitAuthorization {
	id: string;
	agentId: string;
	approvedBy: string;
	reason: string;
	mode: ExitMode;
	challengeCode: string;
	attempts: number;
	status: ExitStatus;
	expiresAt: number;
	usedAt: number | null;
	createdAt: number;
}
export interface AgentAuditEvent {
	id: string;
	agentId: string;
	hostname: string;
	eventType: string;
	severity: AuditSeverity;
	detailJson: string;
	notified: boolean;
	occurredAt: number;
	recordedAt: number;
}
export interface Page {
	limit?: number;
	offset?: number;
}
export interface WalCursor {
	sequence: number;
	signature: string;
}

interface TokenRow {
	id: string;
	label: string;
	default_system_id: string | null;
	bound_agent_id: string | null;
	revoked: number;
	created_at: number;
	last_used_at: number | null;
}
interface AgentRow {
	id: string;
	hostname: string;
	display_name: string;
	os_type: AgentOs;
	os_distro: string;
	os_arch: AgentArch;
	ip_addrs: string;
	agent_version: string;
	guard_enabled: number;
	protection_state: ProtectionState;
	online: number;
	stale: number;
	token_id: string;
	device_secret_enc: string;
	guard_secret_enc: string | null;
	last_heartbeat_at: number;
	last_hello_at: number;
	last_boot_id: string;
	abnormal_acked_at?: number;
	created_at: number;
	updated_at: number;
}
interface ExitRow {
	id: string;
	agent_id: string;
	approved_by: string;
	reason: string;
	mode: ExitMode;
	challenge_code: string;
	code_hash: string;
	attempts: number;
	status: ExitStatus;
	expires_at: number;
	used_at: number | null;
	created_at: number;
}
interface AuditRow {
	id: string;
	agent_id: string;
	hostname: string;
	event_type: string;
	severity: AuditSeverity;
	detail_json: string;
	notified: number;
	occurred_at: number;
	recorded_at: number;
}

interface InitialEnrollmentCandidateRow {
	token_id: string;
	hostname: string;
	online: number;
	stale: number;
	protection_state: ProtectionState;
	last_hello_at: number;
	last_heartbeat_at: number;
	last_boot_id: string;
	abnormal_acked_at: number;
	wal_ack_sequence: number;
	wal_ack_signature: string;
	wal_ack_bytes: number;
	guard_wal_ack_sequence: number;
	guard_wal_ack_signature: string;
	guard_wal_bytes: number;
	legacy_guard_wal_ack_sequence: number;
	legacy_guard_wal_ack_signature: string;
	legacy_guard_wal_bytes: number;
	guard_last_heartbeat_at: number;
	guard_last_heartbeat_occurred_at: number;
	guard_last_heartbeat_nonce: string;
	guard_last_heartbeat_boot_id: string;
	guard_session_nonce: string;
	guard_stale_alerted_at: number;
}

export class InitialEnrollmentRecoveryConflict extends Error {
	constructor() {
		super("Initial enrollment has already been used or changed");
	}
}

function page(input: Page): [number, number] {
	const { limit, offset } = boundedPage(input, 50, 500);
	return [limit, offset];
}
function token(row: object): AgentToken {
	const r = row as TokenRow;
	return {
		id: r.id,
		label: r.label,
		defaultSystemId: r.default_system_id,
		boundAgentId: r.bound_agent_id,
		revoked: r.revoked !== 0,
		createdAt: r.created_at,
		lastUsedAt: r.last_used_at,
	};
}
function agent(row: object): CheckAgent {
	const r = row as AgentRow;
	const ipAddrs: unknown = JSON.parse(r.ip_addrs);
	if (!Array.isArray(ipAddrs) || !ipAddrs.every((value: unknown) => typeof value === "string")) {
		throw new Error("Invalid agent IP array");
	}
	return {
		id: r.id,
		hostname: r.hostname,
		displayName: r.display_name,
		osType: r.os_type,
		osDistro: r.os_distro,
		osArch: r.os_arch,
		ipAddrs: ipAddrs as string[],
		agentVersion: r.agent_version,
		guardEnabled: r.guard_enabled !== 0,
		protectionState: r.protection_state,
		online: r.online !== 0,
		stale: r.stale !== 0,
		tokenId: r.token_id,
		lastHeartbeatAt: r.last_heartbeat_at,
		lastHelloAt: r.last_hello_at,
		lastBootId: r.last_boot_id,
		abnormalAckedAt: r.abnormal_acked_at ?? 0,
		createdAt: r.created_at,
		updatedAt: r.updated_at,
	};
}
function exitAuthorization(row: object): ExitAuthorization {
	const r = row as ExitRow;
	return {
		id: r.id,
		agentId: r.agent_id,
		approvedBy: r.approved_by,
		reason: r.reason,
		mode: r.mode,
		challengeCode: r.challenge_code,
		attempts: r.attempts,
		status: r.status,
		expiresAt: r.expires_at,
		usedAt: r.used_at,
		createdAt: r.created_at,
	};
}
function audit(row: object): AgentAuditEvent {
	const r = row as AuditRow;
	return {
		id: r.id,
		agentId: r.agent_id,
		hostname: r.hostname,
		eventType: r.event_type,
		severity: r.severity,
		detailJson: r.detail_json,
		notified: r.notified !== 0,
		occurredAt: r.occurred_at,
		recordedAt: r.recorded_at,
	};
}

export function hashAgentToken(plainToken: string): string {
	if (!plainToken) throw new Error("Empty agent token");
	return createHash("sha256").update(plainToken).digest("hex");
}
function hashExitCode(key: Buffer, authId: string, agentId: string, code: string): Buffer {
	return createHmac("sha256", key).update(`EXIT_CODE|${authId}|${agentId}|${code}`).digest();
}
export function encryptDeviceSecret(key: Buffer, agentId: string, secret: Buffer): string {
	if (key.length !== 32 || secret.length === 0) throw new Error("Invalid device encryption input");
	const nonce = randomBytes(12);
	const cipher = createCipheriv("aes-256-gcm", key, nonce);
	cipher.setAAD(Buffer.from(agentId));
	const encrypted = Buffer.concat([cipher.update(secret), cipher.final()]);
	return `v1:${nonce.toString("base64url")}:${encrypted.toString("base64url")}:${cipher.getAuthTag().toString("base64url")}`;
}
export function decryptDeviceSecret(key: Buffer, agentId: string, encoded: string): Buffer {
	if (key.length !== 32) throw new Error("Invalid device encryption key");
	const [version, nonceText, dataText, tagText, extra] = encoded.split(":");
	if (version !== "v1" || !nonceText || !dataText || !tagText || extra !== undefined) {
		throw new Error("Invalid encrypted device secret format");
	}
	const nonce = Buffer.from(nonceText, "base64url");
	const tag = Buffer.from(tagText, "base64url");
	if (nonce.length !== 12 || tag.length !== 16) throw new Error("Invalid encrypted device secret length");
	const decipher = createDecipheriv("aes-256-gcm", key, nonce);
	decipher.setAAD(Buffer.from(agentId));
	decipher.setAuthTag(tag);
	return Buffer.concat([decipher.update(Buffer.from(dataText, "base64url")), decipher.final()]);
}

function encryptGuardSecret(key: Buffer, agentId: string, secret: Buffer): string {
	if (secret.length !== 32) throw new Error("Guard secret must be exactly 32 bytes");
	return encryptDeviceSecret(key, `GUARD|${agentId}`, secret);
}
function decryptGuardSecret(key: Buffer, agentId: string, encoded: string): Buffer {
	const secret = decryptDeviceSecret(key, `GUARD|${agentId}`, encoded);
	if (secret.length !== 32) {
		secret.fill(0);
		throw new Error("Invalid decrypted Guard secret length");
	}
	return secret;
}

export type NewAgent = Pick<
	CheckAgent,
	"id" | "hostname" | "displayName" | "osType" | "osDistro" | "osArch" | "agentVersion" | "tokenId"
> &
	Partial<Pick<CheckAgent, "ipAddrs" | "guardEnabled" | "lastHeartbeatAt" | "lastBootId">> & {
		deviceSecret: Buffer;
		guardSecret?: Buffer;
	};
export type NewAudit = Pick<
	AgentAuditEvent,
	"agentId" | "hostname" | "eventType" | "severity" | "detailJson" | "occurredAt"
> &
	Partial<Pick<AgentAuditEvent, "id" | "notified">>;

export function createAgentStore(db: DatabaseSync, encryptionKey: Buffer) {
	if (encryptionKey.length !== 32) throw new Error("Agent store requires a 32-byte encryption key");
	const key = Buffer.from(encryptionKey);
	const insertToken = db.prepare(`INSERT INTO agent_tokens
    (id,label,token_hash,default_system_id,bound_agent_id,revoked,created_at) VALUES (?,?,?,?,?,0,?)`);
	const getTokenStmt = db.prepare("SELECT * FROM agent_tokens WHERE id=?");
	const byTokenHash = db.prepare("SELECT * FROM agent_tokens WHERE token_hash=? AND revoked=0");
	const listTokensStmt = db.prepare("SELECT * FROM agent_tokens ORDER BY created_at DESC,id LIMIT ? OFFSET ?");
	const useTokenStmt = db.prepare(
		"UPDATE agent_tokens SET last_used_at=? WHERE id=? AND revoked=0 AND (last_used_at IS NULL OR last_used_at<=?)",
	);
	const revokeTokenStmt = db.prepare("UPDATE agent_tokens SET revoked=1 WHERE id=? AND revoked=0");

	const insertAgent = db.prepare(`INSERT INTO check_agents
    (id,hostname,display_name,os_type,os_distro,os_arch,ip_addrs,agent_version,guard_enabled,
     token_id,device_secret_enc,guard_secret_enc,guard_provisioned_at,last_heartbeat_at,last_boot_id,created_at,updated_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
	const getAgentStmt = db.prepare("SELECT * FROM check_agents WHERE id=?");
	const getGuardCiphertextStmt = db.prepare("SELECT guard_secret_enc FROM check_agents WHERE id=?");
	// Keep only a one-way digest of the expected Guard bearer, never its plaintext or key.
	// A ciphertext change automatically invalidates this bounded per-store cache.
	const guardBearerDigests = new Map<string, { ciphertext: string; digest: Buffer }>();
	const listAgentsStmt = db.prepare("SELECT * FROM check_agents ORDER BY updated_at DESC,id LIMIT ? OFFSET ?");
	const countAgentsByTokenStmt = db.prepare("SELECT COUNT(*) AS total FROM check_agents WHERE token_id=?");
	const updateAgentStmt = db.prepare(`UPDATE check_agents SET hostname=?,display_name=?,os_type=?,os_distro=?,
    os_arch=?,ip_addrs=?,agent_version=?,guard_enabled=?,protection_state=?,online=?,stale=?,token_id=?,
	    last_heartbeat_at=?,last_hello_at=?,last_boot_id=?,abnormal_acked_at=?,updated_at=? WHERE id=?`);
	const replaceSecretStmt = db.prepare("UPDATE check_agents SET device_secret_enc=?,updated_at=? WHERE id=?");
	const initialEnrollmentCandidateStmt = db.prepare(`SELECT token_id,hostname,online,stale,protection_state,
		last_hello_at,last_heartbeat_at,last_boot_id,abnormal_acked_at,wal_ack_sequence,wal_ack_signature,
		wal_ack_bytes,guard_wal_ack_sequence,guard_wal_ack_signature,guard_wal_bytes,
		legacy_guard_wal_ack_sequence,legacy_guard_wal_ack_signature,legacy_guard_wal_bytes,
		guard_last_heartbeat_at,guard_last_heartbeat_occurred_at,guard_last_heartbeat_nonce,
		guard_last_heartbeat_boot_id,guard_session_nonce,guard_stale_alerted_at
		FROM check_agents WHERE id=?`);
	const initialEnrollmentEvidenceStmt = db.prepare(`SELECT (
		(SELECT COUNT(*) FROM agent_audit_events WHERE agent_id=? AND event_type<>'initial_enrollment_replaced')+
		(SELECT COUNT(*) FROM exit_authorizations WHERE agent_id=?)+
		(SELECT COUNT(*) FROM sbom_components WHERE agent_id=?)+
		(SELECT COUNT(*) FROM campaign_dispatches WHERE agent_id=?)
	) AS total`);
	const replaceInitialEnrollmentStmt = db.prepare(`UPDATE check_agents SET token_id=?,device_secret_enc=?,
		guard_secret_enc=?,guard_provisioned_at=?,updated_at=? WHERE id=? AND token_id=?`);
	const initializeGuardSecretStmt =
		db.prepare(`UPDATE check_agents SET guard_secret_enc=?,guard_provisioned_at=?,updated_at=?
		WHERE id=? AND guard_secret_enc IS NULL AND guard_wal_ack_sequence=0`);
	const armGuardGraceOnFirstHelloStmt = db.prepare(`UPDATE check_agents SET guard_provisioned_at=?
		WHERE id=? AND guard_secret_enc IS NOT NULL AND last_hello_at=0 AND guard_last_heartbeat_at=0 AND guard_stale_alerted_at=0`);
	const getGuardHeartbeatStmt = db.prepare(`SELECT guard_provisioned_at,guard_last_heartbeat_at,
		guard_last_heartbeat_boot_id,guard_stale_alerted_at FROM check_agents WHERE id=?`);
	const getGuardSessionNonceStmt = db.prepare("SELECT guard_session_nonce FROM check_agents WHERE id=?");
	const rotateGuardSessionNonceStmt = db.prepare("UPDATE check_agents SET guard_session_nonce=? WHERE id=?");
	const acceptGuardHeartbeatStmt = db.prepare(`UPDATE check_agents SET guard_last_heartbeat_at=?,
		guard_last_heartbeat_occurred_at=?,guard_last_heartbeat_nonce=?,guard_last_heartbeat_boot_id=?
		WHERE id=? AND last_boot_id=? AND guard_secret_enc IS NOT NULL
		AND (guard_last_heartbeat_boot_id<>? OR guard_last_heartbeat_occurred_at<?)`);
	const claimGuardStaleStmt = db.prepare(`UPDATE check_agents SET guard_stale_alerted_at=?,stale=1
		WHERE id=? AND guard_secret_enc IS NOT NULL AND online=1 AND protection_state='protected'
		AND (CASE WHEN guard_last_heartbeat_at>guard_provisioned_at THEN guard_last_heartbeat_at ELSE guard_provisioned_at END)<=?
		AND guard_stale_alerted_at<(CASE WHEN guard_last_heartbeat_at>guard_provisioned_at THEN guard_last_heartbeat_at ELSE guard_provisioned_at END)`);
	const getGuardCursorStmt = db.prepare(
		"SELECT guard_wal_ack_sequence,guard_wal_ack_signature FROM check_agents WHERE id=?",
	);
	const advanceGuardCursorStmt = db.prepare(`UPDATE check_agents SET guard_wal_ack_sequence=?,guard_wal_ack_signature=?
		WHERE id=? AND guard_wal_ack_sequence=? AND guard_wal_ack_signature=?`);
	const getLegacyGuardCursorStmt = db.prepare(
		"SELECT legacy_guard_wal_ack_sequence,legacy_guard_wal_ack_signature FROM check_agents WHERE id=?",
	);
	const advanceLegacyGuardCursorStmt =
		db.prepare(`UPDATE check_agents SET legacy_guard_wal_ack_sequence=?,legacy_guard_wal_ack_signature=?
		WHERE id=? AND legacy_guard_wal_ack_sequence=? AND legacy_guard_wal_ack_signature=?`);
	const findAuditByLegacyGuardSequenceStmt = db.prepare(`SELECT * FROM agent_audit_events WHERE agent_id=?
		AND json_valid(detail_json) AND json_extract(detail_json,'$.reportSource')='legacy_untrusted'
		AND CAST(json_extract(detail_json,'$.legacyWalSequence') AS INTEGER)=? LIMIT 1`);
	const findAuditByGuardSequenceStmt = db.prepare(`SELECT * FROM agent_audit_events WHERE agent_id=?
		AND json_valid(detail_json) AND json_extract(detail_json,'$.reportSource')='guard_http_v2'
		AND CAST(json_extract(detail_json,'$.guardWalSequence') AS INTEGER)=? LIMIT 1`);
	const listGuardWalRangeStmt = db.prepare(`SELECT * FROM agent_audit_events WHERE agent_id=?
		AND json_valid(detail_json) AND json_extract(detail_json,'$.reportSource')='guard_http_v2'
		AND CAST(json_extract(detail_json,'$.guardWalSequence') AS INTEGER) BETWEEN ? AND ?
		ORDER BY CAST(json_extract(detail_json,'$.guardWalSequence') AS INTEGER)`);
	const deleteAgentStmt = db.prepare("DELETE FROM check_agents WHERE id=?");

	const insertExit = db.prepare(`INSERT INTO exit_authorizations
    (id,agent_id,approved_by,reason,mode,challenge_code,code_hash,status,expires_at,created_at)
    VALUES (?,?,?,?,?,?,?,'pending',?,?)`);
	const getExitStmt = db.prepare("SELECT * FROM exit_authorizations WHERE id=?");
	const listExitsStmt = db.prepare(
		"SELECT * FROM exit_authorizations WHERE agent_id=? ORDER BY created_at DESC,id LIMIT ? OFFSET ?",
	);
	const wrongCodeStmt = db.prepare(`UPDATE exit_authorizations SET attempts=attempts+1,
    status=CASE WHEN attempts+1>=5 THEN 'locked' ELSE status END WHERE id=? AND status='pending'`);
	const useExitStmt = db.prepare(
		"UPDATE exit_authorizations SET status='used',used_at=? WHERE id=? AND status='pending'",
	);
	const expireExitStmt = db.prepare("UPDATE exit_authorizations SET status='expired' WHERE id=? AND status='pending'");
	const revokeExitStmt = db.prepare("UPDATE exit_authorizations SET status='revoked' WHERE id=? AND status='pending'");

	const insertAudit = db.prepare(`INSERT INTO agent_audit_events
    (id,agent_id,hostname,event_type,severity,detail_json,notified,occurred_at,recorded_at)
    VALUES (?,?,?,?,?,?,?,?,?)`);
	const getAuditStmt = db.prepare("SELECT * FROM agent_audit_events WHERE id=?");
	const findIssuedPermitStmt = db.prepare(`SELECT * FROM agent_audit_events WHERE agent_id=?
		AND event_type='exit_permit_issued' AND json_valid(detail_json)
		AND json_extract(detail_json,'$.authId')=? ORDER BY recorded_at DESC,id DESC LIMIT 1`);
	const findGuardOfflineReportStmt = db.prepare(`SELECT * FROM agent_audit_events WHERE agent_id=?
		AND event_type='offline_exit_reported' AND json_valid(detail_json)
		AND json_extract(detail_json,'$.reportSource')='guard_http_v2'
		AND json_extract(detail_json,'$.authId')=? AND json_extract(detail_json,'$.permitNonce')=?
		ORDER BY recorded_at DESC,id DESC LIMIT 1`);
	const findOfflinePreauditStmt = db.prepare(`SELECT * FROM agent_audit_events WHERE agent_id=?
		AND event_type='exit_authorized' AND json_valid(detail_json)
		AND json_extract(detail_json,'$.phase')='offline_code_issued'
		AND json_extract(detail_json,'$.challenge')=?
		ORDER BY recorded_at DESC,id DESC LIMIT 1`);
	const findAbnormalForGuardSessionStmt = db.prepare(`SELECT * FROM agent_audit_events WHERE agent_id=?
		AND event_type='abnormal_offline' AND severity='critical' AND json_valid(detail_json)
		AND json_extract(detail_json,'$.bootId')=?
		AND json_extract(detail_json,'$.guardSessionHash')=?
		AND json_extract(detail_json,'$.reason')='shutdown_unverified'
		ORDER BY recorded_at DESC,id DESC LIMIT 1`);
	const findAgentShutdownClaimForCorrectionStmt = db.prepare(`SELECT * FROM agent_audit_events
		WHERE agent_id=? AND event_type='host_shutdown' AND json_valid(detail_json)
		AND json_extract(detail_json,'$.source')='agent'
		AND json_extract(detail_json,'$.bootId')=?
		AND json_extract(detail_json,'$.reportSource') IN ('agent_ws','agent_wal','pending_wal')
		AND occurred_at BETWEEN ? AND ? AND recorded_at<=?
		ORDER BY recorded_at DESC,id DESC LIMIT 1`);
	const listAuditStmt = db.prepare(
		"SELECT * FROM agent_audit_events WHERE agent_id=? ORDER BY occurred_at DESC,id LIMIT ? OFFSET ?",
	);
	const getWalCursorStmt = db.prepare("SELECT wal_ack_sequence,wal_ack_signature FROM check_agents WHERE id=?");
	const advanceWalCursorStmt = db.prepare(
		"UPDATE check_agents SET wal_ack_sequence=?,wal_ack_signature=?,wal_ack_bytes=wal_ack_bytes+? WHERE id=? AND wal_ack_sequence=? AND wal_ack_signature=? AND wal_ack_bytes+?<=?",
	);
	const getWalUsageStmt = db.prepare(
		"SELECT wal_ack_bytes+guard_wal_bytes AS total_bytes FROM check_agents WHERE id=?",
	);
	const reserveGuardWalStmt = db.prepare(
		"UPDATE check_agents SET guard_wal_bytes=guard_wal_bytes+? WHERE id=? AND guard_wal_bytes+?<=?",
	);
	const reserveAgentAuditStmt = db.prepare(
		"UPDATE check_agents SET wal_ack_bytes=wal_ack_bytes+? WHERE id=? AND wal_ack_bytes+?<=?",
	);
	const reserveLegacyGuardStmt = db.prepare(
		"UPDATE check_agents SET legacy_guard_wal_bytes=legacy_guard_wal_bytes+? WHERE id=? AND legacy_guard_wal_bytes+?<=?",
	);
	const findAuditByWalSequenceStmt = db.prepare(
		"SELECT * FROM agent_audit_events WHERE agent_id=? AND (CASE WHEN json_valid(detail_json) THEN CAST(json_extract(detail_json,'$.walSequence') AS INTEGER) END)=? LIMIT 1",
	);
	const highestObservedWalStmt = db.prepare(
		"SELECT detail_json FROM agent_audit_events WHERE agent_id=? AND (CASE WHEN json_valid(detail_json) THEN CAST(json_extract(detail_json,'$.walSequence') AS INTEGER) END) IS NOT NULL ORDER BY (CASE WHEN json_valid(detail_json) THEN CAST(json_extract(detail_json,'$.walSequence') AS INTEGER) END) DESC LIMIT 1",
	);

	function getToken(id: string): AgentToken | null {
		const row = getTokenStmt.get(id);
		return row ? token(row) : null;
	}
	function getAgent(id: string): CheckAgent | null {
		const row = getAgentStmt.get(id);
		return row ? agent(row) : null;
	}
	function getExit(id: string): ExitAuthorization | null {
		const row = getExitStmt.get(id);
		return row ? exitAuthorization(row) : null;
	}
	function getAudit(id: string): AgentAuditEvent | null {
		const row = getAuditStmt.get(id);
		return row ? audit(row) : null;
	}

	return {
		/** The callback must be synchronous; audit records and the cursor commit together. */
		transaction<T>(work: () => T): T {
			db.exec("BEGIN IMMEDIATE");
			try {
				const result = work();
				db.exec("COMMIT");
				return result;
			} catch (error) {
				db.exec("ROLLBACK");
				throw error;
			}
		},
		getWalCursor(id: string): WalCursor | null {
			const row = getWalCursorStmt.get(id) as { wal_ack_sequence: number; wal_ack_signature: string } | undefined;
			return row ? { sequence: row.wal_ack_sequence, signature: row.wal_ack_signature } : null;
		},
		getGuardWalCursor(id: string): WalCursor | null {
			const row = getGuardCursorStmt.get(id) as
				| { guard_wal_ack_sequence: number; guard_wal_ack_signature: string }
				| undefined;
			return row ? { sequence: row.guard_wal_ack_sequence, signature: row.guard_wal_ack_signature } : null;
		},
		getLegacyGuardWalCursor(id: string): WalCursor | null {
			const row = getLegacyGuardCursorStmt.get(id) as
				| { legacy_guard_wal_ack_sequence: number; legacy_guard_wal_ack_signature: string }
				| undefined;
			return row
				? { sequence: row.legacy_guard_wal_ack_sequence, signature: row.legacy_guard_wal_ack_signature }
				: null;
		},
		advanceLegacyGuardWalCursor(id: string, expected: WalCursor, next: WalCursor): boolean {
			if (
				!Number.isSafeInteger(next.sequence) ||
				next.sequence !== expected.sequence + 1 ||
				next.sequence > MAX_AGENT_WAL_EVENTS ||
				!/^[a-f0-9]{64}$/.test(next.signature)
			)
				throw new Error("Invalid legacy Guard WAL cursor advance");
			return (
				advanceLegacyGuardCursorStmt.run(next.sequence, next.signature, id, expected.sequence, expected.signature)
					.changes === 1
			);
		},
		findAuditByLegacyGuardWalSequence(agentId: string, sequence: number): AgentAuditEvent | null {
			if (!Number.isSafeInteger(sequence) || sequence < 1) return null;
			const row = findAuditByLegacyGuardSequenceStmt.get(agentId, sequence);
			return row ? audit(row) : null;
		},
		getGuardHeartbeatState(id: string): {
			provisionedAt: number;
			lastReceivedAt: number;
			bootId: string;
			staleAlertedAt: number;
		} | null {
			const row = getGuardHeartbeatStmt.get(id) as
				| {
						guard_provisioned_at: number;
						guard_last_heartbeat_at: number;
						guard_last_heartbeat_boot_id: string;
						guard_stale_alerted_at: number;
				  }
				| undefined;
			return row
				? {
						provisionedAt: row.guard_provisioned_at,
						lastReceivedAt: row.guard_last_heartbeat_at,
						bootId: row.guard_last_heartbeat_boot_id,
						staleAlertedAt: row.guard_stale_alerted_at,
					}
				: null;
		},
		/** Rotate in the same transaction as a validated Agent hello; never expose this through Agent views. */
		rotateGuardSessionNonce(id: string): string {
			const nonce = randomBytes(16).toString("hex");
			if (rotateGuardSessionNonceStmt.run(nonce, id).changes !== 1) throw new Error("Missing Agent for Guard session");
			return nonce;
		},
		getGuardSessionNonce(id: string): string | null {
			const row = getGuardSessionNonceStmt.get(id) as { guard_session_nonce: string } | undefined;
			return row?.guard_session_nonce ?? null;
		},
		/** The durable boot/time CAS rejects replays even after a manager restart. */
		acceptGuardHeartbeat(id: string, bootId: string, nonce: string, occurredAt: number, receivedAt: number): boolean {
			return (
				acceptGuardHeartbeatStmt.run(receivedAt, occurredAt, nonce, bootId, id, bootId, bootId, occurredAt).changes ===
				1
			);
		},
		claimGuardHeartbeatStale(id: string, now: number, threshold: number): boolean {
			return claimGuardStaleStmt.run(now, id, threshold).changes === 1;
		},
		/** Arm the initial Guard heartbeat grace window once on a pre-enrolled Agent's very first hello. */
		armGuardHeartbeatGraceOnFirstHello(id: string, now: number): boolean {
			return armGuardGraceOnFirstHelloStmt.run(now, id).changes === 1;
		},
		advanceGuardWalCursor(id: string, expected: WalCursor, next: WalCursor): boolean {
			if (
				!Number.isSafeInteger(expected.sequence) ||
				!Number.isSafeInteger(next.sequence) ||
				next.sequence <= expected.sequence ||
				next.sequence > MAX_AGENT_WAL_EVENTS ||
				(expected.sequence === 0 ? expected.signature !== "" : !/^[a-f0-9]{64}$/.test(expected.signature)) ||
				!/^[a-f0-9]{64}$/.test(next.signature)
			)
				throw new Error("Invalid Guard WAL cursor advance");
			return (
				advanceGuardCursorStmt.run(next.sequence, next.signature, id, expected.sequence, expected.signature).changes ===
				1
			);
		},
		findAuditByGuardWalSequence(agentId: string, sequence: number): AgentAuditEvent | null {
			if (!Number.isSafeInteger(sequence) || sequence < 1) return null;
			const row = findAuditByGuardSequenceStmt.get(agentId, sequence);
			return row ? audit(row) : null;
		},
		listGuardWalRange(agentId: string, first: number, last: number): AgentAuditEvent[] {
			if (!Number.isSafeInteger(first) || !Number.isSafeInteger(last) || first < 1 || last - first > 8)
				throw new Error("Invalid Guard WAL range");
			if (last < first) return [];
			return listGuardWalRangeStmt.all(agentId, first, last).map(audit);
		},
		findIssuedExitPermit(agentId: string, authId: string): AgentAuditEvent | null {
			const row = findIssuedPermitStmt.get(agentId, authId);
			return row ? audit(row) : null;
		},
		findGuardOfflineReport(agentId: string, authId: string, nonce: string): AgentAuditEvent | null {
			const row = findGuardOfflineReportStmt.get(agentId, authId, nonce);
			return row ? audit(row) : null;
		},
		findOfflinePreaudit(agentId: string, challenge: string): AgentAuditEvent | null {
			const row = findOfflinePreauditStmt.get(agentId, challenge);
			return row ? audit(row) : null;
		},
		findAbnormalForGuardSession(agentId: string, bootId: string, sessionHash: string): AgentAuditEvent | null {
			const row = findAbnormalForGuardSessionStmt.get(agentId, bootId, sessionHash);
			return row ? audit(row) : null;
		},
		findAgentShutdownClaimForCorrection(
			agentId: string,
			bootId: string,
			guardOccurredAt: number,
			recordedBefore: number,
		): AgentAuditEvent | null {
			const row = findAgentShutdownClaimForCorrectionStmt.get(
				agentId,
				bootId,
				guardOccurredAt - 3_000,
				guardOccurredAt + 3_000,
				recordedBefore,
			);
			return row ? audit(row) : null;
		},
		getWalUsage(id: string): number | null {
			const row = getWalUsageStmt.get(id) as { total_bytes: number } | undefined;
			return row?.total_bytes ?? null;
		},
		reserveGuardWalBudget(id: string, bytes: number): boolean {
			// A signed audit detail can contain 32 bounded UTF-8 fields. Reserve its
			// actual persisted bytes, not just the smaller Guard transport envelope.
			if (!Number.isSafeInteger(bytes) || bytes < 1 || bytes > 512 * 1024)
				throw new Error("Invalid guard WAL audit size");
			return reserveGuardWalStmt.run(bytes, id, bytes, MAX_AGENT_WAL_BYTES).changes === 1;
		},
		reserveAgentAuditBudget(id: string, bytes: number): boolean {
			if (!Number.isSafeInteger(bytes) || bytes < 1 || bytes > 512 * 1024) throw new Error("Invalid Agent audit size");
			return reserveAgentAuditStmt.run(bytes, id, bytes, MAX_AGENT_WAL_BYTES).changes === 1;
		},
		reserveLegacyGuardAuditBudget(id: string, bytes: number): boolean {
			if (!Number.isSafeInteger(bytes) || bytes < 1 || bytes > 512 * 1024)
				throw new Error("Invalid legacy Guard audit size");
			return reserveLegacyGuardStmt.run(bytes, id, bytes, MAX_LEGACY_GUARD_AUDIT_BYTES).changes === 1;
		},
		advanceWalCursor(id: string, expected: WalCursor, next: WalCursor, addedBytes: number): boolean {
			if (
				!Number.isSafeInteger(next.sequence) ||
				next.sequence < expected.sequence ||
				next.sequence > MAX_AGENT_WAL_EVENTS ||
				!Number.isSafeInteger(addedBytes) ||
				addedBytes < 0 ||
				// A legacy hello can legally carry up to an 8 MiB frame. Its serialized
				// event bytes are smaller than that frame; the persistent total remains 256 MiB.
				addedBytes > 8 * 1024 * 1024 ||
				(next.sequence === 0 ? next.signature !== "" : !/^[a-f0-9]{64}$/.test(next.signature))
			)
				throw new Error("Invalid WAL cursor advance");
			return (
				advanceWalCursorStmt.run(
					next.sequence,
					next.signature,
					addedBytes,
					id,
					expected.sequence,
					expected.signature,
					addedBytes,
					MAX_AGENT_WAL_BYTES,
				).changes === 1
			);
		},
		findAuditByWalSequence(agentId: string, sequence: number): AgentAuditEvent | null {
			const row = findAuditByWalSequenceStmt.get(agentId, sequence);
			return row ? audit(row) : null;
		},
		highestObservedWal(agentId: string): WalCursor {
			const row = highestObservedWalStmt.get(agentId) as { detail_json: string } | undefined;
			if (!row) return { sequence: 0, signature: "" };
			const detail: unknown = JSON.parse(row.detail_json);
			if (
				typeof detail !== "object" ||
				detail === null ||
				!("walSequence" in detail) ||
				!("walSignature" in detail) ||
				typeof detail.walSequence !== "number" ||
				!Number.isSafeInteger(detail.walSequence) ||
				detail.walSequence < 1 ||
				typeof detail.walSignature !== "string" ||
				!/^[a-f0-9]{64}$/.test(detail.walSignature)
			)
				throw new Error("Invalid persisted WAL anchor");
			return { sequence: detail.walSequence, signature: detail.walSignature };
		},
		createToken(input: {
			id?: string;
			label: string;
			plainToken: string;
			defaultSystemId?: string | null;
			boundAgentId?: string | null;
		}): AgentToken {
			if (input.boundAgentId !== undefined && input.boundAgentId !== null && !input.boundAgentId.trim())
				throw new Error("A single-device token requires an agent identity");
			const id = input.id ?? randomUUID();
			insertToken.run(
				id,
				input.label,
				hashAgentToken(input.plainToken),
				input.defaultSystemId ?? null,
				input.boundAgentId ?? null,
				Date.now(),
			);
			return getToken(id) as AgentToken;
		},
		getToken,
		/** Read-only check: failed WS handshakes and rejected Guard reports must not write the WAL. */
		authenticateToken(plainToken: string): AgentToken | null {
			if (!plainToken) return null;
			const row = byTokenHash.get(hashAgentToken(plainToken));
			return row ? token(row) : null;
		},
		/** Record successful Agent use at most once a minute, even under concurrent requests. */
		touchToken(id: string, at = Date.now()): boolean {
			if (!Number.isSafeInteger(at) || at < 0) throw new RangeError("Invalid token use timestamp");
			return useTokenStmt.run(at, id, at - AGENT_TOKEN_TOUCH_INTERVAL_MS).changes === 1;
		},
		listTokens(options: Page = {}): AgentToken[] {
			const [limit, offset] = page(options);
			return listTokensStmt.all(limit, offset).map(token);
		},
		revokeToken(id: string): boolean {
			return revokeTokenStmt.run(id).changes > 0;
		},
		createAgent(input: NewAgent): CheckAgent {
			const enrollmentToken = getToken(input.tokenId);
			if (enrollmentToken?.boundAgentId && enrollmentToken.boundAgentId !== input.id)
				throw new Error("Agent token is bound to another device");
			const now = Date.now();
			insertAgent.run(
				input.id,
				input.hostname,
				input.displayName,
				input.osType,
				input.osDistro,
				input.osArch,
				JSON.stringify(input.ipAddrs ?? []),
				input.agentVersion,
				input.guardEnabled === false ? 0 : 1,
				input.tokenId,
				encryptDeviceSecret(key, input.id, input.deviceSecret),
				input.guardSecret ? encryptGuardSecret(key, input.id, input.guardSecret) : null,
				input.guardSecret ? now : 0,
				input.lastHeartbeatAt ?? now,
				input.lastBootId ?? "",
				now,
				now,
			);
			return getAgent(input.id) as CheckAgent;
		},
		/** Admin-only caller: rotate a never-used, single-device enrollment after its one-time response was lost. */
		recoverInitialEnrollment(input: {
			agentId: string;
			expectedTokenId: string;
			plainToken: string;
			deviceSecret: Buffer;
			guardSecret: Buffer;
			approvedBy: string;
			reason: string;
		}): { agent: CheckAgent; tokenView: AgentToken } {
			if (input.deviceSecret.length !== 32 || input.guardSecret.length !== 32 || !input.reason.trim()) {
				throw new RangeError("Invalid initial enrollment recovery input");
			}
			db.exec("BEGIN IMMEDIATE");
			try {
				const candidate = initialEnrollmentCandidateStmt.get(input.agentId) as
					| InitialEnrollmentCandidateRow
					| undefined;
				const oldToken = getToken(input.expectedTokenId);
				const evidence = initialEnrollmentEvidenceStmt.get(
					input.agentId,
					input.agentId,
					input.agentId,
					input.agentId,
				) as { total: number };
				if (
					!candidate ||
					candidate.token_id !== input.expectedTokenId ||
					!oldToken ||
					oldToken.revoked ||
					oldToken.lastUsedAt !== null ||
					oldToken.boundAgentId !== input.agentId ||
					(countAgentsByTokenStmt.get(input.expectedTokenId) as { total: number }).total !== 1 ||
					candidate.online !== 0 ||
					candidate.stale !== 0 ||
					candidate.protection_state !== "protected" ||
					candidate.last_hello_at !== 0 ||
					candidate.last_heartbeat_at !== 0 ||
					candidate.last_boot_id !== "" ||
					candidate.abnormal_acked_at !== 0 ||
					candidate.wal_ack_sequence !== 0 ||
					candidate.wal_ack_signature !== "" ||
					candidate.wal_ack_bytes !== 0 ||
					candidate.guard_wal_ack_sequence !== 0 ||
					candidate.guard_wal_ack_signature !== "" ||
					candidate.guard_wal_bytes !== 0 ||
					candidate.legacy_guard_wal_ack_sequence !== 0 ||
					candidate.legacy_guard_wal_ack_signature !== "" ||
					candidate.legacy_guard_wal_bytes !== 0 ||
					candidate.guard_last_heartbeat_at !== 0 ||
					candidate.guard_last_heartbeat_occurred_at !== 0 ||
					candidate.guard_last_heartbeat_nonce !== "" ||
					candidate.guard_last_heartbeat_boot_id !== "" ||
					candidate.guard_session_nonce !== "" ||
					candidate.guard_stale_alerted_at !== 0 ||
					evidence.total !== 0
				) {
					throw new InitialEnrollmentRecoveryConflict();
				}
				const now = Date.now();
				const newTokenId = randomUUID();
				insertToken.run(
					newTokenId,
					oldToken.label,
					hashAgentToken(input.plainToken),
					oldToken.defaultSystemId,
					input.agentId,
					now,
				);
				if (revokeTokenStmt.run(input.expectedTokenId).changes !== 1) {
					throw new InitialEnrollmentRecoveryConflict();
				}
				if (
					replaceInitialEnrollmentStmt.run(
						newTokenId,
						encryptDeviceSecret(key, input.agentId, input.deviceSecret),
						encryptGuardSecret(key, input.agentId, input.guardSecret),
						now,
						now,
						input.agentId,
						input.expectedTokenId,
					).changes !== 1
				) {
					throw new InitialEnrollmentRecoveryConflict();
				}
				insertAudit.run(
					randomUUID(),
					input.agentId,
					candidate.hostname,
					"initial_enrollment_replaced",
					"info",
					JSON.stringify({
						approvedBy: input.approvedBy,
						reason: input.reason,
						oldTokenId: input.expectedTokenId,
						newTokenId,
					}),
					0,
					now,
					now,
				);
				const result = { agent: getAgent(input.agentId) as CheckAgent, tokenView: getToken(newTokenId) as AgentToken };
				db.exec("COMMIT");
				return result;
			} catch (error) {
				db.exec("ROLLBACK");
				throw error;
			}
		},
		getAgent,
		listAgents(options: Page = {}): CheckAgent[] {
			const [limit, offset] = page(options);
			return listAgentsStmt.all(limit, offset).map(agent);
		},
		countAgentsByToken(tokenId: string): number {
			const row = countAgentsByTokenStmt.get(tokenId) as { total: number };
			return row.total;
		},
		updateAgent(id: string, patch: Partial<Omit<CheckAgent, "id" | "createdAt" | "updatedAt">>): CheckAgent | null {
			const current = getAgent(id);
			if (!current) return null;
			const next = { ...current, ...patch };
			if (next.tokenId !== current.tokenId) {
				const enrollmentToken = getToken(next.tokenId);
				if (enrollmentToken?.boundAgentId && enrollmentToken.boundAgentId !== id)
					throw new Error("Agent token is bound to another device");
			}
			updateAgentStmt.run(
				next.hostname,
				next.displayName,
				next.osType,
				next.osDistro,
				next.osArch,
				JSON.stringify(next.ipAddrs),
				next.agentVersion,
				next.guardEnabled ? 1 : 0,
				next.protectionState,
				next.online ? 1 : 0,
				next.stale ? 1 : 0,
				next.tokenId,
				next.lastHeartbeatAt,
				next.lastHelloAt,
				next.lastBootId,
				next.abnormalAckedAt ?? 0,
				Date.now(),
				id,
			);
			return getAgent(id);
		},
		replaceDeviceSecret(id: string, secret: Buffer): boolean {
			return replaceSecretStmt.run(encryptDeviceSecret(key, id, secret), Date.now(), id).changes > 0;
		},
		/** First administrative provisioning only. Rotation requires a separately signed key epoch. */
		initializeGuardSecret(id: string, secret: Buffer): boolean {
			if (secret.length !== 32) throw new Error("Guard secret must be exactly 32 bytes");
			const now = Date.now();
			return initializeGuardSecretStmt.run(encryptGuardSecret(key, id, secret), now, now, id).changes === 1;
		},
		/** Internal-only Guard key use; never include it in API views or endpoint welcome frames. */
		decryptGuardSecret(id: string): Buffer | null {
			const row = getAgentStmt.get(id) as unknown as AgentRow | undefined;
			return row?.guard_secret_enc ? decryptGuardSecret(key, id, row.guard_secret_enc) : null;
		},
		/** Cheap, read-only pre-auth check; invalid requests never decrypt on every repeat. */
		authenticateGuardBearer(id: string, offered: string): boolean {
			if (!id || id.length > 160 || !/^[a-f0-9]{64}$/.test(offered)) return false;
			const row = getGuardCiphertextStmt.get(id) as { guard_secret_enc: string | null } | undefined;
			const ciphertext = row?.guard_secret_enc;
			const previous = guardBearerDigests.get(id);
			if (!ciphertext) {
				if (previous) {
					previous.digest.fill(0);
					guardBearerDigests.delete(id);
				}
				return false;
			}
			let current = previous;
			if (!current || current.ciphertext !== ciphertext) {
				if (current) current.digest.fill(0);
				guardBearerDigests.delete(id);
				const secret = decryptGuardSecret(key, id, ciphertext);
				let expected: Buffer | undefined;
				try {
					expected = deriveGuardBearer(secret);
					current = { ciphertext, digest: createHash("sha256").update(expected).digest() };
				} finally {
					expected?.fill(0);
					secret.fill(0);
				}
				guardBearerDigests.set(id, current);
				if (guardBearerDigests.size > MAX_GUARD_BEARER_DIGESTS) {
					const oldest = guardBearerDigests.keys().next().value;
					if (oldest !== undefined) {
						guardBearerDigests.get(oldest)?.digest.fill(0);
						guardBearerDigests.delete(oldest);
					}
				}
			}
			const offeredBytes = Buffer.from(offered, "hex");
			try {
				const supplied = createHash("sha256").update(offeredBytes).digest();
				return timingSafeEqual(supplied, current.digest);
			} finally {
				offeredBytes.fill(0);
			}
		},
		/** Internal-only secret use; never include this value in API or WS views. */
		decryptDeviceSecret(id: string): Buffer | null {
			const row = getAgentStmt.get(id) as unknown as AgentRow | undefined;
			return row ? decryptDeviceSecret(key, id, row.device_secret_enc) : null;
		},
		deleteAgent(id: string): boolean {
			return deleteAgentStmt.run(id).changes > 0;
		},
		createExitAuthorization(input: {
			id?: string;
			agentId: string;
			approvedBy: string;
			reason: string;
			mode?: ExitMode;
			challengeCode?: string;
			code: string;
			expiresAt: number;
		}): ExitAuthorization {
			if (!/^\d{8}$/.test(input.code)) throw new Error("Exit code must be exactly 8 digits");
			if (input.mode === "offline_challenge" && !/^[A-Z0-9]{6}$/.test(input.challengeCode ?? "")) {
				throw new Error("Offline challenge must be six uppercase alphanumeric characters");
			}
			const id = input.id ?? randomUUID();
			const digest = hashExitCode(key, id, input.agentId, input.code).toString("hex");
			insertExit.run(
				id,
				input.agentId,
				input.approvedBy,
				input.reason,
				input.mode ?? "online",
				input.challengeCode ?? "",
				digest,
				input.expiresAt,
				Date.now(),
			);
			return getExit(id) as ExitAuthorization;
		},
		getExitAuthorization: getExit,
		listExitAuthorizations(agentId: string, options: Page = {}): ExitAuthorization[] {
			const [limit, offset] = page(options);
			return listExitsStmt.all(agentId, limit, offset).map(exitAuthorization);
		},
		verifyExitCode(
			id: string,
			code: string,
			now = Date.now(),
		): { ok: boolean; status: ExitStatus | "missing"; attempts: number } {
			db.exec("BEGIN IMMEDIATE");
			try {
				const row = getExitStmt.get(id) as unknown as ExitRow | undefined;
				if (!row) {
					db.exec("COMMIT");
					return { ok: false, status: "missing", attempts: 0 };
				}
				if (row.status !== "pending") {
					db.exec("COMMIT");
					return { ok: false, status: row.status, attempts: row.attempts };
				}
				if (now >= row.expires_at) {
					expireExitStmt.run(id);
					db.exec("COMMIT");
					return { ok: false, status: "expired", attempts: row.attempts };
				}
				const expected = Buffer.from(row.code_hash, "hex");
				const actual = hashExitCode(key, id, row.agent_id, code);
				const valid = expected.length === actual.length && timingSafeEqual(expected, actual) && /^\d{8}$/.test(code);
				if (valid) {
					useExitStmt.run(now, id);
					db.exec("COMMIT");
					return { ok: true, status: "used", attempts: row.attempts };
				}
				wrongCodeStmt.run(id);
				const attempts = row.attempts + 1;
				db.exec("COMMIT");
				return { ok: false, status: attempts >= 5 ? "locked" : "pending", attempts };
			} catch (error) {
				db.exec("ROLLBACK");
				throw error;
			}
		},
		revokeExitAuthorization(id: string): boolean {
			return revokeExitStmt.run(id).changes > 0;
		},
		appendAudit(input: NewAudit): AgentAuditEvent {
			const id = input.id ?? randomUUID();
			insertAudit.run(
				id,
				input.agentId,
				input.hostname,
				input.eventType,
				input.severity,
				input.detailJson,
				input.notified ? 1 : 0,
				input.occurredAt,
				Date.now(),
			);
			return getAudit(id) as AgentAuditEvent;
		},
		getAudit,
		listAudit(agentId: string, options: Page = {}): AgentAuditEvent[] {
			const [limit, offset] = page(options);
			return listAuditStmt.all(agentId, limit, offset).map(audit);
		},
	};
}
