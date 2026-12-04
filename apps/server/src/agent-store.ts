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

export type AgentOs = "windows" | "linux" | "kylinos";
export type AgentArch = "amd64" | "arm64";
export type ProtectionState = "protected" | "exit_authorized" | "abnormal_offline" | "maintenance";
export type ExitStatus = "pending" | "used" | "expired" | "locked" | "revoked";
export type ExitMode = "online" | "offline_challenge";
export type AuditSeverity = "critical" | "high" | "medium" | "info";

export interface AgentToken {
	id: string;
	label: string;
	defaultSystemId: string | null;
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
	lastBootId: string;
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

interface TokenRow {
	id: string;
	label: string;
	default_system_id: string | null;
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
	last_heartbeat_at: number;
	last_boot_id: string;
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

function page({ limit = 50, offset = 0 }: Page): [number, number] {
	if (!Number.isSafeInteger(limit) || limit < 1 || limit > 500 || !Number.isSafeInteger(offset) || offset < 0) {
		throw new RangeError("Invalid agent page");
	}
	return [limit, offset];
}
function token(row: object): AgentToken {
	const r = row as TokenRow;
	return {
		id: r.id,
		label: r.label,
		defaultSystemId: r.default_system_id,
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
		lastBootId: r.last_boot_id,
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

export type NewAgent = Pick<
	CheckAgent,
	"id" | "hostname" | "displayName" | "osType" | "osDistro" | "osArch" | "agentVersion" | "tokenId"
> &
	Partial<Pick<CheckAgent, "ipAddrs" | "guardEnabled" | "lastHeartbeatAt" | "lastBootId">> & { deviceSecret: Buffer };
export type NewAudit = Pick<
	AgentAuditEvent,
	"agentId" | "hostname" | "eventType" | "severity" | "detailJson" | "occurredAt"
> &
	Partial<Pick<AgentAuditEvent, "id" | "notified">>;

export function createAgentStore(db: DatabaseSync, encryptionKey: Buffer) {
	if (encryptionKey.length !== 32) throw new Error("Agent store requires a 32-byte encryption key");
	const key = Buffer.from(encryptionKey);
	const insertToken = db.prepare(`INSERT INTO agent_tokens
    (id,label,token_hash,default_system_id,revoked,created_at) VALUES (?,?,?,?,0,?)`);
	const getTokenStmt = db.prepare("SELECT * FROM agent_tokens WHERE id=?");
	const byTokenHash = db.prepare("SELECT * FROM agent_tokens WHERE token_hash=? AND revoked=0");
	const listTokensStmt = db.prepare("SELECT * FROM agent_tokens ORDER BY created_at DESC,id LIMIT ? OFFSET ?");
	const useTokenStmt = db.prepare("UPDATE agent_tokens SET last_used_at=? WHERE id=?");
	const revokeTokenStmt = db.prepare("UPDATE agent_tokens SET revoked=1 WHERE id=? AND revoked=0");

	const insertAgent = db.prepare(`INSERT INTO check_agents
    (id,hostname,display_name,os_type,os_distro,os_arch,ip_addrs,agent_version,guard_enabled,
     token_id,device_secret_enc,last_heartbeat_at,last_boot_id,created_at,updated_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
	const getAgentStmt = db.prepare("SELECT * FROM check_agents WHERE id=?");
	const listAgentsStmt = db.prepare("SELECT * FROM check_agents ORDER BY updated_at DESC,id LIMIT ? OFFSET ?");
	const updateAgentStmt = db.prepare(`UPDATE check_agents SET hostname=?,display_name=?,os_type=?,os_distro=?,
    os_arch=?,ip_addrs=?,agent_version=?,guard_enabled=?,protection_state=?,online=?,stale=?,token_id=?,
    last_heartbeat_at=?,last_boot_id=?,updated_at=? WHERE id=?`);
	const replaceSecretStmt = db.prepare("UPDATE check_agents SET device_secret_enc=?,updated_at=? WHERE id=?");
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
	const listAuditStmt = db.prepare(
		"SELECT * FROM agent_audit_events WHERE agent_id=? ORDER BY occurred_at DESC,id LIMIT ? OFFSET ?",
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
		createToken(input: {
			id?: string;
			label: string;
			plainToken: string;
			defaultSystemId?: string | null;
		}): AgentToken {
			const id = input.id ?? randomUUID();
			insertToken.run(id, input.label, hashAgentToken(input.plainToken), input.defaultSystemId ?? null, Date.now());
			return getToken(id) as AgentToken;
		},
		getToken,
		authenticateToken(plainToken: string): AgentToken | null {
			if (!plainToken) return null;
			const row = byTokenHash.get(hashAgentToken(plainToken));
			if (!row) return null;
			const result = token(row);
			useTokenStmt.run(Date.now(), result.id);
			return getToken(result.id);
		},
		listTokens(options: Page = {}): AgentToken[] {
			const [limit, offset] = page(options);
			return listTokensStmt.all(limit, offset).map(token);
		},
		revokeToken(id: string): boolean {
			return revokeTokenStmt.run(id).changes > 0;
		},
		createAgent(input: NewAgent): CheckAgent {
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
				input.lastHeartbeatAt ?? now,
				input.lastBootId ?? "",
				now,
				now,
			);
			return getAgent(input.id) as CheckAgent;
		},
		getAgent,
		listAgents(options: Page = {}): CheckAgent[] {
			const [limit, offset] = page(options);
			return listAgentsStmt.all(limit, offset).map(agent);
		},
		updateAgent(id: string, patch: Partial<Omit<CheckAgent, "id" | "createdAt" | "updatedAt">>): CheckAgent | null {
			const current = getAgent(id);
			if (!current) return null;
			const next = { ...current, ...patch };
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
				next.lastBootId,
				Date.now(),
				id,
			);
			return getAgent(id);
		},
		replaceDeviceSecret(id: string, secret: Buffer): boolean {
			return replaceSecretStmt.run(encryptDeviceSecret(key, id, secret), Date.now(), id).changes > 0;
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
