/** Token-bound guard ingress and administrator-only endpoint operations. */
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { closeSync, constants, createReadStream, fstatSync, lstatSync, openSync } from "node:fs";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { Readable } from "node:stream";
import { isDeepStrictEqual } from "node:util";
import type { AgentAuditEvent, AgentToken, CheckAgent, createAgentStore, Page } from "../agent-store.js";
import type { AgentDownFrame } from "./agent-protocol.js";
import type { AgentExitAuth } from "./exit-auth.js";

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
}

export interface GuardEvent {
	agentId: string;
	eventId: string;
	eventType: "guard_detected_kill";
	occurredAt: number;
	detail: Record<string, string | number | boolean | null>;
	signature: string;
	walSequence: number;
	walPrevious: string;
}

export class EndpointAuthenticationError extends Error {}
export class InvalidGuardEventError extends Error {}
export class ImmutableAuditConflictError extends Error {}
export class InvalidGuardSignatureError extends Error {}

const id = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$/;
const secretName = /token|secret|password|^code$|^code_?hash$/i;
const platforms = new Set(["linux-amd64", "linux-arm64", "windows-amd64"]);
const scopes = new Set<Scope>(["os_pkg", "java_jar", "python_pip", "node_npm", "ports_procs"]);
const probeKeys = new Set<ProbeKey>(["process_cmdlines", "service_version", "config_grep", "port_listen_check"]);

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
			(item === null ||
				typeof item === "boolean" ||
				(typeof item === "string" && item.length <= 2048) ||
				(typeof item === "number" && Number.isSafeInteger(item))),
	);
}
export function parseGuardEvent(value: unknown): GuardEvent | null {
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
				].includes(key),
		)
	)
		return null;
	if (
		typeof value.agentId !== "string" ||
		!id.test(value.agentId) ||
		typeof value.eventId !== "string" ||
		!id.test(value.eventId) ||
		value.eventType !== "guard_detected_kill" ||
		typeof value.occurredAt !== "number" ||
		!Number.isSafeInteger(value.occurredAt) ||
		value.occurredAt < 0 ||
		!validDetail(value.detail) ||
		typeof value.signature !== "string" ||
		!/^[a-f0-9]{64}$/.test(value.signature) ||
		typeof value.walSequence !== "number" ||
		!Number.isSafeInteger(value.walSequence) ||
		value.walSequence < 1 ||
		typeof value.walPrevious !== "string" ||
		(value.walSequence === 1 ? value.walPrevious !== "" : !/^[a-f0-9]{64}$/.test(value.walPrevious))
	)
		return null;
	return value as unknown as GuardEvent;
}

/** Reproduce Go auditlog.signedFields encoding and domain-separated HMAC. */
function verifyGuardSignature(secret: Buffer, event: GuardEvent): boolean {
	const detail = Object.fromEntries(Object.entries(event.detail).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
	const payload = JSON.stringify({
		seq: event.walSequence,
		prev: event.walPrevious,
		agentId: event.agentId,
		eventId: event.eventId,
		eventType: event.eventType,
		occurredAt: event.occurredAt,
		detail,
	}).replace(/[<>&\u2028\u2029]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`);
	const expected = createHmac("sha256", secret).update("SENTINEL-AUDIT-v1\n").update(payload).digest();
	const offered = Buffer.from(event.signature, "hex");
	return offered.length === expected.length && timingSafeEqual(offered, expected);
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
function boundedPage(options: Page = {}): Required<Page> {
	const limit = options.limit ?? 50;
	const offset = options.offset ?? 0;
	if (!Number.isSafeInteger(limit) || limit < 1 || limit > 500 || !Number.isSafeInteger(offset) || offset < 0)
		throw new RangeError("Invalid page");
	return { limit, offset };
}

export class AgentAuditService {
	readonly #store: Store;
	readonly #gateway: AuditGateway;
	readonly #exitAuth: AgentExitAuth;
	readonly #downloadsDir: string;
	readonly #onAlert: (event: AgentAuditEvent) => Promise<void> | void;
	readonly #allAudit;

	constructor(
		db: DatabaseSync,
		store: Store,
		options: {
			gateway: AuditGateway;
			exitAuth: AgentExitAuth;
			downloadsDir: string;
			onAlert?: (event: AgentAuditEvent) => Promise<void> | void;
		},
	) {
		this.#store = store;
		this.#gateway = options.gateway;
		this.#exitAuth = options.exitAuth;
		this.#downloadsDir = options.downloadsDir;
		this.#onAlert = options.onAlert ?? (() => undefined);
		this.#allAudit = db.prepare("SELECT * FROM agent_audit_events ORDER BY occurred_at DESC,id LIMIT ? OFFSET ?");
	}

	/** Verify the signed WAL segment immediately; the later hello proves full-chain continuity. */
	async reportAbnormalExit(plainToken: string, body: unknown): Promise<AgentAuditEvent | null> {
		const event = parseGuardEvent(body);
		if (!event) throw new InvalidGuardEventError("Invalid guard event");
		const token = this.#store.authenticateToken(plainToken);
		const agent = this.#store.getAgent(event.agentId);
		if (!token || !agent || token.id !== agent.tokenId) throw new EndpointAuthenticationError("Invalid endpoint token");
		const previous = this.#store.getAudit(event.eventId);
		if (previous) {
			const detail: unknown = JSON.parse(previous.detailJson);
			if (
				previous.agentId !== agent.id ||
				previous.eventType !== event.eventType ||
				previous.occurredAt !== event.occurredAt ||
				!object(detail) ||
				detail.walSignature !== event.signature ||
				detail.walSequence !== event.walSequence ||
				detail.walPrevious !== event.walPrevious ||
				!isDeepStrictEqual(
					Object.fromEntries(
						Object.entries(detail).filter(
							([key]) => !["walSignature", "walSequence", "walPrevious", "reportSource"].includes(key),
						),
					),
					event.detail,
				)
			)
				throw new ImmutableAuditConflictError("Conflicting immutable audit event");
			return null;
		}
		const secret = this.#store.decryptDeviceSecret(agent.id);
		if (!secret) throw new InvalidGuardSignatureError("Invalid guard signature");
		try {
			if (!verifyGuardSignature(secret, event)) throw new InvalidGuardSignatureError("Invalid guard signature");
		} finally {
			secret.fill(0);
		}
		const stored = this.#store.appendAudit({
			id: event.eventId,
			agentId: agent.id,
			hostname: agent.hostname,
			eventType: event.eventType,
			severity: "critical",
			occurredAt: event.occurredAt,
			detailJson: JSON.stringify({
				...event.detail,
				walSequence: event.walSequence,
				walPrevious: event.walPrevious,
				walSignature: event.signature,
				reportSource: "guard_http",
			}),
		});
		if (agent.protectionState === "protected")
			this.#store.updateAgent(agent.id, { protectionState: "abnormal_offline", online: false, stale: true });
		try {
			await this.#onAlert(stored);
		} catch {
			/* Durable audit must survive optional IM failure. */
		}
		return stored;
	}

	listAgents(options: Page = {}): CheckAgent[] {
		return this.#store.listAgents(boundedPage(options));
	}
	getAgentDetail(agentId: string) {
		const agent = this.#store.getAgent(agentId);
		if (!agent) throw new Error("Agent not found");
		return {
			agent,
			authorizations: this.#store.listExitAuthorizations(agentId),
			audits: this.#store.listAudit(agentId),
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
		return agentId ? this.#store.listAudit(agentId, page) : this.#allAudit.all(page.limit, page.offset).map(auditRow);
	}
	exportAudits(agentId?: string): Readable {
		const service = this;
		return Readable.from(
			(function* () {
				let offset = 0;
				for (;;) {
					const rows = service.listAudits(agentId, { limit: 500, offset });
					for (const row of rows) yield `${JSON.stringify(row)}\n`;
					if (rows.length < 500) return;
					offset += rows.length;
				}
			})(),
		);
	}
	collectSbom(agentId: string, requestedScopes: Scope[], timeoutMs?: number): Promise<AgentResult> {
		if (
			!this.#store.getAgent(agentId) ||
			requestedScopes.length < 1 ||
			requestedScopes.length > 5 ||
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
		const path = join(this.#downloadsDir, filename);
		const before = lstatSync(path);
		if (!before.isFile() || before.isSymbolicLink()) throw new Error("Invalid agent archive");
		const flags = constants.O_RDONLY | (process.platform === "win32" ? 0 : constants.O_NOFOLLOW);
		const fd = openSync(path, flags);
		try {
			const opened = fstatSync(fd);
			if (!opened.isFile() || opened.dev !== before.dev || opened.ino !== before.ino)
				throw new Error("Agent archive changed while opening");
			return {
				filename,
				contentType: "application/zip" as const,
				bytes: opened.size,
				stream: createReadStream(path, { fd, autoClose: true }),
			};
		} catch (error) {
			closeSync(fd);
			throw error;
		}
	}
}
