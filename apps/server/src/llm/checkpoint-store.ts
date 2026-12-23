/** Durable SQLite checkpoints so interrupted intranet LLM jobs resume strictly at the failed unit. */
import { createHash, randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";

export type LlmTaskKind = "notice_extract" | "campaign_match" | "campaign_triage" | "campaign_report";
export type LlmCheckpointStatus = "running" | "paused_llm_offline" | "completed" | "failed";

const LEASE_MS = 60_000;
const LEASE_RENEW_MS = 15_000;
const MAX_LEASE_RUNTIME_MS = 20 * 60_000;

export class LlmCheckpointBusyError extends Error {
	constructor() {
		super("LLM checkpoint is already running");
		this.name = "LlmCheckpointBusyError";
	}
}

export class LlmCheckpointLeaseLostError extends Error {
	constructor() {
		super("LLM checkpoint lease was lost before its result could be committed");
		this.name = "LlmCheckpointLeaseLostError";
	}
}

export interface LlmTaskCheckpoint {
	id: string;
	task_kind: LlmTaskKind;
	target_id: string;
	scope_hash: string;
	status: LlmCheckpointStatus;
	total_units: number;
	completed_units: number;
	completed_keys_json: string;
	payload_json: string;
	last_error: string | null;
	attempt_count: number;
	created_by: string;
	created_at: number;
	updated_at: number;
	lease_token: string;
	lease_expires_at: number;
}

export interface LlmCheckpointView {
	id: string;
	taskKind: LlmTaskKind;
	targetId: string;
	status: LlmCheckpointStatus;
	totalUnits: number;
	completedUnits: number;
	lastError: string | null;
	attemptCount: number;
	createdBy: string;
	createdAt: number;
	updatedAt: number;
	payload: Record<string, unknown>;
}

function stableJson(value: unknown): string {
	if (value === null || typeof value !== "object") return JSON.stringify(value);
	if (Array.isArray(value)) return `[${value.map((entry) => stableJson(entry)).join(",")}]`;
	const keys = Object.keys(value as Record<string, unknown>).sort();
	return `{${keys.map((key) => `${JSON.stringify(key)}:${stableJson((value as Record<string, unknown>)[key])}`).join(",")}}`;
}

export function computeScopeHash(parts: Record<string, unknown>): string {
	return createHash("sha256").update(stableJson(parts)).digest("hex").slice(0, 32);
}

export function parseCompletedKeys(jsonText: string): Set<string> {
	try {
		const parsed: unknown = JSON.parse(jsonText);
		if (Array.isArray(parsed)) {
			return new Set(parsed.filter((item): item is string => typeof item === "string" && item.length > 0));
		}
	} catch {
		/* corrupted JSON falls back to empty set */
	}
	return new Set();
}

export function parseCheckpointPayload(jsonText: string): Record<string, unknown> {
	try {
		const parsed: unknown = JSON.parse(jsonText);
		if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
			return parsed as Record<string, unknown>;
		}
	} catch {
		/* ignore */
	}
	return {};
}

export function toCheckpointView(row: LlmTaskCheckpoint): LlmCheckpointView {
	return {
		id: row.id,
		taskKind: row.task_kind,
		targetId: row.target_id,
		status: row.status,
		totalUnits: row.total_units,
		completedUnits: row.completed_units,
		lastError: row.last_error,
		attemptCount: row.attempt_count,
		createdBy: row.created_by,
		createdAt: row.created_at,
		updatedAt: row.updated_at,
		payload: parseCheckpointPayload(row.payload_json),
	};
}

function safeErrorText(error: unknown): string {
	const raw = error instanceof Error ? error.message : String(error ?? "LLM unavailable");
	return raw
		.replace(/[\r\n\t]+/g, " ")
		.trim()
		.slice(0, 1024);
}

export function createLlmCheckpointStore(db: DatabaseSync) {
	const leases = new Map<string, { token: string; timer: NodeJS.Timeout }>();
	const getById = db.prepare("SELECT * FROM llm_task_checkpoints WHERE id = ?");
	const getByKey = db.prepare(
		"SELECT * FROM llm_task_checkpoints WHERE task_kind = ? AND target_id = ? AND scope_hash = ?",
	);
	const insertRow = db.prepare(`INSERT OR IGNORE INTO llm_task_checkpoints
		(id, task_kind, target_id, scope_hash, status, total_units, completed_units, completed_keys_json, payload_json, last_error, attempt_count, created_by, created_at, updated_at, lease_token, lease_expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
	const deleteRow = db.prepare(
		"DELETE FROM llm_task_checkpoints WHERE id = ? AND (status <> 'running' OR lease_expires_at <= ?)",
	);
	const renewLease = db.prepare(
		"UPDATE llm_task_checkpoints SET lease_expires_at = ? WHERE id = ? AND lease_token = ? AND status = 'running' AND lease_expires_at > ?",
	);

	function mergePayload(currentJson: string, patch?: Record<string, unknown>): string {
		if (!patch) return currentJson;
		return JSON.stringify({ ...parseCheckpointPayload(currentJson), ...patch });
	}

	function stopLease(id: string): void {
		const owned = leases.get(id);
		if (!owned) return;
		clearInterval(owned.timer);
		leases.delete(id);
	}

	function startLease(id: string, token: string): void {
		const started = Date.now();
		const timer = setInterval(() => {
			if (Date.now() - started >= MAX_LEASE_RUNTIME_MS) {
				try {
					db.prepare(
						"UPDATE llm_task_checkpoints SET status='failed', last_error=?, lease_token='', lease_expires_at=0, updated_at=? WHERE id=? AND lease_token=? AND status='running'",
					).run("LLM checkpoint exceeded maximum lease runtime", Date.now(), id, token);
				} catch {
					/* A closed database is recovered by the next process after the lease expires. */
				}
				stopLease(id);
				return;
			}
			try {
				if (renewLease.run(Date.now() + LEASE_MS, id, token, Date.now()).changes !== 1) stopLease(id);
			} catch {
				// A transient SQLite busy error must not silently release an active owner.
				// The lease remains bounded and another renewal will retry.
			}
		}, LEASE_RENEW_MS);
		timer.unref();
		leases.set(id, { token, timer });
	}

	function ownedToken(id: string): string {
		const owned = leases.get(id);
		if (!owned) throw new LlmCheckpointLeaseLostError();
		return owned.token;
	}

	function assertChanged(changes: number | bigint, id: string): void {
		if (changes === 1) return;
		stopLease(id);
		throw new LlmCheckpointLeaseLostError();
	}

	return {
		get(id: string): LlmTaskCheckpoint | undefined {
			return getById.get(id) as unknown as LlmTaskCheckpoint | undefined;
		},
		find(taskKind: LlmTaskKind, targetId: string, scopeHash: string): LlmTaskCheckpoint | undefined {
			return getByKey.get(taskKind, targetId, scopeHash) as unknown as LlmTaskCheckpoint | undefined;
		},
		list(
			options: {
				status?: LlmCheckpointStatus | readonly LlmCheckpointStatus[];
				taskKind?: LlmTaskKind;
				targetId?: string;
				limit?: number;
				offset?: number;
			} = {},
		): LlmTaskCheckpoint[] {
			const conditions: string[] = [];
			const params: Array<string | number> = [];
			if (options.status) {
				const statuses = Array.isArray(options.status) ? options.status : [options.status];
				if (statuses.length > 0) {
					conditions.push(`status IN (${statuses.map(() => "?").join(",")})`);
					params.push(...statuses);
				}
			}
			if (options.taskKind) {
				conditions.push("task_kind = ?");
				params.push(options.taskKind);
			}
			if (options.targetId) {
				conditions.push("target_id = ?");
				params.push(options.targetId);
			}
			const where = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
			const limit = Math.min(Math.max(options.limit ?? 100, 1), 200);
			const offset = Math.max(options.offset ?? 0, 0);
			return db
				.prepare(`SELECT * FROM llm_task_checkpoints ${where} ORDER BY updated_at DESC, id DESC LIMIT ? OFFSET ?`)
				.all(...params, limit, offset) as unknown as LlmTaskCheckpoint[];
		},
		beginOrResume(input: {
			taskKind: LlmTaskKind;
			targetId: string;
			scopeHash: string;
			totalUnits: number;
			payload?: Record<string, unknown>;
			createdBy?: string;
		}): { checkpoint: LlmTaskCheckpoint; completedKeys: Set<string> } {
			const now = Date.now();
			const leaseToken = randomUUID();
			const existing = getByKey.get(input.taskKind, input.targetId, input.scopeHash) as unknown as
				| LlmTaskCheckpoint
				| undefined;
			if (existing) {
				const keys = parseCompletedKeys(existing.completed_keys_json);
				const nextPayload = mergePayload(existing.payload_json, input.payload);
				const nextTotal = Math.max(input.totalUnits, keys.size);
				const acquired = db
					.prepare(
						`UPDATE llm_task_checkpoints
					 SET status = 'running', total_units = ?, completed_units = ?, payload_json = ?, attempt_count = attempt_count + 1,
					     lease_token = ?, lease_expires_at = ?, updated_at = ?
					 WHERE id = ? AND (status <> 'running' OR lease_token = '' OR lease_expires_at <= ?)`,
					)
					.run(nextTotal, keys.size, nextPayload, leaseToken, now + LEASE_MS, now, existing.id, now);
				if (acquired.changes !== 1) throw new LlmCheckpointBusyError();
				startLease(existing.id, leaseToken);
				const updated = getById.get(existing.id) as unknown as LlmTaskCheckpoint;
				return { checkpoint: updated, completedKeys: keys };
			}
			const id = randomUUID();
			const inserted = insertRow.run(
				id,
				input.taskKind,
				input.targetId,
				input.scopeHash,
				"running",
				Math.max(0, input.totalUnits),
				0,
				"[]",
				JSON.stringify(input.payload ?? {}),
				null,
				1,
				(input.createdBy ?? "").slice(0, 128),
				now,
				now,
				leaseToken,
				now + LEASE_MS,
			);
			if (inserted.changes !== 1) {
				// Another connection inserted the same unique work unit between SELECT and INSERT.
				return this.beginOrResume(input);
			}
			startLease(id, leaseToken);
			const created = getById.get(id) as unknown as LlmTaskCheckpoint;
			return { checkpoint: created, completedKeys: new Set<string>() };
		},
		markUnitsCompleted(
			id: string,
			addedKeys: readonly string[],
			totalUnits?: number,
			payloadPatch?: Record<string, unknown>,
		): LlmTaskCheckpoint | undefined {
			const token = ownedToken(id);
			const existing = getById.get(id) as unknown as LlmTaskCheckpoint | undefined;
			if (!existing) throw new LlmCheckpointLeaseLostError();
			const keys = parseCompletedKeys(existing.completed_keys_json);
			for (const k of addedKeys) {
				if (k) keys.add(k);
			}
			const keyList = [...keys];
			const nextTotal = Math.max(totalUnits ?? existing.total_units, keyList.length);
			const nextPayload = mergePayload(existing.payload_json, payloadPatch);
			const changed = db
				.prepare(
					`UPDATE llm_task_checkpoints
				 SET total_units = ?, completed_units = ?, completed_keys_json = ?, payload_json = ?, updated_at = ?
				 WHERE id = ? AND lease_token = ? AND lease_expires_at > ? AND status = 'running'`,
				)
				.run(nextTotal, keyList.length, JSON.stringify(keyList), nextPayload, Date.now(), id, token, Date.now());
			assertChanged(changed.changes, id);
			return getById.get(id) as unknown as LlmTaskCheckpoint | undefined;
		},
		markPausedOffline(
			id: string,
			error: unknown,
			completedKeys?: ReadonlySet<string>,
			totalUnits?: number,
			payloadPatch?: Record<string, unknown>,
		): LlmTaskCheckpoint | undefined {
			const token = ownedToken(id);
			const existing = getById.get(id) as unknown as LlmTaskCheckpoint | undefined;
			if (!existing) throw new LlmCheckpointLeaseLostError();
			const keys = completedKeys ? [...completedKeys] : [...parseCompletedKeys(existing.completed_keys_json)];
			const nextTotal = Math.max(totalUnits ?? existing.total_units, keys.length);
			const nextPayload = mergePayload(existing.payload_json, payloadPatch);
			const changed = db
				.prepare(
					`UPDATE llm_task_checkpoints
				 SET status = 'paused_llm_offline', total_units = ?, completed_units = ?, completed_keys_json = ?, payload_json = ?, last_error = ?, updated_at = ?, lease_token = '', lease_expires_at = 0
				 WHERE id = ? AND lease_token = ? AND lease_expires_at > ? AND status = 'running'`,
				)
				.run(
					nextTotal,
					keys.length,
					JSON.stringify(keys),
					nextPayload,
					safeErrorText(error),
					Date.now(),
					id,
					token,
					Date.now(),
				);
			assertChanged(changed.changes, id);
			stopLease(id);
			return getById.get(id) as unknown as LlmTaskCheckpoint | undefined;
		},
		markCompleted(
			id: string,
			completedKeys?: ReadonlySet<string>,
			totalUnits?: number,
			payloadPatch?: Record<string, unknown>,
		): LlmTaskCheckpoint | undefined {
			const token = ownedToken(id);
			const existing = getById.get(id) as unknown as LlmTaskCheckpoint | undefined;
			if (!existing) throw new LlmCheckpointLeaseLostError();
			const keys = completedKeys ? [...completedKeys] : [...parseCompletedKeys(existing.completed_keys_json)];
			const nextTotal = Math.max(totalUnits ?? existing.total_units, keys.length);
			const nextPayload = mergePayload(existing.payload_json, payloadPatch);
			const changed = db
				.prepare(
					`UPDATE llm_task_checkpoints
				 SET status = 'completed', total_units = ?, completed_units = ?, completed_keys_json = ?, payload_json = ?, last_error = NULL, updated_at = ?, lease_token = '', lease_expires_at = 0
				 WHERE id = ? AND lease_token = ? AND lease_expires_at > ? AND status = 'running'`,
				)
				.run(nextTotal, keys.length, JSON.stringify(keys), nextPayload, Date.now(), id, token, Date.now());
			assertChanged(changed.changes, id);
			stopLease(id);
			return getById.get(id) as unknown as LlmTaskCheckpoint | undefined;
		},
		markFailed(id: string, error: unknown): LlmTaskCheckpoint | undefined {
			const token = ownedToken(id);
			const existing = getById.get(id) as unknown as LlmTaskCheckpoint | undefined;
			if (!existing) throw new LlmCheckpointLeaseLostError();
			const changed = db
				.prepare(
					"UPDATE llm_task_checkpoints SET status = 'failed', last_error = ?, updated_at = ?, lease_token = '', lease_expires_at = 0 WHERE id = ? AND lease_token = ? AND lease_expires_at > ? AND status = 'running'",
				)
				.run(safeErrorText(error), Date.now(), id, token, Date.now());
			assertChanged(changed.changes, id);
			stopLease(id);
			return getById.get(id) as unknown as LlmTaskCheckpoint | undefined;
		},
		abandon(id: string, error: unknown): void {
			if (!leases.has(id)) return;
			this.markFailed(id, error);
		},
		markSuperseded(id: string, replacementId: string): LlmTaskCheckpoint | undefined {
			if (id === replacementId) return getById.get(id) as unknown as LlmTaskCheckpoint | undefined;
			const oldRow = getById.get(id) as unknown as LlmTaskCheckpoint | undefined;
			const replacement = getById.get(replacementId) as unknown as LlmTaskCheckpoint | undefined;
			if (!oldRow || !replacement) return undefined;
			if (
				oldRow.task_kind !== replacement.task_kind ||
				oldRow.target_id !== replacement.target_id ||
				oldRow.created_by !== replacement.created_by ||
				oldRow.scope_hash === replacement.scope_hash
			) {
				throw new Error("Cannot supersede a checkpoint with unrelated work");
			}
			db.prepare(
				`UPDATE llm_task_checkpoints
				 SET status='failed', last_error='Input snapshot changed; replaced by a new checkpoint',
				     payload_json=?, updated_at=?
				 WHERE id=? AND status='paused_llm_offline' AND lease_token=''`,
			).run(mergePayload(oldRow.payload_json, { replacementCheckpointId: replacement.id }), Date.now(), id);
			return getById.get(id) as unknown as LlmTaskCheckpoint | undefined;
		},
		delete(id: string): boolean {
			return deleteRow.run(id, Date.now()).changes > 0;
		},
	};
}
