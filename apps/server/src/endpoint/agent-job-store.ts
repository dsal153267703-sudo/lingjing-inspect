/** Durable SQLite job queue for bounded at-least-once delivery, SHA-256 checks, and reconnect replay. */
import { createHash, randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";

export type AgentJobType = "sbom_collect" | "readonly_probe";
export type AgentJobStatus = "queued" | "dispatched" | "completed" | "failed" | "cancelled_revoked";

export interface AgentJob {
	id: string;
	agent_id: string;
	job_type: AgentJobType;
	payload_json: string;
	payload_sha256: string;
	campaign_id: string | null;
	system_id: string | null;
	dispatch_id: string | null;
	checklist_item_id: string | null;
	remediation_task_id: string | null;
	status: AgentJobStatus;
	attempt_count: number;
	max_attempts: number;
	result_sha256: string;
	result_json: string | null;
	error_message: string | null;
	requested_by: string;
	created_at: number;
	updated_at: number;
	completed_at: number | null;
	business_committed_at: number;
	next_retry_at: number;
	failure_kind: string;
	manual_request: number;
}

export interface AgentManualOutput {
	job_id: string;
	agent_id: string;
	job_type: AgentJobType;
	requested_by: string;
	payload_sha256: string;
	outcome: "success" | "failure";
	result_sha256: string;
	result_error: string | null;
	result_bytes: number;
	created_at: number;
	captured_at: number;
}

export interface AgentJobTombstone {
	id: string;
	agent_id: string;
	job_type: AgentJobType;
	payload_sha256: string;
	campaign_id: string | null;
	system_id: string | null;
	dispatch_id: string | null;
	checklist_item_id: string | null;
	remediation_task_id: string | null;
	requested_by: string;
	prior_status: AgentJobStatus;
	prior_result_sha256: string;
	prior_error_message: string | null;
	prior_business_committed_at: number;
	capture_state: "awaiting_result" | "quarantined_success" | "quarantined_failure";
	result_sha256: string;
	result_error: string | null;
	result_bytes: number;
	created_at: number;
	deleted_at: number;
	captured_at: number;
	cause: string;
}

export interface TombstoneCaptureReceipt {
	status: "accepted" | "duplicate";
	sha256: string;
	row: AgentJobTombstone;
}

export interface AgentJobView {
	id: string;
	agentId: string;
	jobType: AgentJobType;
	campaignId: string | null;
	systemId: string | null;
	dispatchId: string | null;
	checklistItemId: string | null;
	remediationTaskId: string | null;
	status: AgentJobStatus;
	attemptCount: number;
	maxAttempts: number;
	resultSha256: string;
	errorMessage: string | null;
	requestedBy: string;
	createdAt: number;
	updatedAt: number;
	completedAt: number | null;
	nextRetryAt: number;
	failureKind: string;
	manualRequest: boolean;
}

export interface EnqueueAgentJobInput {
	id?: string;
	agentId: string;
	jobType: AgentJobType;
	payload: Record<string, unknown>;
	campaignId?: string | null;
	systemId?: string | null;
	dispatchId?: string | null;
	checklistItemId?: string | null;
	remediationTaskId?: string | null;
	requestedBy?: string;
	maxAttempts?: number;
	manualRequest?: boolean;
}

export function toAgentJobView(row: AgentJob): AgentJobView {
	return {
		id: row.id,
		agentId: row.agent_id,
		jobType: row.job_type,
		campaignId: row.campaign_id,
		systemId: row.system_id,
		dispatchId: row.dispatch_id,
		checklistItemId: row.checklist_item_id,
		remediationTaskId: row.remediation_task_id,
		status: row.status,
		attemptCount: row.attempt_count,
		maxAttempts: row.max_attempts,
		resultSha256: row.result_sha256,
		errorMessage: row.error_message,
		requestedBy: row.requested_by,
		createdAt: row.created_at,
		updatedAt: row.updated_at,
		completedAt: row.completed_at,
		nextRetryAt: row.next_retry_at,
		failureKind: row.failure_kind,
		manualRequest: row.manual_request === 1,
	};
}

export type AgentJobStore = ReturnType<typeof createAgentJobStore>;

export const MAX_QUARANTINE_RESULT_BYTES = 32 * 1024 * 1024;
const MAX_AGENT_PENDING_MANUAL_BYTES = 128 * 1024 * 1024;

export function createAgentJobStore(db: DatabaseSync) {
	const getById = db.prepare("SELECT * FROM agent_jobs WHERE id = ?");
	const manualOutputColumns = `job_id,agent_id,job_type,requested_by,payload_sha256,outcome,
		result_sha256,result_error,result_bytes,created_at,captured_at`;
	const getManualOutputStmt = db.prepare(`SELECT ${manualOutputColumns} FROM agent_job_outputs WHERE job_id=?`);
	const getManualEvidenceStmt = db.prepare(
		`SELECT ${manualOutputColumns},result_blob FROM agent_job_outputs WHERE job_id=?`,
	);
	const manualAgentBytesStmt = db.prepare(`SELECT COALESCE(SUM(output.result_bytes),0) AS total
		FROM agent_job_outputs AS output
		LEFT JOIN agent_jobs AS job ON job.id=output.job_id
		LEFT JOIN agent_job_tombstones AS retired ON retired.id=output.job_id
		WHERE output.agent_id=? AND
			((job.id IS NOT NULL AND job.business_committed_at=0) OR
			 (job.id IS NULL AND (retired.id IS NULL OR retired.prior_business_committed_at=0)))`);
	const insertManualOutputStmt = db.prepare(`INSERT INTO agent_job_outputs
		(job_id,agent_id,job_type,requested_by,payload_sha256,outcome,result_sha256,result_blob,result_error,result_bytes,created_at,captured_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`);
	const tombstoneColumns = `id,agent_id,job_type,payload_sha256,campaign_id,system_id,dispatch_id,
		checklist_item_id,remediation_task_id,requested_by,prior_status,prior_result_sha256,
		prior_error_message,prior_business_committed_at,capture_state,result_sha256,result_error,
		result_bytes,created_at,deleted_at,captured_at,cause`;
	const getTombstoneStmt = db.prepare(`SELECT ${tombstoneColumns} FROM agent_job_tombstones WHERE id = ?`);
	const getTombstoneEvidenceStmt = db.prepare(
		`SELECT ${tombstoneColumns},result_blob FROM agent_job_tombstones WHERE id = ?`,
	);
	function manualEvidenceVerified(id: string): boolean {
		const row = getManualEvidenceStmt.get(id) as unknown as
			| (AgentManualOutput & { result_blob: Uint8Array | null })
			| undefined;
		if (!row) return false;
		if (row.outcome === "failure")
			return (
				row.result_blob === null && row.result_bytes === 0 && row.result_sha256 === "" && row.result_error !== null
			);
		if (
			!row.result_blob ||
			row.result_blob.length !== row.result_bytes ||
			row.result_bytes > MAX_QUARANTINE_RESULT_BYTES ||
			row.result_error !== null
		)
			return false;
		return createHash("sha256").update(row.result_blob).digest("hex") === row.result_sha256;
	}
	function tombstoneEvidenceVerified(id: string): boolean {
		const row = getTombstoneEvidenceStmt.get(id) as unknown as
			| (AgentJobTombstone & { result_blob: Uint8Array | null })
			| undefined;
		if (!row) return false;
		if (row.capture_state === "quarantined_failure")
			return (
				row.result_blob === null && row.result_bytes === 0 && row.result_sha256 === "" && row.result_error !== null
			);
		if (
			row.capture_state !== "quarantined_success" ||
			!row.result_blob ||
			row.result_blob.length !== row.result_bytes ||
			row.result_bytes > MAX_QUARANTINE_RESULT_BYTES ||
			row.result_error !== null
		)
			return false;
		return createHash("sha256").update(row.result_blob).digest("hex") === row.result_sha256;
	}
	const listTombstonesStmt = db.prepare(`SELECT ${tombstoneColumns} FROM agent_job_tombstones
		WHERE (? = '' OR agent_id = ?) ORDER BY deleted_at DESC,id DESC LIMIT ? OFFSET ?`);
	const tombstoneExistsStmt = db.prepare("SELECT 1 FROM agent_job_tombstones WHERE id = ?");
	const captureTombstoneSuccessStmt = db.prepare(`UPDATE agent_job_tombstones SET
		capture_state='quarantined_success',result_sha256=?,result_blob=?,result_error=NULL,
		result_bytes=?,captured_at=? WHERE id=? AND agent_id=? AND capture_state='awaiting_result'`);
	const captureTombstoneFailureStmt = db.prepare(`UPDATE agent_job_tombstones SET
		capture_state='quarantined_failure',result_sha256='',result_blob=NULL,result_error=?,
		result_bytes=0,captured_at=? WHERE id=? AND agent_id=? AND capture_state='awaiting_result'`);
	const nextCreatedAtStmt = db.prepare(`INSERT INTO agent_job_sequences(agent_id,last_created_at)
		VALUES (?,?) ON CONFLICT(agent_id) DO UPDATE SET
		last_created_at=MAX(agent_job_sequences.last_created_at+1,excluded.last_created_at)
		RETURNING last_created_at`);
	const insertJob = db.prepare(`INSERT INTO agent_jobs
		(id, agent_id, job_type, payload_json, payload_sha256, campaign_id, system_id, dispatch_id, checklist_item_id, remediation_task_id, status, attempt_count, max_attempts, result_sha256, result_json, error_message, requested_by, created_at, updated_at, completed_at, next_retry_at, failure_kind, manual_request)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
	const listPendingStmt = db.prepare(
		`SELECT * FROM agent_jobs
		 WHERE agent_id = ? AND status IN ('queued', 'dispatched') AND next_retry_at <= ?
		 ORDER BY created_at ASC, CASE job_type WHEN 'sbom_collect' THEN 0 ELSE 1 END ASC, id ASC
		 LIMIT ?`,
	);
	const nextRetryStmt = db.prepare(`SELECT MIN(next_retry_at) AS due_at FROM agent_jobs
		WHERE agent_id = ? AND status = 'queued' AND next_retry_at > ?`);
	const pendingCountsStmt = db.prepare(
		`SELECT agent_id, COUNT(*) AS pendingCount
		 FROM agent_jobs
		 WHERE status IN ('queued', 'dispatched')
		 GROUP BY agent_id`,
	);
	const updateDispatchStatus = db.prepare(`UPDATE campaign_dispatches
		SET agent_job_status = CASE
			WHEN EXISTS (SELECT 1 FROM agent_jobs WHERE dispatch_id = ? AND status IN ('queued', 'dispatched')) THEN 'queued'
			WHEN EXISTS (SELECT 1 FROM agent_jobs WHERE dispatch_id = ? AND status IN ('completed', 'failed') AND business_committed_at = 0) THEN 'failed'
			WHEN EXISTS (SELECT 1 FROM agent_jobs WHERE dispatch_id = ? AND status = 'failed') THEN 'failed'
			WHEN EXISTS (SELECT 1 FROM agent_jobs WHERE dispatch_id = ? AND status = 'cancelled_revoked') THEN 'cancelled_revoked'
			ELSE 'done'
		END
		WHERE id = ? AND agent_job_status != 'cancelled_revoked'`);
	function syncDispatchStatus(dispatchId: string | null): void {
		if (dispatchId) updateDispatchStatus.run(dispatchId, dispatchId, dispatchId, dispatchId, dispatchId);
	}
	function updateJobWithDispatch(id: string, update: () => void): AgentJob | undefined {
		db.exec("SAVEPOINT agent_job_and_dispatch");
		try {
			update();
			const job = getById.get(id) as unknown as AgentJob | undefined;
			syncDispatchStatus(job?.dispatch_id ?? null);
			db.exec("RELEASE agent_job_and_dispatch");
			return job;
		} catch (error) {
			db.exec("ROLLBACK TO agent_job_and_dispatch");
			db.exec("RELEASE agent_job_and_dispatch");
			throw error;
		}
	}

	return {
		get(id: string): AgentJob | undefined {
			return getById.get(id) as unknown as AgentJob | undefined;
		},
		getManualOutput(id: string): AgentManualOutput | undefined {
			return getManualOutputStmt.get(id) as unknown as AgentManualOutput | undefined;
		},
		manualEvidenceVerified,
		getManualEvidence(id: string): (AgentManualOutput & { result_blob: Uint8Array | null }) | undefined {
			return getManualEvidenceStmt.get(id) as unknown as
				| (AgentManualOutput & { result_blob: Uint8Array | null })
				| undefined;
		},
		captureManualOutput(input: {
			job: AgentJob;
			result: { ok: true; data: Buffer; sha256: string } | { ok: false; error: string };
		}): "accepted" | "duplicate" {
			const { job, result } = input;
			if (
				job.manual_request !== 1 ||
				!job.requested_by ||
				job.campaign_id ||
				job.system_id ||
				job.dispatch_id ||
				job.checklist_item_id ||
				job.remediation_task_id
			)
				throw new Error("Not a standalone manual Agent job");
			if (createHash("sha256").update(job.payload_json, "utf8").digest("hex") !== job.payload_sha256)
				throw new Error("Manual Agent request payload digest mismatch");
			if (result.ok) {
				if (result.data.length > MAX_QUARANTINE_RESULT_BYTES)
					throw new Error("Manual Agent result exceeds durable output limit");
				if (createHash("sha256").update(result.data).digest("hex") !== result.sha256)
					throw new Error("Manual Agent result SHA-256 mismatch");
			}
			const resultSha = result.ok ? result.sha256 : "";
			const resultError = result.ok ? null : result.error.slice(0, 1024);
			db.exec("SAVEPOINT capture_manual_agent_output");
			try {
				const current = getById.get(job.id) as unknown as AgentJob | undefined;
				if (
					!current ||
					current.manual_request !== 1 ||
					current.agent_id !== job.agent_id ||
					current.payload_sha256 !== job.payload_sha256 ||
					current.requested_by !== job.requested_by
				)
					throw new Error("Manual Agent job was retired or changed before output commit");
				const prior = getManualOutputStmt.get(job.id) as unknown as AgentManualOutput | undefined;
				if (prior) {
					if (
						prior.agent_id !== job.agent_id ||
						prior.job_type !== job.job_type ||
						prior.requested_by !== job.requested_by ||
						prior.payload_sha256 !== job.payload_sha256 ||
						prior.outcome !== (result.ok ? "success" : "failure") ||
						prior.result_sha256 !== resultSha ||
						prior.result_error !== resultError
					)
						throw new Error("Conflicting manual Agent result replay");
					if (!manualEvidenceVerified(job.id))
						throw new Error("Stored manual Agent output failed integrity validation");
					db.exec("RELEASE capture_manual_agent_output");
					return "duplicate";
				}
				if (result.ok) {
					const used = manualAgentBytesStmt.get(job.agent_id) as { total: number } | undefined;
					if ((used?.total ?? 0) + result.data.length > MAX_AGENT_PENDING_MANUAL_BYTES)
						throw new Error("Manual Agent result capacity requires operator action");
				}
				insertManualOutputStmt.run(
					job.id,
					job.agent_id,
					job.job_type,
					job.requested_by,
					job.payload_sha256,
					result.ok ? "success" : "failure",
					resultSha,
					result.ok ? result.data : null,
					resultError,
					result.ok ? result.data.length : 0,
					job.created_at,
					Date.now(),
				);
				db.exec("RELEASE capture_manual_agent_output");
				return "accepted";
			} catch (error) {
				db.exec("ROLLBACK TO capture_manual_agent_output");
				db.exec("RELEASE capture_manual_agent_output");
				throw error;
			}
		},
		getTombstone(id: string): AgentJobTombstone | undefined {
			return getTombstoneStmt.get(id) as unknown as AgentJobTombstone | undefined;
		},
		tombstoneEvidenceVerified,
		getTombstoneEvidence(id: string): (AgentJobTombstone & { result_blob: Uint8Array | null }) | undefined {
			return getTombstoneEvidenceStmt.get(id) as unknown as
				| (AgentJobTombstone & { result_blob: Uint8Array | null })
				| undefined;
		},
		listTombstones(options: { agentId?: string; limit?: number; offset?: number } = {}): AgentJobTombstone[] {
			const agentId = options.agentId ?? "";
			const limit = Math.min(Math.max(options.limit ?? 50, 1), 200);
			const offset = Math.max(options.offset ?? 0, 0);
			return listTombstonesStmt.all(agentId, agentId, limit, offset) as unknown as AgentJobTombstone[];
		},
		captureTombstoneResult(input: {
			id: string;
			agentId: string;
			result: { ok: true; data: Buffer; sha256: string } | { ok: false; error: string };
		}): TombstoneCaptureReceipt {
			const supplied = input.result;
			if (supplied.ok) {
				if (supplied.data.length > MAX_QUARANTINE_RESULT_BYTES)
					throw new Error("Orphan result exceeds quarantine limit");
				const actual = createHash("sha256").update(supplied.data).digest("hex");
				if (supplied.sha256 !== actual) throw new Error("Orphan result SHA-256 mismatch");
			}
			db.exec("SAVEPOINT capture_agent_tombstone");
			try {
				const row = getTombstoneStmt.get(input.id) as unknown as AgentJobTombstone | undefined;
				if (!row || row.agent_id !== input.agentId) throw new Error("Unknown Agent tombstone or wrong Agent");
				const expectedState = supplied.ok ? "quarantined_success" : "quarantined_failure";
				const resultHash = supplied.ok ? supplied.sha256 : "";
				const errorText = supplied.ok ? null : supplied.error.slice(0, 1024);
				if (row.capture_state !== "awaiting_result") {
					if (
						row.capture_state !== expectedState ||
						row.result_sha256 !== resultHash ||
						(!supplied.ok && row.result_error !== errorText)
					)
						throw new Error("Conflicting Agent tombstone replay");
					if (!tombstoneEvidenceVerified(input.id))
						throw new Error("Stored Agent tombstone evidence failed integrity validation");
					db.exec("RELEASE capture_agent_tombstone");
					return { status: "duplicate", sha256: resultHash, row };
				}
				if (row.prior_business_committed_at > 0 && row.prior_status === "completed") {
					if (!supplied.ok || row.prior_result_sha256 !== resultHash)
						throw new Error("Orphan replay conflicts with prior committed result");
				}
				if (row.prior_business_committed_at > 0 && row.prior_status === "failed") {
					if (supplied.ok || row.prior_error_message !== errorText)
						throw new Error("Orphan replay conflicts with prior committed failure");
				}
				if (supplied.ok) {
					const changed = captureTombstoneSuccessStmt.run(
						resultHash,
						supplied.data,
						supplied.data.length,
						Date.now(),
						input.id,
						input.agentId,
					);
					if (changed.changes !== 1) throw new Error("Orphan result was not durably captured");
				} else {
					const changed = captureTombstoneFailureStmt.run(errorText, Date.now(), input.id, input.agentId);
					if (changed.changes !== 1) throw new Error("Orphan failure was not durably captured");
				}
				const captured = getTombstoneStmt.get(input.id) as unknown as AgentJobTombstone;
				db.exec("RELEASE capture_agent_tombstone");
				return { status: "accepted", sha256: resultHash, row: captured };
			} catch (error) {
				db.exec("ROLLBACK TO capture_agent_tombstone");
				db.exec("RELEASE capture_agent_tombstone");
				throw error;
			}
		},
		enqueue(input: EnqueueAgentJobInput): AgentJob {
			const id = input.id ?? randomUUID();
			const manualRequest = input.manualRequest === true;
			if (
				manualRequest &&
				(!input.requestedBy ||
					input.campaignId ||
					input.systemId ||
					input.dispatchId ||
					input.checklistItemId ||
					input.remediationTaskId)
			)
				throw new Error("Manual Agent job requires a requester and no business-object binding");
			const payloadJson = JSON.stringify(input.payload);
			const payloadSha256 = createHash("sha256").update(payloadJson, "utf8").digest("hex");
			const existing = getById.get(id) as unknown as AgentJob | undefined;
			if (tombstoneExistsStmt.get(id)) throw new Error("Conflicting Agent job reqId was retired into quarantine");
			if (!existing && getManualOutputStmt.get(id))
				throw new Error("Conflicting Agent job reqId has retained output evidence");
			if (existing) {
				if (
					existing.agent_id !== input.agentId ||
					existing.job_type !== input.jobType ||
					existing.payload_sha256 !== payloadSha256 ||
					existing.campaign_id !== (input.campaignId ?? null) ||
					existing.system_id !== (input.systemId ?? null) ||
					existing.dispatch_id !== (input.dispatchId ?? null) ||
					existing.checklist_item_id !== (input.checklistItemId ?? null) ||
					existing.remediation_task_id !== (input.remediationTaskId ?? null) ||
					existing.requested_by !== (input.requestedBy ?? "").slice(0, 128) ||
					existing.manual_request !== (manualRequest ? 1 : 0) ||
					(existing.status !== "queued" && existing.status !== "dispatched")
				) {
					throw new Error("Conflicting Agent job reqId cannot be reused");
				}
				return existing;
			}
			const now = Date.now();
			db.exec("SAVEPOINT enqueue_agent_job");
			try {
				const sequence = nextCreatedAtStmt.get(input.agentId, now) as { last_created_at: number } | undefined;
				if (!sequence || !Number.isSafeInteger(sequence.last_created_at))
					throw new Error("Agent job sequence exhausted");
				insertJob.run(
					id,
					input.agentId,
					input.jobType,
					payloadJson,
					payloadSha256,
					input.campaignId ?? null,
					input.systemId ?? null,
					input.dispatchId ?? null,
					input.checklistItemId ?? null,
					input.remediationTaskId ?? null,
					"queued",
					0,
					Math.min(Math.max(input.maxAttempts ?? 5, 1), 20),
					"",
					null,
					null,
					(input.requestedBy ?? "").slice(0, 128),
					sequence.last_created_at,
					now,
					null,
					0,
					"",
					manualRequest ? 1 : 0,
				);
				db.exec("RELEASE enqueue_agent_job");
			} catch (error) {
				db.exec("ROLLBACK TO enqueue_agent_job");
				db.exec("RELEASE enqueue_agent_job");
				throw error;
			}
			return getById.get(id) as unknown as AgentJob;
		},
		markDispatched(id: string): AgentJob | undefined {
			return updateJobWithDispatch(id, () =>
				db
					.prepare(
						`UPDATE agent_jobs
				 SET status = 'dispatched', attempt_count = attempt_count + 1,
				     updated_at = ?, next_retry_at = 0, failure_kind = ''
				 WHERE id = ? AND status IN ('queued', 'dispatched')
				   AND attempt_count < max_attempts AND next_retry_at <= ?`,
					)
					.run(Date.now(), id, Date.now()),
			);
		},
		requeue(id: string, errorMessage?: string): AgentJob | undefined {
			const now = Date.now();
			return updateJobWithDispatch(id, () =>
				db
					.prepare(
						`UPDATE agent_jobs
				 SET status = CASE WHEN attempt_count >= max_attempts THEN 'failed' ELSE 'queued' END,
				     error_message = CASE WHEN attempt_count >= max_attempts THEN 'retry_exhausted: ' || ? ELSE ? END,
				     failure_kind = CASE WHEN attempt_count >= max_attempts THEN 'retry_exhausted' ELSE '' END,
				     next_retry_at = CASE WHEN attempt_count >= max_attempts THEN 0
				       ELSE ? + MIN(60000, 1000 * (1 << MIN(MAX(attempt_count - 1, 0), 6))) END,
				     updated_at = ?, completed_at = CASE WHEN attempt_count >= max_attempts THEN ? ELSE NULL END
				 WHERE id = ? AND status IN ('queued', 'dispatched')`,
					)
					.run(
						(errorMessage ?? "Retry limit reached").slice(0, 960),
						errorMessage ? errorMessage.slice(0, 1024) : null,
						now,
						now,
						now,
						id,
					),
			);
		},
		markCompleted(id: string, resultSha256: string, resultSummaryJson?: string | null): AgentJob | undefined {
			const now = Date.now();
			return updateJobWithDispatch(id, () =>
				db
					.prepare(
						`UPDATE agent_jobs
				 SET status = 'completed', result_sha256 = ?, result_json = ?, error_message = NULL,
				     failure_kind = '', next_retry_at = 0, updated_at = ?, completed_at = ?, business_committed_at = ?
				 WHERE id = ? AND (status IN ('queued', 'dispatched') OR (status = 'failed' AND failure_kind = 'retry_exhausted'))`,
					)
					.run(resultSha256, resultSummaryJson ? resultSummaryJson.slice(0, 256 * 1024) : null, now, now, now, id),
			);
		},
		markFailed(id: string, errorMessage: string, businessCommitted = false): AgentJob | undefined {
			const now = Date.now();
			return updateJobWithDispatch(id, () =>
				db
					.prepare(
						`UPDATE agent_jobs
				 SET status = 'failed', error_message = ?, failure_kind = ?, next_retry_at = 0,
				     updated_at = ?, completed_at = ?, business_committed_at = ?
				 WHERE id = ? AND (status IN ('queued', 'dispatched') OR (status = 'failed' AND failure_kind = 'retry_exhausted'))`,
					)
					.run(
						errorMessage.slice(0, 1024),
						businessCommitted ? "agent_failure" : "operator_action",
						now,
						now,
						businessCommitted ? now : 0,
						id,
					),
			);
		},
		markRevoked(id: string, reason: string): AgentJob | undefined {
			const now = Date.now();
			return updateJobWithDispatch(id, () =>
				db
					.prepare(
						`UPDATE agent_jobs
				 SET status = 'cancelled_revoked', error_message = ?, failure_kind = 'authorization_revoked',
				     next_retry_at = 0, updated_at = ?, completed_at = ?
				 WHERE id = ? AND (status IN ('queued', 'dispatched') OR (status = 'failed' AND failure_kind = 'retry_exhausted'))`,
					)
					.run(reason.slice(0, 1024), now, now, id),
			);
		},
		reopenUnprovenResult(id: string): AgentJob | undefined {
			return updateJobWithDispatch(id, () =>
				db
					.prepare(
						`UPDATE agent_jobs SET status = 'queued', updated_at = ?, next_retry_at = 0
				 WHERE id = ? AND status IN ('completed', 'failed') AND business_committed_at = 0
				   AND failure_kind = ''`,
					)
					.run(Date.now(), id),
			);
		},
		reconcileDispatchStatuses(): number {
			const rows = db
				.prepare("SELECT DISTINCT dispatch_id AS id FROM agent_jobs WHERE dispatch_id IS NOT NULL")
				.all() as Array<{ id: string }>;
			db.exec("SAVEPOINT reconcile_agent_dispatches");
			try {
				for (const row of rows) syncDispatchStatus(row.id);
				db.exec("RELEASE reconcile_agent_dispatches");
				return rows.length;
			} catch (error) {
				db.exec("ROLLBACK TO reconcile_agent_dispatches");
				db.exec("RELEASE reconcile_agent_dispatches");
				throw error;
			}
		},
		listPendingForAgent(agentId: string, limit = 64): AgentJob[] {
			return listPendingStmt.all(agentId, Date.now(), Math.min(Math.max(limit, 1), 200)) as unknown as AgentJob[];
		},
		nextRetryAtForAgent(agentId: string): number | null {
			const row = nextRetryStmt.get(agentId, Date.now()) as { due_at: number | null } | undefined;
			return row?.due_at ?? null;
		},
		pendingCountsByAgent(): Map<string, number> {
			const rows = pendingCountsStmt.all() as Array<{ agent_id: string; pendingCount: number }>;
			return new Map(rows.map((r) => [r.agent_id, Number(r.pendingCount) || 0]));
		},
		list(
			options: {
				agentId?: string;
				campaignId?: string;
				status?: AgentJobStatus | readonly AgentJobStatus[];
				/** Optional SQL-side requester filter, before pagination. */
				requestedBy?: string;
				/** undefined = admin sees all; null = hide manual jobs; string = owner only. */
				manualRequestedBy?: string | null;
				limit?: number;
				offset?: number;
			} = {},
		): AgentJob[] {
			const conditions: string[] = [];
			const params: Array<string | number> = [];
			if (options.agentId) {
				conditions.push("agent_id = ?");
				params.push(options.agentId);
			}
			if (options.requestedBy !== undefined) {
				conditions.push("requested_by = ?");
				params.push(options.requestedBy);
			}
			if (options.manualRequestedBy === null) {
				conditions.push("manual_request = 0");
			} else if (typeof options.manualRequestedBy === "string") {
				conditions.push("(manual_request = 0 OR (manual_request = 1 AND requested_by = ?))");
				params.push(options.manualRequestedBy);
			}
			if (options.campaignId) {
				conditions.push("campaign_id = ?");
				params.push(options.campaignId);
			}
			if (options.status) {
				const statuses = Array.isArray(options.status) ? options.status : [options.status];
				if (statuses.length > 0) {
					conditions.push(`status IN (${statuses.map(() => "?").join(",")})`);
					params.push(...statuses);
				}
			}
			const where = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
			const limit = Math.min(Math.max(options.limit ?? 100, 1), 200);
			const offset = Math.max(options.offset ?? 0, 0);
			return db
				.prepare(`SELECT * FROM agent_jobs ${where} ORDER BY updated_at DESC, id DESC LIMIT ? OFFSET ?`)
				.all(...params, limit, offset) as unknown as AgentJob[];
		},
		hasPendingForDispatch(dispatchId: string): boolean {
			const row = db
				.prepare(
					"SELECT COUNT(*) AS count FROM agent_jobs WHERE dispatch_id = ? AND status IN ('queued', 'dispatched')",
				)
				.get(dispatchId) as { count: number } | undefined;
			return (row?.count ?? 0) > 0;
		},
	};
}
