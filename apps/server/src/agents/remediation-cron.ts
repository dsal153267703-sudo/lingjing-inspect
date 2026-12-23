/** Hourly remediation SLA tracking and evidence-gated read-only retesting. */
import { createHash, randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type { AgentRequestResult, ProbeKey } from "../endpoint/agent-gateway.js";
import type { AgentJob, AgentJobStore } from "../endpoint/agent-job-store.js";
import { ALL_PROBE_KEYS } from "../endpoint/agent-protocol.js";
import { scheduleCron } from "../im/cron.js";
import type { createInspectionStore, InspectionResult, RemediationTask } from "../inspection-store.js";
import type { createInventoryStore, SystemOwner } from "../inventory-store.js";
import { collectAllPages } from "../lib/pagination.js";
import { stripUnsafeControls as stripUnsafeTextControls } from "../lib/text-sanitize.js";
import { approvedProbeParams } from "./dispatch-service.js";
import { computeRemediationProgress } from "./export-shared.js";

type Inspection = ReturnType<typeof createInspectionStore>;
type Inventory = ReturnType<typeof createInventoryStore>;
const DAY_MS = 24 * 60 * 60 * 1000;
const HOUR_MS = 60 * 60 * 1000;
const HOURLY = "0 * * * *";
const PROBE_KEYS = new Set<string>(ALL_PROBE_KEYS);
const FULL_DISK_PROBES = new Set<string>(["file_indicator_check", "config_audit", "software_inventory_search"]);
const SEVERITIES = new Set(["critical", "high", "medium", "low"]);
type ProbeScalar = string | number | boolean | null;

export interface RemediationNotice {
	task: RemediationTask;
	kind: "due_soon" | "overdue";
	recipients: SystemOwner[];
	/** Recheck an operator-initiated scan after each asynchronous IM boundary. */
	assertCanContinue?: () => void;
}
export interface RemediationGateway {
	online(agentId: string): boolean;
	executeReadOnly(
		agentId: string,
		probeKey: ProbeKey,
		params: Record<string, ProbeScalar>,
		timeoutMs?: number,
		jobContext?: {
			reqId?: string;
			campaignId?: string;
			systemId?: string;
			checklistItemId?: string;
			remediationTaskId?: string;
			requestedBy?: string;
			durable?: boolean;
		},
	): Promise<AgentRequestResult>;
}
export interface RemediationOptions {
	notify: (notice: RemediationNotice) => Promise<{ queued: boolean; errors?: string[] }>;
	gateway?: RemediationGateway;
	db?: DatabaseSync;
	jobStore?: AgentJobStore;
	onError?: (error: unknown) => void;
}
export interface RemediationProgress {
	total: number;
	closed: number;
	onTime: number;
	overdue: number;
	onTimeRate: number;
	overdueRate: number;
	byDepartment: Record<string, { total: number; closed: number; onTime: number; overdue: number }>;
}

const allRows = collectAllPages;
function validReason(value: string, max: number): string {
	const clean = value.trim();
	if (!clean || clean.length > max) throw new Error("Invalid remediation explanation");
	return clean;
}
function stripUnsafeControls(text: string): string {
	return stripUnsafeTextControls(text, true);
}
function isProbeKey(value: string | null): value is ProbeKey {
	return value !== null && PROBE_KEYS.has(value);
}
export class RemediationService {
	readonly #inspection: Inspection;
	readonly #inventory: Inventory;
	readonly #options: RemediationOptions;
	#stop: (() => void) | undefined;
	#closed = false;

	constructor(inspection: Inspection, inventory: Inventory, options: RemediationOptions) {
		this.#inspection = inspection;
		this.#inventory = inventory;
		this.#options = options;
	}
	start(): void {
		if (this.#closed || this.#stop) return;
		this.#stop = scheduleCron(
			HOURLY,
			async () => {
				await this.scan();
			},
			this.#options.onError,
		);
	}
	close(): void {
		this.#closed = true;
		this.#stop?.();
		this.#stop = undefined;
	}
	#tasks(campaignId?: string): RemediationTask[] {
		return campaignId
			? allRows((offset) => this.#inspection.listRemediationTasks(campaignId, { limit: 200, offset }))
			: allRows((offset) => this.#inspection.remediationTasks.list({ limit: 200, offset }));
	}
	#log(taskId: string, actor: string, action: string, detail: string, now = Date.now()): void {
		this.#inspection.appendRemediationLog({
			task_id: taskId,
			actor,
			action,
			detail: detail.slice(0, 8192),
			created_at: now,
		});
	}

	/** Called from finalizeTriage.onFinalHit; never create a ticket from an AI-only verdict. */
	createFromFinalHit(
		result: InspectionResult,
		options: { dueAt?: number; severity?: string; ownerId?: string } = {},
	): RemediationTask {
		const persisted = this.#inspection.results.get(result.id);
		if (!persisted || persisted.source_type !== "merged" || persisted.human_verdict !== "hit")
			throw new Error("Remediation requires a human-finalized hit");
		const existing = this.#tasks(persisted.campaign_id).find((task) => task.result_id === persisted.id);
		if (existing) return existing;
		const checklist = this.#inspection.checklistItems.get(persisted.checklist_item_id);
		if (!checklist || checklist.campaign_id !== persisted.campaign_id) throw new Error("Checklist item unavailable");
		const campaign = this.#inspection.campaigns.get(persisted.campaign_id);
		if (!campaign) throw new Error("Inspection campaign unavailable");
		const now = Date.now();
		const dueAt = options.dueAt ?? Math.max(now + 7 * DAY_MS, campaign.deadline_at ?? 0);
		if (!Number.isSafeInteger(dueAt) || dueAt <= now) throw new Error("Invalid remediation due date");
		const severity = options.severity ?? "high";
		if (!SEVERITIES.has(severity)) throw new Error("Invalid remediation severity");
		const dispatch = this.#inspection.dispatches.get(persisted.dispatch_id);
		const owners = allRows((offset) => this.#inventory.listOwners(persisted.system_id, { limit: 200, offset }));
		const selected = options.ownerId
			? owners.find((owner) => owner.id === options.ownerId)
			: (owners.find((owner) => owner.id === dispatch?.owner_id) ??
				owners.find((owner) => owner.role === "primary") ??
				owners.find((owner) => owner.role === "owner") ??
				owners[0]);
		if (options.ownerId && !selected) throw new Error("Remediation owner does not belong to system");
		const created = this.#inspection.remediationTasks.create({
			id: randomUUID(),
			campaign_id: persisted.campaign_id,
			result_id: persisted.id,
			system_id: persisted.system_id,
			owner_id: selected?.id ?? null,
			title: checklist.title,
			severity,
			status: "open",
			dispute_reason: null,
			remediation_note: null,
			due_at: dueAt,
			remind_count: 0,
			last_reminded_at: null,
			verified_by: null,
			closed_at: null,
			created_at: now,
			updated_at: now,
		});
		this.#log(created.id, "system", "created_from_final_hit", `结果 ${persisted.id} 终审命中`, now);
		if (!selected) this.#log(created.id, "system", "owner_missing", "未绑定整改责任人，需要管理员分配", now);
		return created;
	}

	manualInterventionQueue(campaignId?: string): RemediationTask[] {
		return this.#tasks(campaignId).filter((task) => task.status === "disputed" || task.status === "escalated");
	}
	progress(now = Date.now(), campaignId?: string): RemediationProgress {
		if (!Number.isSafeInteger(now) || now < 0) throw new Error("Invalid progress time");
		return computeRemediationProgress(this.#tasks(campaignId), this.#inventory, now);
	}

	/** A queued or delivered reminder is throttled to one per 24h; exceptions never receive machine reminders. */
	async scan(
		now = Date.now(),
		allowedSystemIds?: ReadonlySet<string> | null,
		allowedCampaignIds?: ReadonlySet<string> | null,
		fullRetestSystemIds?: ReadonlySet<string> | null,
		assertCanContinue?: (taskId: string, agentId?: string) => void,
		canUseAgent?: (agentId: string) => boolean,
	): Promise<{ dueSoon: number; overdue: number; queued: number }> {
		if (!Number.isSafeInteger(now) || now < 0) throw new Error("Invalid SLA scan time");
		const summary = { dueSoon: 0, overdue: 0, queued: 0 };
		for (const current of this.#tasks()) {
			if (allowedSystemIds && !allowedSystemIds.has(current.system_id)) continue;
			if (allowedCampaignIds && !allowedCampaignIds.has(current.campaign_id)) continue;
			assertCanContinue?.(current.id);
			if (current.status === "pending_verify") {
				if (fullRetestSystemIds && !fullRetestSystemIds.has(current.system_id)) continue;
				const last = allRows((offset) => this.#inspection.listRemediationLogs(current.id, { limit: 200, offset })).at(
					-1,
				);
				if (!last || now - last.created_at >= HOUR_MS) await this.retest(current.id, assertCanContinue, canUseAgent);
				continue;
			}
			if (!["open", "in_progress", "overdue"].includes(current.status)) continue;
			const late = now > current.due_at;
			if (!late && current.due_at - now > DAY_MS) continue;
			let task = current;
			const justBecameOverdue = late && task.status !== "overdue";
			if (justBecameOverdue) {
				const updated = this.#inspection.remediationTasks.update(task.id, { status: "overdue", updated_at: now });
				if (!updated) throw new Error("Remediation task disappeared");
				task = updated;
				this.#log(task.id, "sla", "overdue", "整改期限已过，进入逾期催办", now);
			}
			if (late) summary.overdue++;
			else summary.dueSoon++;
			if (!justBecameOverdue && task.last_reminded_at !== null && now - task.last_reminded_at < DAY_MS) continue;
			const owners = allRows((offset) => this.#inventory.listOwners(task.system_id, { limit: 200, offset }));
			const recipients = owners.filter((owner) => owner.id === task.owner_id || (late && owner.role === "sec_liaison"));
			recipients.sort((left, right) =>
				left.id === task.owner_id ? -1 : right.id === task.owner_id ? 1 : left.id.localeCompare(right.id),
			);
			if (!recipients.length) {
				summary.queued++;
				this.#inspection.remediationTasks.update(task.id, { last_reminded_at: now, updated_at: now });
				this.#log(task.id, "sla", "reminder_queued", "未配置责任人/部门安全接口人", now);
				continue;
			}
			let delivery: { queued: boolean; errors?: string[] };
			let notified = false;
			assertCanContinue?.(task.id);
			try {
				delivery = await this.#options.notify({
					task,
					kind: late ? "overdue" : "due_soon",
					recipients,
					...(assertCanContinue ? { assertCanContinue: () => assertCanContinue(task.id) } : {}),
				});
				notified = true;
			} catch (error) {
				delivery = { queued: true, errors: [error instanceof Error ? error.message : "IM gateway unavailable"] };
			}
			assertCanContinue?.(task.id);
			if (delivery.queued) summary.queued++;
			this.#inspection.remediationTasks.update(task.id, {
				remind_count: task.remind_count + (delivery.queued ? 0 : 1),
				last_reminded_at: notified ? now : task.last_reminded_at,
				updated_at: now,
			});
			this.#log(
				task.id,
				"sla",
				delivery.queued ? "reminder_queued" : "reminded",
				(delivery.errors ?? []).join("; ") || (late ? "逾期催办" : "临期提醒"),
				now,
			);
		}
		return summary;
	}

	/** Owner submissions never close a task; raw endpoint output remains unclassified evidence. */
	async submitRemediation(
		taskId: string,
		ownerId: string,
		note: string,
		assertCanContinue?: (taskId: string, agentId?: string) => void,
		canUseAgent?: (agentId: string) => boolean,
		requestedBy?: string,
	): Promise<RemediationTask> {
		const task = this.#inspection.remediationTasks.get(taskId);
		if (
			!task ||
			!task.owner_id ||
			task.owner_id !== ownerId ||
			!["open", "in_progress", "overdue"].includes(task.status)
		)
			throw new Error("Remediation is not assignable to this owner");
		const clean = validReason(note, 8192);
		assertCanContinue?.(task.id);
		const updated = this.#inspection.remediationTasks.update(task.id, {
			status: "pending_verify",
			remediation_note: clean,
			updated_at: Date.now(),
		});
		if (!updated) throw new Error("Remediation task disappeared");
		this.#log(task.id, ownerId, "submitted", "整改已提交，待只读复测及人工核验");
		return this.retest(task.id, assertCanContinue, canUseAgent, requestedBy);
	}
	async retest(
		taskId: string,
		assertCanContinue?: (taskId: string, agentId?: string) => void,
		canUseAgent?: (agentId: string) => boolean,
		requestedBy?: string,
	): Promise<RemediationTask> {
		const task = this.#inspection.remediationTasks.get(taskId);
		if (!task || task.status !== "pending_verify") throw new Error("Remediation is not pending verification");
		assertCanContinue?.(task.id);
		const result = this.#inspection.results.get(task.result_id);
		const item = result ? this.#inspection.checklistItems.get(result.checklist_item_id) : undefined;
		const gateway = this.#options.gateway;
		if (!result || !item || !isProbeKey(item.probe_key)) {
			this.#log(task.id, "agent", "retest_unavailable", "检查项缺少已批准的只读探针，需人工核验");
			return task;
		}
		const params = approvedProbeParams(item);
		if (!params) {
			this.#log(task.id, "agent", "retest_unavailable", "只读探针参数无效，需人工核验");
			return task;
		}
		const dispatch = this.#inspection.dispatches.get(result.dispatch_id);
		const linked = allRows((offset) => this.#inventory.listAssets(task.system_id, { limit: 200, offset }));
		const linkedAgentIds = linked.map((asset) => asset.agentId).filter((id): id is string => typeof id === "string");
		const preferredAgent = dispatch?.agent_id && linkedAgentIds.includes(dispatch.agent_id) ? dispatch.agent_id : null;
		const agentId = [preferredAgent, ...linkedAgentIds].find(
			(id): id is string => typeof id === "string" && !!gateway?.online(id) && (!canUseAgent || canUseAgent(id)),
		);
		if (!gateway || !agentId) {
			this.#log(task.id, "agent", "retest_unavailable", "检查端未在线或无权对该整机终端发起复测，保持待核验状态");
			return task;
		}
		assertCanContinue?.(task.id, agentId);
		if (this.#options.jobStore && !requestedBy)
			throw new Error("Durable remediation retest requires a recorded requester");
		let probe: AgentRequestResult;
		const reqId = this.#options.jobStore ? randomUUID() : null;
		try {
			const probeTimeoutMs = FULL_DISK_PROBES.has(item.probe_key) ? 90_000 : 30_000;
			probe = reqId
				? await gateway.executeReadOnly(agentId, item.probe_key, params, probeTimeoutMs, {
						reqId,
						campaignId: task.campaign_id,
						systemId: task.system_id,
						checklistItemId: item.id,
						remediationTaskId: task.id,
						requestedBy: requestedBy ?? "",
						durable: true,
					})
				: await gateway.executeReadOnly(agentId, item.probe_key, params, probeTimeoutMs);
		} catch (error) {
			probe = { ok: false, error: error instanceof Error ? error.message : "Read-only probe failed" };
		}
		assertCanContinue?.(task.id, agentId);
		if (reqId) {
			const job = this.#options.jobStore?.get(reqId);
			if (job && (job.business_committed_at > 0 || job.status === "queued" || job.status === "dispatched")) {
				// The gateway callback is the only writer of a durable retest receipt.
				// A timeout is pending, not a final retest failure.
				return task;
			}
		}
		if (!probe.ok) {
			this.#log(task.id, "agent", "retest_failed", stripUnsafeControls(probe.error).slice(0, 2048));
			return task;
		}
		const digest = createHash("sha256").update(probe.data).digest("hex");
		const excerpt = stripUnsafeControls(probe.data.toString("utf8", 0, Math.min(probe.data.length, 4096)));
		this.#log(
			task.id,
			"agent",
			"retest_evidence",
			`agent=${agentId}; sha256=${digest}; bytes=${probe.data.length}; output=${excerpt}; NOT_AUTO_CLEARED`,
		);
		return task;
	}

	/** One reqId produces at most one durable retest log, including after restart/replay. */
	applyDurableRetestResult(job: AgentJob, result: AgentRequestResult & { sha256: string }): void {
		const db = this.#options.db;
		if (!db || !job.remediation_task_id) throw new Error("Durable retest persistence unavailable");
		const task = this.#inspection.remediationTasks.get(job.remediation_task_id);
		const original = task ? this.#inspection.results.get(task.result_id) : undefined;
		if (
			!task ||
			task.status !== "pending_verify" ||
			!original ||
			task.system_id !== job.system_id ||
			task.campaign_id !== job.campaign_id ||
			original.checklist_item_id !== job.checklist_item_id ||
			job.job_type !== "readonly_probe"
		) {
			throw new Error("Durable retest target changed before result commit");
		}
		if (
			!allRows((offset) => this.#inventory.listAssets(task.system_id, { limit: 200, offset })).some(
				(asset) => asset.agentId === job.agent_id,
			)
		) {
			throw new Error("Agent is no longer bound to remediation system");
		}
		const action = result.ok ? "retest_evidence" : "retest_failed";
		const detail = result.ok
			? `reqId=${job.id}; agent=${job.agent_id}; sha256=${result.sha256}; bytes=${result.data.length}; output=${stripUnsafeControls(result.data.toString("utf8", 0, Math.min(result.data.length, 4096)))}; NOT_AUTO_CLEARED`
			: `reqId=${job.id}; agent=${job.agent_id}; error=${stripUnsafeControls(result.error).slice(0, 2048)}`;
		const existing = db
			.prepare("SELECT task_id, action, detail FROM remediation_logs WHERE agent_job_req_id = ?")
			.get(job.id) as { task_id: string; action: string; detail: string } | undefined;
		if (existing) {
			if (existing.task_id !== task.id || existing.action !== action || existing.detail !== detail.slice(0, 8192)) {
				throw new Error("Conflicting durable retest receipt for reqId");
			}
			return;
		}
		db.prepare(
			"INSERT INTO remediation_logs (task_id, actor, action, detail, created_at, agent_job_req_id) VALUES (?, 'agent', ?, ?, ?, ?)",
		).run(task.id, action, detail.slice(0, 8192), Date.now(), job.id);
	}

	/** Only an authenticated human reviewer may close, reopen, or accept evidence. */
	finalizeRetest(
		taskId: string,
		reviewer: string,
		verdict: "verified_closed" | "reopen",
		reason: string,
	): RemediationTask {
		const task = this.#inspection.remediationTasks.get(taskId);
		if (!task || task.status !== "pending_verify") throw new Error("Remediation is not pending verification");
		const actor = validReason(reviewer, 256);
		const detail = validReason(reason, 2048);
		const now = Date.now();
		const updated = this.#inspection.remediationTasks.update(
			taskId,
			verdict === "verified_closed"
				? { status: "verified_closed", verified_by: actor, closed_at: now, updated_at: now }
				: { status: "open", verified_by: null, closed_at: null, updated_at: now },
		);
		if (!updated) throw new Error("Remediation task disappeared");
		this.#log(taskId, actor, verdict, detail, now);
		return updated;
	}

	dispute(taskId: string, ownerId: string, reason: string): RemediationTask {
		const task = this.#inspection.remediationTasks.get(taskId);
		if (!task || task.owner_id !== ownerId || !["open", "in_progress", "overdue"].includes(task.status))
			throw new Error("Owner cannot dispute this remediation");
		const detail = validReason(reason, 2048);
		const updated = this.#inspection.remediationTasks.update(taskId, {
			status: "disputed",
			dispute_reason: detail,
			updated_at: Date.now(),
		});
		if (!updated) throw new Error("Remediation task disappeared");
		this.#log(taskId, ownerId, "disputed", detail);
		return updated;
	}
	escalate(taskId: string, actor: string, reason: string): RemediationTask {
		const task = this.#inspection.remediationTasks.get(taskId);
		if (!task || !["open", "in_progress", "overdue", "disputed"].includes(task.status))
			throw new Error("Remediation cannot be escalated");
		const reviewer = validReason(actor, 256);
		const detail = validReason(reason, 2048);
		const updated = this.#inspection.remediationTasks.update(taskId, {
			status: "escalated",
			dispute_reason: detail,
			updated_at: Date.now(),
		});
		if (!updated) throw new Error("Remediation task disappeared");
		this.#log(taskId, reviewer, "escalated", detail);
		return updated;
	}
	resolveIntervention(
		taskId: string,
		actor: string,
		verdict: "open" | "accepted_risk",
		reason: string,
	): RemediationTask {
		const task = this.#inspection.remediationTasks.get(taskId);
		if (!task || !["disputed", "escalated"].includes(task.status))
			throw new Error("Task is not in manual intervention queue");
		const reviewer = validReason(actor, 256);
		const detail = validReason(reason, 2048);
		const updated = this.#inspection.remediationTasks.update(taskId, { status: verdict, updated_at: Date.now() });
		if (!updated) throw new Error("Remediation task disappeared");
		this.#log(taskId, reviewer, verdict, detail);
		return updated;
	}
}
