import { createHash } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";

/** The store mirrors the single-database schema. Time values are Unix milliseconds. */
export interface CheckRule {
	id: string;
	category: string;
	title: string;
	description: string;
	probe_key: string | null;
	tags: string;
	source_notice_id?: string;
	source_filename?: string;
	source_uploaded_at?: number;
	created_at: number;
	updated_at: number;
}

export interface InspectionNotice {
	id: string;
	title: string;
	source_filename: string;
	file_type: string;
	file_sha256: string;
	storage_path: string;
	raw_text: string;
	extracted_json: string;
	parse_status: string;
	parse_error: string | null;
	created_by?: string;
	created_at: number;
	updated_at: number;
}

export interface InspectionCampaign {
	id: string;
	notice_id: string | null;
	title: string;
	risk_type: string;
	scope_summary: string;
	deadline_at: number | null;
	status: string;
	created_by: string;
	created_at: number;
	updated_at: number;
}

export interface ChecklistItem {
	id: string;
	campaign_id: string;
	seq: number;
	category: string;
	title: string;
	requirement: string;
	fill_guide: string;
	mapped_rule_id: string | null;
	probe_key: string | null;
	probe_params_json: string;
	required_evidence: string;
}

export interface ImpactMatch {
	id: string;
	campaign_id: string;
	system_id: string;
	match_mode: string;
	confidence: number;
	matched_components: string;
	reason: string;
	operator_decision: string;
	updated_at: number;
}

export interface CampaignDispatch {
	id: string;
	campaign_id: string;
	system_id: string;
	owner_id: string | null;
	agent_id: string | null;
	fill_token_hash: string;
	dispatch_channel: string;
	im_status: string;
	im_error: string | null;
	agent_job_status: string;
	fill_status: string;
	sent_at: number | null;
	submitted_at: number | null;
	deadline_at: number | null;
}

export interface InspectionResult {
	id: string;
	campaign_id: string;
	dispatch_id: string;
	system_id: string;
	checklist_item_id: string;
	source_type: string;
	verdict: string;
	evidence_text: string;
	evidence_files: string;
	ai_triage_flag: string;
	ai_triage_reason: string;
	ai_triage_confidence: number;
	human_verdict: string | null;
	human_reviewer: string | null;
	created_at: number;
	updated_at: number;
}

export interface RemediationTask {
	id: string;
	campaign_id: string;
	result_id: string;
	system_id: string;
	owner_id: string | null;
	title: string;
	severity: string;
	status: string;
	dispute_reason: string | null;
	remediation_note: string | null;
	due_at: number;
	remind_count: number;
	last_reminded_at: number | null;
	verified_by: string | null;
	closed_at: number | null;
	created_at: number;
	updated_at: number;
}

export interface RemediationLog {
	id: number;
	task_id: string;
	actor: string;
	action: string;
	detail: string;
	created_at: number;
}

export interface Page {
	limit?: number;
	offset?: number;
}

export interface Crud<Row extends { id: string }> {
	create(value: Row): Row;
	get(id: string): Row | undefined;
	list(page?: Page): Row[];
	update(id: string, changes: Partial<Omit<Row, "id">>): Row | undefined;
	delete(id: string): boolean;
}

type TableName =
	| "check_rules"
	| "inspection_notices"
	| "inspection_campaigns"
	| "checklist_items"
	| "impact_matches"
	| "campaign_dispatches"
	| "inspection_results"
	| "remediation_tasks"
	| "remediation_logs";
type SqlValue = string | number | bigint | null;

function sqlValue(value: unknown): SqlValue {
	if (value === null || typeof value === "string" || typeof value === "number" || typeof value === "bigint") {
		return value;
	}
	throw new TypeError("SQLite store fields must be string, number, bigint or null");
}

function pagination(page: Page = {}): { limit: number; offset: number } {
	const limit = page.limit ?? 100;
	const offset = page.offset ?? 0;
	if (!Number.isSafeInteger(limit) || limit < 1 || limit > 200 || !Number.isSafeInteger(offset) || offset < 0) {
		throw new RangeError("Pagination requires limit 1..200 and offset >= 0");
	}
	return { limit, offset };
}

function makeCrud<Row extends { id: string }>(
	db: DatabaseSync,
	table: TableName,
	columns: readonly (keyof Row & string)[],
	orderBy: keyof Row & string,
	validate?: (value: Row) => void,
): Crud<Row> {
	const columnSet = new Set<string>(columns);
	const insert = db.prepare(
		`INSERT INTO ${table} (${columns.join(", ")}) VALUES (${columns.map(() => "?").join(", ")})`,
	);
	const getById = db.prepare(`SELECT * FROM ${table} WHERE id = ?`);
	const listAll = db.prepare(`SELECT * FROM ${table} ORDER BY ${orderBy}, id LIMIT ? OFFSET ?`);
	const remove = db.prepare(`DELETE FROM ${table} WHERE id = ?`);
	return {
		create(value) {
			validate?.(value);
			insert.run(...columns.map((column) => sqlValue(value[column])));
			return getById.get(value.id) as unknown as Row;
		},
		get(id) {
			return getById.get(id) as unknown as Row | undefined;
		},
		list(page) {
			const { limit, offset } = pagination(page);
			return listAll.all(limit, offset) as unknown as Row[];
		},
		update(id, changes) {
			const previous = getById.get(id) as unknown as Row | undefined;
			if (!previous) return undefined;
			const pairs: Array<[string, SqlValue]> = [];
			for (const [column, value] of Object.entries(changes)) {
				if (!columnSet.has(column) || column === "id")
					throw new Error(`Unknown or immutable ${table} field: ${column}`);
				if (value !== undefined) pairs.push([column, sqlValue(value)]);
			}
			if (columnSet.has("updated_at") && !pairs.some(([column]) => column === "updated_at")) {
				pairs.push(["updated_at", Date.now()]);
			}
			if (pairs.length === 0) return previous;
			const merged = { ...previous, ...changes } as Row;
			validate?.(merged);
			db.prepare(`UPDATE ${table} SET ${pairs.map(([column]) => `${column} = ?`).join(", ")} WHERE id = ?`).run(
				...pairs.map(([, value]) => value),
				id,
			);
			return getById.get(id) as unknown as Row;
		},
		delete(id) {
			return remove.run(id).changes > 0;
		},
	};
}

function listFor<Row>(
	db: DatabaseSync,
	table: TableName,
	column: string,
	value: string,
	orderBy: string,
	page?: Page,
): Row[] {
	const { limit, offset } = pagination(page);
	return db
		.prepare(`SELECT * FROM ${table} WHERE ${column} = ? ORDER BY ${orderBy} LIMIT ? OFFSET ?`)
		.all(value, limit, offset) as unknown as Row[];
}

/** Hash a bearer fill token before it reaches the unique dispatch column. */
export function hashFillToken(token: string): string {
	if (token.length < 16) throw new RangeError("Fill token must have at least 16 characters of entropy");
	return createHash("sha256").update(token, "utf8").digest("hex");
}

function validateDispatch(value: CampaignDispatch): void {
	if (!/^[a-f0-9]{64}$/.test(value.fill_token_hash)) {
		throw new TypeError("fill_token_hash must be a lowercase SHA-256 digest, never a plaintext token");
	}
}

/** CRUD for the inspection workflow; all records share the caller's one SQLite connection. */
export function createInspectionStore(db: DatabaseSync) {
	const rawRules = makeCrud<
		CheckRule & { source_notice_id: string; source_filename: string; source_uploaded_at: number }
	>(
		db,
		"check_rules",
		[
			"id",
			"category",
			"title",
			"description",
			"probe_key",
			"tags",
			"source_notice_id",
			"source_filename",
			"source_uploaded_at",
			"created_at",
			"updated_at",
		],
		"created_at",
	);
	const rules: Crud<CheckRule> = {
		create(value) {
			return rawRules.create({
				...value,
				source_notice_id: value.source_notice_id ?? "",
				source_filename: value.source_filename ?? "",
				source_uploaded_at: value.source_uploaded_at ?? 0,
			});
		},
		get(id) {
			return rawRules.get(id);
		},
		list(page) {
			return rawRules.list(page);
		},
		update(id, changes) {
			return rawRules.update(id, changes);
		},
		delete(id) {
			return rawRules.delete(id);
		},
	};
	const rawNotices = makeCrud<InspectionNotice & { created_by: string }>(
		db,
		"inspection_notices",
		[
			"id",
			"title",
			"source_filename",
			"file_type",
			"file_sha256",
			"storage_path",
			"raw_text",
			"extracted_json",
			"parse_status",
			"parse_error",
			"created_by",
			"created_at",
			"updated_at",
		],
		"created_at",
	);
	const notices: Crud<InspectionNotice> = {
		create(value) {
			return rawNotices.create({ ...value, created_by: value.created_by ?? "" });
		},
		get(id) {
			return rawNotices.get(id);
		},
		list(page) {
			return rawNotices.list(page);
		},
		update(id, changes) {
			return rawNotices.update(id, changes);
		},
		delete(id) {
			return rawNotices.delete(id);
		},
	};
	const campaigns = makeCrud<InspectionCampaign>(
		db,
		"inspection_campaigns",
		[
			"id",
			"notice_id",
			"title",
			"risk_type",
			"scope_summary",
			"deadline_at",
			"status",
			"created_by",
			"created_at",
			"updated_at",
		],
		"created_at",
	);
	const checklistItems = makeCrud<ChecklistItem>(
		db,
		"checklist_items",
		[
			"id",
			"campaign_id",
			"seq",
			"category",
			"title",
			"requirement",
			"fill_guide",
			"mapped_rule_id",
			"probe_key",
			"probe_params_json",
			"required_evidence",
		],
		"seq",
	);
	const impactMatches = makeCrud<ImpactMatch>(
		db,
		"impact_matches",
		[
			"id",
			"campaign_id",
			"system_id",
			"match_mode",
			"confidence",
			"matched_components",
			"reason",
			"operator_decision",
			"updated_at",
		],
		"updated_at",
	);
	const dispatches = makeCrud<CampaignDispatch>(
		db,
		"campaign_dispatches",
		[
			"id",
			"campaign_id",
			"system_id",
			"owner_id",
			"agent_id",
			"fill_token_hash",
			"dispatch_channel",
			"im_status",
			"im_error",
			"agent_job_status",
			"fill_status",
			"sent_at",
			"submitted_at",
			"deadline_at",
		],
		"id",
		validateDispatch,
	);
	const results = makeCrud<InspectionResult>(
		db,
		"inspection_results",
		[
			"id",
			"campaign_id",
			"dispatch_id",
			"system_id",
			"checklist_item_id",
			"source_type",
			"verdict",
			"evidence_text",
			"evidence_files",
			"ai_triage_flag",
			"ai_triage_reason",
			"ai_triage_confidence",
			"human_verdict",
			"human_reviewer",
			"created_at",
			"updated_at",
		],
		"created_at",
	);
	const remediationTasks = makeCrud<RemediationTask>(
		db,
		"remediation_tasks",
		[
			"id",
			"campaign_id",
			"result_id",
			"system_id",
			"owner_id",
			"title",
			"severity",
			"status",
			"dispute_reason",
			"remediation_note",
			"due_at",
			"remind_count",
			"last_reminded_at",
			"verified_by",
			"closed_at",
			"created_at",
			"updated_at",
		],
		"due_at",
	);
	const appendRemediationLog = db.prepare(
		"INSERT INTO remediation_logs (task_id, actor, action, detail, created_at) VALUES (?, ?, ?, ?, ?)",
	);
	const getRemediationLog = db.prepare("SELECT * FROM remediation_logs WHERE id = ?");
	return {
		rules,
		notices,
		campaigns,
		checklistItems,
		impactMatches,
		dispatches,
		results,
		remediationTasks,
		listChecklistItems(campaignId: string, page?: Page): ChecklistItem[] {
			return listFor<ChecklistItem>(db, "checklist_items", "campaign_id", campaignId, "seq, id", page);
		},
		listImpactMatches(campaignId: string, page?: Page): ImpactMatch[] {
			return listFor<ImpactMatch>(db, "impact_matches", "campaign_id", campaignId, "updated_at DESC, id", page);
		},
		listDispatches(campaignId: string, page?: Page): CampaignDispatch[] {
			return listFor<CampaignDispatch>(db, "campaign_dispatches", "campaign_id", campaignId, "id", page);
		},
		getDispatchByFillToken(token: string): CampaignDispatch | undefined {
			return db
				.prepare("SELECT * FROM campaign_dispatches WHERE fill_token_hash = ?")
				.get(hashFillToken(token)) as unknown as CampaignDispatch | undefined;
		},
		listResults(campaignId: string, page?: Page): InspectionResult[] {
			return listFor<InspectionResult>(db, "inspection_results", "campaign_id", campaignId, "created_at, id", page);
		},
		listRemediationTasks(campaignId: string, page?: Page): RemediationTask[] {
			return listFor<RemediationTask>(db, "remediation_tasks", "campaign_id", campaignId, "due_at, id", page);
		},
		appendRemediationLog(input: Omit<RemediationLog, "id">): RemediationLog {
			const result = appendRemediationLog.run(input.task_id, input.actor, input.action, input.detail, input.created_at);
			return getRemediationLog.get(Number(result.lastInsertRowid)) as unknown as RemediationLog;
		},
		listRemediationLogs(taskId: string, page?: Page): RemediationLog[] {
			return listFor<RemediationLog>(db, "remediation_logs", "task_id", taskId, "id", page);
		},
	};
}
