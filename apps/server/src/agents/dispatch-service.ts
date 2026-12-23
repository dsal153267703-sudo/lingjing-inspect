/** Token-scoped owner dispatch and bounded read-only endpoint orchestration. */
import { createHash, randomBytes, randomUUID } from "node:crypto";
import {
	closeSync,
	constants,
	fstatSync,
	lstatSync,
	mkdirSync,
	openSync,
	readdirSync,
	readFileSync,
	unlinkSync,
	writeFileSync,
} from "node:fs";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { z } from "zod";
import type { AgentJobContext, AgentRequestResult, ProbeKey } from "../endpoint/agent-gateway.js";
import type { AgentJob, AgentJobStore } from "../endpoint/agent-job-store.js";
import { ALL_SBOM_SCOPES } from "../endpoint/agent-protocol.js";
import { type ImOutcome, sendImNotification } from "../im/notify-app.js";
import { type ImRecipient, privateEndpointUrl } from "../im/notify-webhook.js";
import {
	type CampaignDispatch,
	type ChecklistItem,
	type createInspectionStore,
	hashFillToken,
	type InspectionCampaign,
	type InspectionResult,
} from "../inspection-store.js";
import type { createInventoryStore, SystemOwner } from "../inventory-store.js";
import { collectAllPages } from "../lib/pagination.js";
import { stripUnsafeControls } from "../lib/text-sanitize.js";
import { parseNoticeAffectedProducts } from "./notice-extractor.js";
import {
	compileChecklistProbePlan,
	evaluateAgentProbeCompliance,
	type ProbeParams,
	validateProbeSpec,
} from "./probe-compiler.js";
import {
	type AffectedProduct,
	ingestAgentSbom,
	ingestAgentSbomPayload,
	matchCampaign,
	type SemanticMatcher,
	sourcesForAgentScopes,
} from "./sbom-matcher.js";

type Inspection = ReturnType<typeof createInspectionStore>;
type Inventory = ReturnType<typeof createInventoryStore>;
const NO_APPROVED_PROBE_SUMMARY =
	"UNASSESSED_NO_APPROVED_PROBE:排查项未匹配到获批只读探针，未向终端下发命令，需人工核查";
const tokenPattern = /^[A-Za-z0-9_-]{43}$/;
const evidenceIdPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const mediaTypes = new Set(["image/png", "image/jpeg", "text/plain", "application/pdf"]);
const allowedSbomScopes = new Set<string>(ALL_SBOM_SCOPES);
function storedSbomScopes(payloadJson: string): string[] {
	const parsed: unknown = JSON.parse(payloadJson);
	if (
		!parsed ||
		typeof parsed !== "object" ||
		!("scopes" in parsed) ||
		!Array.isArray(parsed.scopes) ||
		parsed.scopes.length === 0 ||
		!parsed.scopes.every((scope): scope is string => typeof scope === "string" && allowedSbomScopes.has(scope))
	) {
		throw new Error("Durable SBOM job has invalid scopes");
	}
	return parsed.scopes;
}
const answerSchema = z.strictObject({
	checklistItemId: z.string().min(1).max(160),
	verdict: z.enum(["hit", "clear", "na"]),
	evidenceText: z.string().max(16 * 1024),
	evidenceFiles: z.array(z.string().regex(evidenceIdPattern)).max(16).default([]),
});
const fillSchema = z.strictObject({ answers: z.array(answerSchema).min(1).max(200) });

export interface DispatchAgentPort {
	online(agentId: string): boolean;
	executeReadOnly(
		agentId: string,
		probeKey: ProbeKey,
		params: Record<string, string | number | boolean | null>,
		timeoutMs?: number,
		jobContext?: AgentJobContext,
	): Promise<AgentRequestResult>;
	collectSbom(
		agentId: string,
		scopes: Array<(typeof ALL_SBOM_SCOPES)[number]>,
		timeoutMs?: number,
		jobContext?: AgentJobContext,
	): Promise<AgentRequestResult>;
	enqueueOfflineJob?: (
		agentId: string,
		input:
			| { jobType: "sbom_collect"; scopes: Array<(typeof ALL_SBOM_SCOPES)[number]>; timeoutMs?: number }
			| {
					jobType: "readonly_probe";
					probeKey: ProbeKey;
					params: Record<string, string | number | boolean | null>;
					timeoutMs?: number;
			  },
		jobContext?: Omit<AgentJobContext, "durable">,
	) => AgentJob | null;
}
export interface DispatchOptions {
	db: DatabaseSync;
	inspection: Inspection;
	inventory: Inventory;
	dataDir: string;
	fillBaseUrl: string | (() => string);
	agent?: DispatchAgentPort;
	jobStore?: AgentJobStore;
	/** Optional semantic matcher, normally orchestrated by the higher-level campaign workflow. */
	semanticMatcher?: SemanticMatcher;
	notify?: (
		message: { title: string; markdown: string; actionUrl: string },
		recipient: ImRecipient,
		assertCanContinue?: () => void,
	) => Promise<ImOutcome>;
}
export interface FillView {
	campaign: { id: string; title: string; scopeSummary: string; deadlineAt: number };
	system: { id: string; name: string };
	dispatch: { id: string; fillStatus: string; deadlineAt: number };
	items: Array<
		Pick<ChecklistItem, "id" | "seq" | "category" | "title" | "requirement" | "fill_guide" | "required_evidence">
	>;
}
export interface EvidenceFile {
	id: string;
	mediaType: string;
	bytes: number;
	sha256: string;
}
export interface AutoInspectItemOutcome {
	checklistItemId: string;
	title: string;
	probeKey: ProbeKey | null;
	probeParams: ProbeParams;
	verdict: "hit" | "clear" | "na" | "error";
	summary: string;
}
export interface AutoInspectSystemOutcome {
	systemId: string;
	systemName: string;
	agentId: string | null;
	online: boolean;
	sbomRefreshed: boolean;
	sbomCount: number;
	nonCompliantCount: number;
	compliantCount: number;
	unassessedCount: number;
	errorCount: number;
	items: AutoInspectItemOutcome[];
}
export interface AutoInspectCampaignReport {
	campaignId: string;
	campaignTitle: string;
	inspectedSystems: number;
	onlineAgents: number;
	offlineSystems: number;
	totalChecks: number;
	nonCompliantCount: number;
	compliantCount: number;
	unassessedCount: number;
	errorCount: number;
	details: AutoInspectSystemOutcome[];
}

function allChecklist(inspection: Inspection, campaignId: string): ChecklistItem[] {
	return collectAllPages((offset) => inspection.listChecklistItems(campaignId, { limit: 200, offset }));
}
function allMatches(inspection: Inspection, campaignId: string): ReturnType<Inspection["listImpactMatches"]> {
	return collectAllPages((offset) => inspection.listImpactMatches(campaignId, { limit: 200, offset }));
}
function allDispatches(inspection: Inspection, campaignId: string): CampaignDispatch[] {
	return collectAllPages((offset) => inspection.listDispatches(campaignId, { limit: 200, offset }));
}
function recipient(owner: SystemOwner): ImRecipient {
	return {
		ownerName: owner.name,
		...(owner.phone ? { mobile: owner.phone } : {}),
		...(owner.imChannel === "dingtalk" ? { dingtalkUserId: owner.imUserId } : {}),
		...(owner.imChannel === "feishu" ? { feishuOpenId: owner.imUserId } : {}),
		...(owner.imChannel === "wecom" ? { wecomUserId: owner.imUserId } : {}),
	};
}
export function approvedProbeParams(
	item: Pick<ChecklistItem, "probe_key" | "probe_params_json">,
): Record<string, string | number | boolean | null> | null {
	let parsed: unknown;
	try {
		parsed = JSON.parse(item.probe_params_json);
	} catch {
		return null;
	}
	return validateProbeSpec(item.probe_key, parsed);
}
function contentType(bytes: Buffer, mediaType: string): boolean {
	if (mediaType === "image/png") return bytes.subarray(0, 8).equals(Buffer.from("89504e470d0a1a0a", "hex"));
	if (mediaType === "image/jpeg") return bytes.subarray(0, 3).equals(Buffer.from("ffd8ff", "hex"));
	if (mediaType === "application/pdf") return bytes.subarray(0, 5).toString("ascii") === "%PDF-";
	return mediaType === "text/plain" && !bytes.includes(0);
}
function stripAnsiAndUnsafeControls(text: string): string {
	return stripUnsafeControls(text, true);
}

export class DispatchService {
	readonly #db: DatabaseSync;
	readonly #inspection: Inspection;
	readonly #inventory: Inventory;
	readonly #options: DispatchOptions;
	constructor(options: DispatchOptions) {
		this.#db = options.db;
		this.#inspection = options.inspection;
		this.#inventory = options.inventory;
		this.#options = options;
		this.#baseUrl();
	}
	#baseUrl(): string {
		const value =
			typeof this.#options.fillBaseUrl === "function" ? this.#options.fillBaseUrl() : this.#options.fillBaseUrl;
		const url = privateEndpointUrl(value);
		if (url.search || url.hash || url.pathname !== "/") throw new Error("Invalid fill base URL");
		return url.toString().replace(/\/$/, "");
	}
	#dispatch(token: string, write = false): CampaignDispatch {
		if (!tokenPattern.test(token)) throw new Error("Invalid fill token");
		const dispatch = this.#inspection.getDispatchByFillToken(token);
		if (!dispatch) throw new Error("Invalid fill token");
		if (dispatch.fill_status === "cancelled_revoked") throw new Error("Invalid fill token");
		const campaign = this.#inspection.campaigns.get(dispatch.campaign_id);
		const deadline = dispatch.deadline_at ?? campaign?.deadline_at;
		if (!campaign || deadline === null || deadline === undefined || Date.now() > deadline)
			throw new Error("Fill token expired");
		if (write && dispatch.fill_status !== "pending") throw new Error("Fill token already used");
		return dispatch;
	}
	#evidencePath(dispatchId: string, evidenceId: string): string {
		if (!evidenceIdPattern.test(evidenceId)) throw new Error("Invalid evidence ID");
		return join(this.#options.dataDir, "evidence", dispatchId, evidenceId);
	}
	getFill(token: string): FillView {
		const dispatch = this.#dispatch(token);
		const campaign = this.#inspection.campaigns.get(dispatch.campaign_id);
		const system = this.#inventory.getSystem(dispatch.system_id);
		if (!campaign || !system || campaign.deadline_at === null) throw new Error("Fill scope unavailable");
		return {
			campaign: {
				id: campaign.id,
				title: campaign.title,
				scopeSummary: campaign.scope_summary,
				deadlineAt: campaign.deadline_at,
			},
			system: { id: system.id, name: system.name },
			dispatch: {
				id: dispatch.id,
				fillStatus: dispatch.fill_status,
				deadlineAt: dispatch.deadline_at ?? campaign.deadline_at,
			},
			items: allChecklist(this.#inspection, campaign.id).map(
				({ id, seq, category, title, requirement, fill_guide, required_evidence }) => ({
					id,
					seq,
					category,
					title,
					requirement,
					fill_guide,
					required_evidence,
				}),
			),
		};
	}
	uploadEvidence(token: string, bytes: Buffer, mediaType: string): EvidenceFile {
		const dispatch = this.#dispatch(token, true);
		if (
			!mediaTypes.has(mediaType) ||
			bytes.length < 1 ||
			bytes.length > 8 * 1024 * 1024 ||
			!contentType(bytes, mediaType)
		)
			throw new Error("Invalid evidence media or size");
		const evidenceId = randomUUID();
		const path = this.#evidencePath(dispatch.id, evidenceId);
		const directory = join(this.#options.dataDir, "evidence", dispatch.id);
		mkdirSync(directory, { recursive: true, mode: 0o700 });
		const existing = readdirSync(directory, { withFileTypes: true }).filter((entry) =>
			evidenceIdPattern.test(entry.name),
		);
		if (
			existing.length >= 32 ||
			existing.reduce((total, entry) => {
				if (!entry.isFile()) throw new Error("Invalid evidence directory entry");
				return total + lstatSync(join(directory, entry.name)).size;
			}, 0) +
				bytes.length >
				64 * 1024 * 1024
		)
			throw new Error("Evidence quota exceeded");
		writeFileSync(path, bytes, { flag: "wx", mode: 0o600 });
		const record: EvidenceFile = {
			id: evidenceId,
			mediaType,
			bytes: bytes.length,
			sha256: createHash("sha256").update(bytes).digest("hex"),
		};
		try {
			writeFileSync(`${path}.json`, JSON.stringify(record), { flag: "wx", mode: 0o600 });
		} catch (error) {
			unlinkSync(path);
			throw error;
		}
		return record;
	}
	readEvidence(token: string, evidenceId: string): { file: EvidenceFile; bytes: Buffer } {
		const dispatch = this.#dispatch(token);
		return this.#readEvidence(dispatch, evidenceId);
	}
	readEvidenceForAdmin(dispatchId: string, evidenceId: string): { file: EvidenceFile; bytes: Buffer } {
		const dispatch = this.#inspection.dispatches.get(dispatchId);
		if (!dispatch) throw new Error("Dispatch not found");
		return this.#readEvidence(dispatch, evidenceId);
	}
	#readEvidence(dispatch: CampaignDispatch, evidenceId: string): { file: EvidenceFile; bytes: Buffer } {
		const path = this.#evidencePath(dispatch.id, evidenceId);
		const before = lstatSync(path);
		if (!before.isFile() || before.isSymbolicLink()) throw new Error("Invalid evidence file");
		const metadata: unknown = JSON.parse(readFileSync(`${path}.json`, "utf8"));
		if (
			!metadata ||
			typeof metadata !== "object" ||
			!("mediaType" in metadata) ||
			typeof metadata.mediaType !== "string" ||
			!mediaTypes.has(metadata.mediaType)
		)
			throw new Error("Invalid evidence metadata");
		const flags = constants.O_RDONLY | (process.platform === "win32" ? 0 : constants.O_NOFOLLOW);
		const fd = openSync(path, flags);
		try {
			const opened = fstatSync(fd);
			if (!opened.isFile() || opened.dev !== before.dev || opened.ino !== before.ino || opened.size > 8 * 1024 * 1024)
				throw new Error("Evidence file changed");
			const bytes = readFileSync(fd);
			const file = metadata as EvidenceFile;
			if (file.sha256 !== createHash("sha256").update(bytes).digest("hex"))
				throw new Error("Evidence checksum mismatch");
			return { file, bytes };
		} finally {
			closeSync(fd);
		}
	}
	submitFill(token: string, body: unknown): { dispatch: CampaignDispatch; resultIds: string[] } {
		const dispatch = this.#dispatch(token, true);
		const input = fillSchema.parse(body);
		const items = allChecklist(this.#inspection, dispatch.campaign_id);
		const itemIds = new Set(items.map((item) => item.id));
		const answers = new Set(input.answers.map((answer) => answer.checklistItemId));
		if (
			answers.size !== input.answers.length ||
			answers.size !== itemIds.size ||
			[...answers].some((answer) => !itemIds.has(answer))
		)
			throw new Error("Fill answers must match only this campaign's checklist");
		for (const answer of input.answers)
			for (const evidenceId of answer.evidenceFiles) {
				const evidence = this.readEvidence(token, evidenceId);
				const item = items.find((row) => row.id === answer.checklistItemId);
				if (item?.required_evidence === "screenshot" && !evidence.file.mediaType.startsWith("image/"))
					throw new Error("Screenshot evidence required");
			}
		for (const answer of input.answers) {
			const item = items.find((row) => row.id === answer.checklistItemId);
			if (item?.required_evidence === "screenshot" && answer.evidenceFiles.length === 0)
				throw new Error("Screenshot evidence required");
			if (item?.required_evidence === "file" && answer.evidenceFiles.length === 0)
				throw new Error("File evidence required");
			if (item?.required_evidence === "text" && !answer.evidenceText.trim()) throw new Error("Text evidence required");
			if (
				item?.required_evidence === "command_output" &&
				!answer.evidenceText.trim() &&
				answer.evidenceFiles.length === 0
			)
				throw new Error("Command output evidence required");
		}
		const now = Date.now();
		const ids: string[] = [];
		this.#db.exec("BEGIN IMMEDIATE");
		try {
			const changed = this.#db
				.prepare(
					"UPDATE campaign_dispatches SET fill_status='submitted',submitted_at=? WHERE id=? AND fill_status='pending'",
				)
				.run(now, dispatch.id);
			if (changed.changes !== 1) throw new Error("Fill token already used");
			for (const answer of input.answers) {
				const id = randomUUID();
				this.#inspection.results.create({
					id,
					campaign_id: dispatch.campaign_id,
					dispatch_id: dispatch.id,
					system_id: dispatch.system_id,
					checklist_item_id: answer.checklistItemId,
					source_type: "owner_manual",
					verdict: answer.verdict,
					evidence_text: answer.evidenceText,
					evidence_files: JSON.stringify(answer.evidenceFiles),
					ai_triage_flag: "pending",
					ai_triage_reason: "",
					ai_triage_confidence: 0,
					human_verdict: null,
					human_reviewer: null,
					created_at: now,
					updated_at: now,
				});
				ids.push(id);
			}
			this.#db.exec("COMMIT");
		} catch (error) {
			this.#db.exec("ROLLBACK");
			throw error;
		}
		return { dispatch: this.#inspection.dispatches.get(dispatch.id) as CampaignDispatch, resultIds: ids };
	}
	raiseDispute(token: string, reason: string): CampaignDispatch {
		const dispatch = this.#dispatch(token, true);
		if (!reason.trim() || reason.length > 2048) throw new Error("Invalid dispute reason");
		const updated = this.#inspection.dispatches.update(dispatch.id, {
			fill_status: "returned",
			im_error: `disputed:${reason.trim()}`,
		});
		if (!updated) throw new Error("Dispatch disappeared");
		return updated;
	}
	#noticeAffectedProducts(campaign: InspectionCampaign): AffectedProduct[] {
		if (!campaign.notice_id) return [];
		return parseNoticeAffectedProducts(this.#inspection.notices.get(campaign.notice_id));
	}
	#remainingSbomSources(job: AgentJob, scopes: readonly string[]): Set<string> {
		const remaining = sourcesForAgentScopes(scopes);
		const uncertain = this.#db
			.prepare(`SELECT id FROM agent_jobs
				WHERE agent_id = ? AND system_id = ? AND job_type = 'sbom_collect'
				AND business_committed_at = 0
				AND NOT (status = 'queued' AND attempt_count = 0 AND completed_at IS NULL)
				AND (created_at > ? OR (created_at = ? AND id > ?))
				UNION ALL SELECT id FROM agent_job_tombstones
				WHERE agent_id = ? AND system_id = ? AND job_type = 'sbom_collect'
				AND prior_business_committed_at = 0
				AND (created_at > ? OR (created_at = ? AND id > ?)) LIMIT 1`)
			.get(
				job.agent_id,
				job.system_id,
				job.created_at,
				job.created_at,
				job.id,
				job.agent_id,
				job.system_id,
				job.created_at,
				job.created_at,
				job.id,
			) as { id: string } | undefined;
		if (uncertain) throw new Error("Newer SBOM business commit is unproven; old replay deferred for recovery");
		const newer = this.#db
			.prepare(`SELECT payload_json AS payloadJson, payload_sha256 AS payloadSha256 FROM agent_jobs
			WHERE agent_id = ? AND system_id = ? AND job_type = 'sbom_collect'
			AND status = 'completed' AND business_committed_at > 0 AND result_sha256 != ''
			AND (created_at > ? OR (created_at = ? AND id > ?))
			UNION ALL SELECT payload_json AS payloadJson, payload_sha256 AS payloadSha256 FROM agent_job_tombstones
			WHERE agent_id = ? AND system_id = ? AND job_type = 'sbom_collect'
			AND prior_status = 'completed' AND prior_business_committed_at > 0 AND prior_result_sha256 != ''
			AND (created_at > ? OR (created_at = ? AND id > ?))`)
			.all(
				job.agent_id,
				job.system_id,
				job.created_at,
				job.created_at,
				job.id,
				job.agent_id,
				job.system_id,
				job.created_at,
				job.created_at,
				job.id,
			) as Array<{
			payloadJson: string;
			payloadSha256: string;
		}>;
		for (const newerJob of newer) {
			if (createHash("sha256").update(newerJob.payloadJson, "utf8").digest("hex") !== newerJob.payloadSha256)
				throw new Error("Newer SBOM job payload integrity is unproven; old replay deferred");
			for (const source of sourcesForAgentScopes(storedSbomScopes(newerJob.payloadJson))) remaining.delete(source);
		}
		return remaining;
	}
	#upsertAgentAutoResult(input: {
		campaignId: string;
		dispatchId: string;
		systemId: string;
		checklistItemId: string;
		verdict: "hit" | "clear" | "na" | "error";
		evidenceText: string;
		job?: AgentJob;
	}): InspectionResult {
		const now = Date.now();
		const existingRow = this.#db
			.prepare(
				"SELECT id, agent_job_created_at AS jobCreatedAt, agent_job_req_id AS jobReqId FROM inspection_results WHERE campaign_id = ? AND system_id = ? AND checklist_item_id = ? AND source_type = 'agent_auto' ORDER BY updated_at DESC LIMIT 1",
			)
			.get(input.campaignId, input.systemId, input.checklistItemId) as
			| { id: string; jobCreatedAt: number; jobReqId: string | null }
			| undefined;
		const existing = existingRow ? this.#inspection.results.get(existingRow.id) : undefined;
		if (existing && input.job && existingRow && (!existingRow.jobReqId || existingRow.jobCreatedAt <= 0)) {
			throw new Error("Legacy Agent result lacks reqId/order provenance; manual reconciliation required");
		}
		if (
			existing &&
			input.job &&
			existingRow &&
			(existingRow.jobCreatedAt > input.job.created_at ||
				(existingRow.jobCreatedAt === input.job.created_at && (existingRow.jobReqId ?? "") > input.job.id))
		) {
			return existing;
		}
		const persist = (): InspectionResult => {
			let persisted: InspectionResult;
			if (existing) {
				persisted =
					this.#inspection.results.update(existing.id, {
						dispatch_id: input.dispatchId,
						verdict: input.verdict,
						evidence_text: input.evidenceText,
						ai_triage_flag: "pending",
						ai_triage_reason: "",
						ai_triage_confidence: 0,
						updated_at: now,
					}) ?? existing;
			} else {
				persisted = this.#inspection.results.create({
					id: randomUUID(),
					campaign_id: input.campaignId,
					dispatch_id: input.dispatchId,
					system_id: input.systemId,
					checklist_item_id: input.checklistItemId,
					source_type: "agent_auto",
					verdict: input.verdict,
					evidence_text: input.evidenceText,
					evidence_files: "[]",
					ai_triage_flag: "pending",
					ai_triage_reason: "",
					ai_triage_confidence: 0,
					human_verdict: null,
					human_reviewer: null,
					created_at: now,
					updated_at: now,
				});
			}
			if (input.job) {
				this.#db
					.prepare("UPDATE inspection_results SET agent_job_req_id = ?, agent_job_created_at = ? WHERE id = ?")
					.run(input.job.id, input.job.created_at, persisted.id);
			}
			return persisted;
		};
		if (!input.job) return persist();
		this.#db.exec("SAVEPOINT agent_auto_result_receipt");
		try {
			const row = persist();
			this.#db.exec("RELEASE agent_auto_result_receipt");
			return row;
		} catch (error) {
			this.#db.exec("ROLLBACK TO agent_auto_result_receipt");
			this.#db.exec("RELEASE agent_auto_result_receipt");
			throw error;
		}
	}
	async autoInspectCampaign(input: {
		campaignId: string;
		systemIds?: string[];
		allowedSystemIds?: ReadonlySet<string> | null;
		canUseAgent?: (agentId: string) => boolean;
		assertCanStart?: () => void;
		assertCanContinue?: (systemId: string, agentId: string) => void;
		assertCanMatchSystem?: (systemId: string) => void;
		refreshInventory?: boolean;
		requestedBy?: string;
	}): Promise<AutoInspectCampaignReport> {
		input.assertCanStart?.();
		const campaign = this.#inspection.campaigns.get(input.campaignId);
		if (!campaign) throw new Error("排查专项不存在");
		const allowed = input.allowedSystemIds ?? null;
		const affectedProducts = this.#noticeAffectedProducts(campaign);

		// Resolve target systems: explicit selection -> confirmed_in -> union of non-excluded matches + permitted systems with bound agents
		let targetSystemIds: string[] = [];
		if (input.systemIds && input.systemIds.length > 0) {
			targetSystemIds = [...new Set(input.systemIds)].filter((id) => !allowed || allowed.has(id));
		} else {
			const matches = allMatches(this.#inspection, campaign.id).filter((m) => !allowed || allowed.has(m.system_id));
			const excludedSet = new Set(
				matches
					.filter((m) => m.operator_decision === "confirmed_out" || m.operator_decision === "excluded")
					.map((m) => m.system_id),
			);
			const confirmed = matches.filter((m) => m.operator_decision === "confirmed_in").map((m) => m.system_id);
			if (confirmed.length > 0) {
				targetSystemIds = [...new Set(confirmed)];
			} else {
				const targetSet = new Set<string>(matches.filter((m) => !excludedSet.has(m.system_id)).map((m) => m.system_id));
				for (const sys of collectAllPages((offset) => this.#inventory.listSystems({ limit: 200, offset }))) {
					if ((allowed && !allowed.has(sys.id)) || excludedSet.has(sys.id)) continue;
					const assets = this.#inventory.listAssets(sys.id, { limit: 200 });
					if (assets.some((a) => a.agentId && (!input.canUseAgent || input.canUseAgent(a.agentId)))) {
						targetSet.add(sys.id);
					}
				}
				targetSystemIds = [...targetSet];
			}
		}

		// Compile executable probe plan for every checklist item (using stored params or compiling on the fly)
		const checklist = allChecklist(this.#inspection, campaign.id);
		const executableItems: Array<{ item: ChecklistItem; probeKey: ProbeKey; probeParams: ProbeParams }> = [];
		const uncompiledItems: ChecklistItem[] = [];
		for (const item of checklist) {
			const existingParams = approvedProbeParams(item);
			if (existingParams && item.probe_key) {
				executableItems.push({ item, probeKey: item.probe_key as ProbeKey, probeParams: existingParams });
				continue;
			}
			const compiled = compileChecklistProbePlan(
				{ title: item.title, category: item.category, requirement: item.requirement, fillGuide: item.fill_guide },
				affectedProducts,
			);
			if (compiled) {
				this.#inspection.checklistItems.update(item.id, {
					probe_key: compiled.probeKey,
					probe_params_json: JSON.stringify(compiled.probeParams),
				});
				executableItems.push({ item, probeKey: compiled.probeKey, probeParams: compiled.probeParams });
			} else {
				uncompiledItems.push(item);
			}
		}

		const details: AutoInspectSystemOutcome[] = [];
		let onlineAgents = 0;
		let offlineSystems = 0;
		let totalChecks = 0;
		let nonCompliantCount = 0;
		let compliantCount = 0;
		let unassessedCount = 0;
		let errorCount = 0;
		let anySbomRefreshed = false;

		const existingDispatches = new Map(allDispatches(this.#inspection, campaign.id).map((row) => [row.system_id, row]));

		for (const systemId of targetSystemIds) {
			const system = this.#inventory.getSystem(systemId);
			if (!system) continue;
			const assets = this.#inventory.listAssets(system.id, { limit: 500 });
			const candidateAssets = assets.filter((a) => a.agentId && (!input.canUseAgent || input.canUseAgent(a.agentId)));
			const onlineAgent =
				candidateAssets.find((a) => a.agentId && this.#options.agent?.online(a.agentId))?.agentId ?? null;
			const boundAgent = candidateAssets[0]?.agentId ?? null;

			if (!onlineAgent || !this.#options.agent) {
				offlineSystems += 1;
				// If a bound Agent exists and durable queuing is available, enqueue its SBOM & probe jobs
				// so the moment the host reconnects, every check executes and syncs with zero error!
				if (boundAgent && this.#options.agent?.enqueueOfflineJob && this.#options.jobStore) {
					input.assertCanContinue?.(system.id, boundAgent);
					const owners = this.#inventory.listOwners(system.id, { limit: 200 });
					const primaryOwner = owners.find((o) => o.role === "primary") ?? owners[0] ?? null;
					const now = Date.now();
					let offlineDispatch = existingDispatches.get(system.id);
					if (!offlineDispatch) {
						const syntheticToken = randomBytes(32).toString("base64url");
						offlineDispatch = this.#inspection.dispatches.create({
							id: randomUUID(),
							campaign_id: campaign.id,
							system_id: system.id,
							owner_id: primaryOwner?.id ?? null,
							agent_id: boundAgent,
							fill_token_hash: hashFillToken(syntheticToken),
							dispatch_channel: "agent_only",
							im_status: "skipped_offline",
							im_error: null,
							agent_job_status: "queued",
							fill_status: "pending",
							sent_at: now,
							submitted_at: null,
							deadline_at: campaign.deadline_at,
						});
						existingDispatches.set(system.id, offlineDispatch);
					} else {
						offlineDispatch =
							this.#inspection.dispatches.update(offlineDispatch.id, {
								agent_id: boundAgent,
								agent_job_status: "queued",
							}) ?? offlineDispatch;
					}
					if (input.refreshInventory !== false) {
						this.#options.agent.enqueueOfflineJob(
							boundAgent,
							{ jobType: "sbom_collect", scopes: [...ALL_SBOM_SCOPES] },
							{
								campaignId: campaign.id,
								systemId: system.id,
								dispatchId: offlineDispatch.id,
								...(input.requestedBy ? { requestedBy: input.requestedBy } : {}),
							},
						);
					}
					for (const entry of executableItems) {
						const probeTimeoutMs =
							entry.probeKey === "file_indicator_check" ||
							entry.probeKey === "config_audit" ||
							entry.probeKey === "software_inventory_search"
								? 90_000
								: 30_000;
						this.#options.agent.enqueueOfflineJob(
							boundAgent,
							{
								jobType: "readonly_probe",
								probeKey: entry.probeKey,
								params: entry.probeParams,
								timeoutMs: probeTimeoutMs,
							},
							{
								campaignId: campaign.id,
								systemId: system.id,
								dispatchId: offlineDispatch.id,
								checklistItemId: entry.item.id,
								...(input.requestedBy ? { requestedBy: input.requestedBy } : {}),
							},
						);
					}
					for (const item of uncompiledItems) {
						input.assertCanContinue?.(system.id, boundAgent);
						this.#upsertAgentAutoResult({
							campaignId: campaign.id,
							dispatchId: offlineDispatch.id,
							systemId: system.id,
							checklistItemId: item.id,
							verdict: "na",
							evidenceText: NO_APPROVED_PROBE_SUMMARY,
						});
					}
				}
				const uncompiledOutcomes: AutoInspectItemOutcome[] = uncompiledItems.map((item) => ({
					checklistItemId: item.id,
					title: item.title,
					probeKey: null,
					probeParams: {},
					verdict: "na",
					summary: NO_APPROVED_PROBE_SUMMARY,
				}));
				totalChecks += uncompiledOutcomes.length;
				unassessedCount += uncompiledOutcomes.length;
				details.push({
					systemId: system.id,
					systemName: system.name,
					agentId: boundAgent,
					online: false,
					sbomRefreshed: false,
					sbomCount: 0,
					nonCompliantCount: 0,
					compliantCount: 0,
					unassessedCount: uncompiledOutcomes.length,
					errorCount: 0,
					items: uncompiledOutcomes,
				});
				continue;
			}
			input.assertCanContinue?.(system.id, onlineAgent);

			onlineAgents += 1;
			const owners = this.#inventory.listOwners(system.id, { limit: 200 });
			const primaryOwner = owners.find((o) => o.role === "primary") ?? owners[0] ?? null;
			const now = Date.now();
			let dispatchRow = existingDispatches.get(system.id);
			if (!dispatchRow) {
				const syntheticToken = randomBytes(32).toString("base64url");
				dispatchRow = this.#inspection.dispatches.create({
					id: randomUUID(),
					campaign_id: campaign.id,
					system_id: system.id,
					owner_id: primaryOwner?.id ?? null,
					agent_id: onlineAgent,
					fill_token_hash: hashFillToken(syntheticToken),
					dispatch_channel: "agent_only",
					im_status: "skipped_offline",
					im_error: null,
					agent_job_status: "running",
					fill_status: "pending",
					sent_at: now,
					submitted_at: null,
					deadline_at: campaign.deadline_at,
				});
				existingDispatches.set(system.id, dispatchRow);
			} else {
				dispatchRow =
					this.#inspection.dispatches.update(dispatchRow.id, {
						agent_id: onlineAgent,
						agent_job_status: "running",
					}) ?? dispatchRow;
			}
			const dispatchId = dispatchRow.id;
			const assertAuthorized = (): void => {
				try {
					input.assertCanContinue?.(system.id, onlineAgent);
				} catch (error) {
					// A task already marked running must not remain so after a mid-flight
					// revocation or asset rebind. Keep existing owner fill links unchanged.
					this.#inspection.dispatches.update(dispatchId, { agent_job_status: "cancelled_revoked" });
					throw error;
				}
			};

			let sbomRefreshed = false;
			let sbomCount = 0;
			if (input.refreshInventory !== false) {
				assertAuthorized();
				try {
					const collected = await ingestAgentSbom({
						systemId: system.id,
						agentId: onlineAgent,
						scopes: [...ALL_SBOM_SCOPES],
						gateway: this.#options.agent,
						inventory: this.#inventory,
						...(input.assertCanContinue ? { authorize: assertAuthorized } : {}),
						...(this.#options.jobStore
							? {
									jobContext: {
										campaignId: campaign.id,
										dispatchId: dispatchRow.id,
										...(input.requestedBy ? { requestedBy: input.requestedBy } : {}),
										durable: true,
									},
								}
							: {}),
					});
					sbomRefreshed = true;
					sbomCount = collected.length;
					anySbomRefreshed = true;
				} catch {
					// Non-fatal: if Agent disconnected mid-SBOM, durable joboutbox flushes on reconnect
				}
				// A revoked session must not turn a failed/stalled SBOM call into later
				// probe dispatch or result persistence.
				assertAuthorized();
			}

			const itemOutcomes: AutoInspectItemOutcome[] = [];
			const hitSummaries: string[] = [];
			const hitComponents: Array<{ ecosystem: string; name: string; version: string; installPath?: string }> = [];
			let sysHit = 0;
			let sysClear = 0;
			let sysNa = 0;
			let sysErr = 0;
			for (const item of uncompiledItems) {
				assertAuthorized();
				this.#upsertAgentAutoResult({
					campaignId: campaign.id,
					dispatchId: dispatchRow.id,
					systemId: system.id,
					checklistItemId: item.id,
					verdict: "na",
					evidenceText: NO_APPROVED_PROBE_SUMMARY,
				});
				itemOutcomes.push({
					checklistItemId: item.id,
					title: item.title,
					probeKey: null,
					probeParams: {},
					verdict: "na",
					summary: NO_APPROVED_PROBE_SUMMARY,
				});
				sysNa += 1;
				unassessedCount += 1;
				totalChecks += 1;
			}

			for (const entry of executableItems) {
				assertAuthorized();
				totalChecks += 1;
				let probeResult: AgentRequestResult;
				const probeReqId = this.#options.jobStore ? randomUUID() : null;
				try {
					const probeTimeoutMs =
						entry.probeKey === "file_indicator_check" ||
						entry.probeKey === "config_audit" ||
						entry.probeKey === "software_inventory_search"
							? 90_000
							: 30_000;
					probeResult = await this.#options.agent.executeReadOnly(
						onlineAgent,
						entry.probeKey,
						entry.probeParams,
						probeTimeoutMs,
						this.#options.jobStore
							? {
									...(probeReqId ? { reqId: probeReqId } : {}),
									campaignId: campaign.id,
									systemId: system.id,
									dispatchId: dispatchRow.id,
									checklistItemId: entry.item.id,
									...(input.requestedBy ? { requestedBy: input.requestedBy } : {}),
									durable: true,
								}
							: undefined,
					);
				} catch {
					probeResult = { ok: false, error: "Agent probe unavailable" };
				}
				assertAuthorized();
				const committedJob = probeReqId ? this.#options.jobStore?.get(probeReqId) : undefined;
				const resultAlreadyPersisted = Boolean(
					committedJob &&
						committedJob.business_committed_at > 0 &&
						(committedJob.status === "completed" || committedJob.status === "failed"),
				);
				const pendingReplay = committedJob?.status === "queued" || committedJob?.status === "dispatched";
				if (!probeResult.ok) {
					sysErr += 1;
					errorCount += 1;
					const safeErr = stripAnsiAndUnsafeControls(probeResult.error).slice(0, 2048);
					if (!resultAlreadyPersisted && !pendingReplay) {
						this.#upsertAgentAutoResult({
							campaignId: campaign.id,
							dispatchId: dispatchRow.id,
							systemId: system.id,
							checklistItemId: entry.item.id,
							verdict: "error",
							evidenceText: safeErr,
						});
					}
					itemOutcomes.push({
						checklistItemId: entry.item.id,
						title: entry.item.title,
						probeKey: entry.probeKey,
						probeParams: entry.probeParams,
						verdict: "error",
						summary: safeErr,
					});
					continue;
				}

				const rawText = stripAnsiAndUnsafeControls(probeResult.data.toString("utf8"));
				const evaluation = evaluateAgentProbeCompliance({
					probeKey: entry.probeKey,
					params: entry.probeParams,
					rawOutput: rawText,
					affectedProducts,
					requirement: entry.item.requirement,
				});
				if (evaluation.verdict === "hit") {
					sysHit += 1;
					nonCompliantCount += 1;
					hitSummaries.push(`${entry.item.title}: ${evaluation.summary.slice(0, 140)}`);
					for (const mc of evaluation.matchedComponents) {
						if (hitComponents.length < 32) hitComponents.push(mc);
					}
				} else if (evaluation.verdict === "clear") {
					sysClear += 1;
					compliantCount += 1;
				} else {
					sysNa += 1;
					unassessedCount += 1;
				}
				if (!resultAlreadyPersisted) {
					this.#upsertAgentAutoResult({
						campaignId: campaign.id,
						dispatchId: dispatchRow.id,
						systemId: system.id,
						checklistItemId: entry.item.id,
						verdict: evaluation.verdict,
						evidenceText: evaluation.summary.slice(0, 64 * 1024),
					});
				}
				itemOutcomes.push({
					checklistItemId: entry.item.id,
					title: entry.item.title,
					probeKey: entry.probeKey,
					probeParams: entry.probeParams,
					verdict: evaluation.verdict,
					summary: evaluation.summary,
				});
			}

			const hasPendingReplay = Boolean(this.#options.jobStore?.hasPendingForDispatch(dispatchRow.id));
			this.#inspection.dispatches.update(dispatchRow.id, {
				agent_job_status: hasPendingReplay ? "queued" : sysErr > 0 ? "failed" : "done",
			});
			// Promote live probe hits into impact_matches so newly found Fat JAR / config / port risks appear immediately in Step 3
			if (sysHit > 0) {
				const existingMatch = allMatches(this.#inspection, campaign.id).find((m) => m.system_id === system.id);
				const liveReason = `终端实时核查命中 ${sysHit} 项：${hitSummaries.slice(0, 3).join("；")}`.slice(0, 1024);
				const compJson = JSON.stringify(hitComponents);
				if (!existingMatch) {
					this.#inspection.impactMatches.create({
						id: randomUUID(),
						campaign_id: campaign.id,
						system_id: system.id,
						match_mode: "deterministic_sbom",
						confidence: 0.98,
						matched_components: compJson,
						reason: liveReason,
						operator_decision: "pending",
						updated_at: Date.now(),
					});
				} else if (existingMatch.operator_decision === "pending") {
					this.#inspection.impactMatches.update(existingMatch.id, {
						confidence: Math.max(existingMatch.confidence, 0.98),
						...(hitComponents.length > 0 ? { matched_components: compJson } : {}),
						reason: liveReason,
						updated_at: Date.now(),
					});
				}
			}
			details.push({
				systemId: system.id,
				systemName: system.name,
				agentId: onlineAgent,
				online: true,
				sbomRefreshed,
				sbomCount,
				nonCompliantCount: sysHit,
				compliantCount: sysClear,
				unassessedCount: sysNa,
				errorCount: sysErr,
				items: itemOutcomes,
			});
		}

		// Refresh SBOM impact matches if live inventory changed (preserves human decisions)
		if (anySbomRefreshed && affectedProducts.length > 0) {
			input.assertCanStart?.();
			try {
				await matchCampaign({
					campaignId: campaign.id,
					products: affectedProducts,
					scopeDescription: campaign.scope_summary,
					inventory: this.#inventory,
					inspection: this.#inspection,
					allowedSystemIds: allowed,
					...(input.assertCanMatchSystem ? { authorizeSystem: input.assertCanMatchSystem } : {}),
				});
			} catch {
				// Best-effort refresh
			}
			input.assertCanStart?.();
			for (const detail of details) input.assertCanMatchSystem?.(detail.systemId);
		}

		return {
			campaignId: campaign.id,
			campaignTitle: campaign.title,
			inspectedSystems: details.length,
			onlineAgents,
			offlineSystems,
			totalChecks,
			nonCompliantCount,
			compliantCount,
			unassessedCount,
			errorCount,
			details,
		};
	}
	async createAndSend(input: {
		campaignId: string;
		systemId: string;
		requestedBy?: string;
		ownerId?: string;
		agentId?: string;
		canUseAgent?: (agentId: string) => boolean;
		assertCanContinue?: (agentId: string | null) => void;
	}): Promise<{
		dispatch: CampaignDispatch;
		fillToken: string;
		queued: boolean;
		fillUrl: string;
	}> {
		const campaign = this.#inspection.campaigns.get(input.campaignId);
		const system = this.#inventory.getSystem(input.systemId);
		if (!campaign || !system || campaign.deadline_at === null || campaign.deadline_at <= Date.now())
			throw new Error("Campaign or deadline unavailable");
		if (
			!allMatches(this.#inspection, campaign.id).some(
				(match) => match.system_id === system.id && match.operator_decision === "confirmed_in",
			)
		)
			throw new Error("System is not confirmed for this campaign");
		const priorDispatch = allDispatches(this.#inspection, campaign.id).find((row) => row.system_id === system.id);
		if (priorDispatch && priorDispatch.dispatch_channel !== "agent_only") throw new Error("System already dispatched");
		const owners = this.#inventory.listOwners(system.id, { limit: 500 });
		const owner = input.ownerId
			? owners.find((row) => row.id === input.ownerId)
			: (owners.find((row) => row.role === "primary") ?? owners[0]);
		if (!owner) throw new Error("System owner unavailable");
		const assets = this.#inventory.listAssets(system.id, { limit: 500 });
		if (input.agentId && !assets.some((asset) => asset.agentId === input.agentId))
			throw new Error("Agent is not bound to system");
		if (input.agentId && !this.#options.agent?.online(input.agentId))
			throw new Error("Agent is offline; no read-only probe was queued");
		const selectedAgent =
			input.agentId ??
			assets.find(
				(asset) =>
					asset.agentId &&
					this.#options.agent?.online(asset.agentId) &&
					(!input.canUseAgent || input.canUseAgent(asset.agentId)),
			)?.agentId ??
			null;
		input.assertCanContinue?.(selectedAgent);
		const fillToken = randomBytes(32).toString("base64url");
		const fillUrl = `${this.#baseUrl()}/fill/${fillToken}`;
		const now = Date.now();
		let dispatch = priorDispatch
			? (this.#inspection.dispatches.update(priorDispatch.id, {
					owner_id: owner.id,
					agent_id: selectedAgent,
					fill_token_hash: hashFillToken(fillToken),
					dispatch_channel: selectedAgent ? "im_and_agent" : "im_only",
					im_status: "pending",
					im_error: null,
					agent_job_status: selectedAgent ? "queued" : "none",
					fill_status: "pending",
					deadline_at: campaign.deadline_at,
				}) as CampaignDispatch)
			: this.#inspection.dispatches.create({
					id: randomUUID(),
					campaign_id: campaign.id,
					system_id: system.id,
					owner_id: owner.id,
					agent_id: selectedAgent,
					fill_token_hash: hashFillToken(fillToken),
					dispatch_channel: selectedAgent ? "im_and_agent" : "im_only",
					im_status: "pending",
					im_error: null,
					agent_job_status: selectedAgent ? "queued" : "none",
					fill_status: "pending",
					sent_at: null,
					submitted_at: null,
					deadline_at: campaign.deadline_at,
				});
		const assertCanContinue = (): void => {
			try {
				input.assertCanContinue?.(selectedAgent);
			} catch (error) {
				// The IM call may already have sent a link. Keep a cancellation record,
				// but make its fill token unusable and never enqueue a later Agent job.
				this.#inspection.dispatches.update(dispatch.id, {
					fill_status: "cancelled_revoked",
					agent_job_status: "cancelled_revoked",
					im_status: "cancelled_revoked",
					im_error: "Dispatch authorization revoked before completion",
				});
				throw error;
			}
		};
		const highlights = allMatches(this.#inspection, campaign.id)
			.filter((match) => match.system_id === system.id)
			.map((match) => match.reason)
			.slice(0, 3);
		const message = {
			title: `排查派单：${campaign.title}`,
			markdown: `**${system.name}**\n\n${campaign.scope_summary}\n\n${highlights.join("\n")}\n\n截止：${new Date(campaign.deadline_at).toISOString()}\n\n填报：${fillUrl}`,
			actionUrl: fillUrl,
		};
		let outcome: ImOutcome;
		try {
			outcome = this.#options.notify
				? await this.#options.notify(message, recipient(owner), assertCanContinue)
				: await sendImNotification(this.#options.dataDir, message, recipient(owner), assertCanContinue);
		} catch {
			outcome = { deliveries: [], queued: true, error: "IM gateway unavailable" };
		}
		assertCanContinue();
		dispatch = this.#inspection.dispatches.update(dispatch.id, {
			im_status: outcome.error && !outcome.queued ? "failed" : outcome.queued ? "skipped_offline" : "sent",
			im_error: outcome.error ?? null,
			sent_at: now,
		}) as CampaignDispatch;
		if (selectedAgent && this.#options.agent?.online(selectedAgent)) {
			const probeItems = allChecklist(this.#inspection, campaign.id).flatMap((item) => {
				const params = approvedProbeParams(item);
				return params && item.probe_key ? [{ item, probeKey: item.probe_key as ProbeKey, params }] : [];
			});
			const affectedProducts = this.#noticeAffectedProducts(campaign);
			this.#inspection.dispatches.update(dispatch.id, { agent_job_status: "running" });
			let failed = false;
			for (const { item, probeKey, params } of probeItems) {
				assertCanContinue();
				let result: AgentRequestResult;
				if (this.#options.jobStore && !input.requestedBy)
					throw new Error("Durable dispatch probe requires a recorded requester");
				const probeReqId = this.#options.jobStore ? randomUUID() : null;
				try {
					const recheckTimeoutMs =
						probeKey === "file_indicator_check" ||
						probeKey === "config_audit" ||
						probeKey === "software_inventory_search"
							? 90_000
							: 30_000;
					result = probeReqId
						? await this.#options.agent.executeReadOnly(selectedAgent, probeKey, params, recheckTimeoutMs, {
								reqId: probeReqId,
								campaignId: campaign.id,
								systemId: system.id,
								dispatchId: dispatch.id,
								checklistItemId: item.id,
								requestedBy: input.requestedBy ?? "",
								durable: true,
							})
						: await this.#options.agent.executeReadOnly(selectedAgent, probeKey, params, recheckTimeoutMs);
				} catch {
					result = { ok: false, error: "Agent probe unavailable" };
				}
				assertCanContinue();
				const committedJob = probeReqId ? this.#options.jobStore?.get(probeReqId) : undefined;
				if (
					committedJob?.business_committed_at &&
					(committedJob.status === "completed" || committedJob.status === "failed")
				) {
					if (committedJob.status === "failed") failed = true;
					continue;
				}
				if (committedJob && (committedJob.status === "queued" || committedJob.status === "dispatched")) {
					// No business result exists yet. The same reqId remains replayable.
					continue;
				}
				if (!result.ok) {
					failed = true;
					this.#upsertAgentAutoResult({
						campaignId: campaign.id,
						dispatchId: dispatch.id,
						systemId: system.id,
						checklistItemId: item.id,
						verdict: "error",
						evidenceText: stripAnsiAndUnsafeControls(result.error).slice(0, 2048),
					});
					continue;
				}
				const rawText = stripAnsiAndUnsafeControls(result.data.toString("utf8"));
				const evaluation = evaluateAgentProbeCompliance({
					probeKey,
					params,
					rawOutput: rawText,
					affectedProducts,
					requirement: item.requirement,
				});
				this.#upsertAgentAutoResult({
					campaignId: campaign.id,
					dispatchId: dispatch.id,
					systemId: system.id,
					checklistItemId: item.id,
					verdict: evaluation.verdict,
					evidenceText: evaluation.summary.slice(0, 64 * 1024),
				});
			}
			this.#inspection.dispatches.update(dispatch.id, {
				agent_job_status: this.#options.jobStore?.hasPendingForDispatch(dispatch.id)
					? "queued"
					: failed
						? "failed"
						: "done",
			});
		}
		return {
			dispatch: this.#inspection.dispatches.get(dispatch.id) ?? dispatch,
			fillToken,
			queued: outcome.queued || !!outcome.error,
			fillUrl,
		};
	}
	/**
	 * Idempotently commit a durable job result returned after an Agent reconnects (zero-error sync).
	 * Handles both SBOM refreshes and read-only probe evaluations identically to live execution.
	 */
	async applyDurableJobResult(
		job: AgentJob,
		result: AgentRequestResult & { sha256: string },
		guard: {
			assertAuthorized?: () => void;
			commitInventoryStage?: () => void;
			onInventoryCommitted?: () => void;
		} = {},
	): Promise<void> {
		guard.assertAuthorized?.();
		if (job.job_type === "sbom_collect") {
			if (!job.system_id) throw new Error("Durable SBOM job has no bound business system");
			if (!result.ok) return;
			const scopes = storedSbomScopes(job.payload_json);
			const remainingSources = this.#remainingSbomSources(job, scopes);
			if (remainingSources.size === 0) return;
			guard.assertAuthorized?.();
			ingestAgentSbomPayload({
				inventory: this.#inventory,
				systemId: job.system_id,
				agentId: job.agent_id,
				scopes,
				data: result.data,
				allowedSources: remainingSources,
				beforeInventoryCommit: () => {
					guard.assertAuthorized?.();
					guard.commitInventoryStage?.();
				},
			});
			guard.onInventoryCommitted?.();
			guard.assertAuthorized?.();
			if (job.campaign_id) {
				const campaign = this.#inspection.campaigns.get(job.campaign_id);
				const affectedProducts = campaign ? this.#noticeAffectedProducts(campaign) : [];
				if (campaign && affectedProducts.length > 0) {
					const superseded = new Error("Newer SBOM committed while older matching was pending");
					try {
						guard.assertAuthorized?.();
						await matchCampaign({
							campaignId: campaign.id,
							products: affectedProducts,
							scopeDescription: campaign.scope_summary,
							inventory: this.#inventory,
							inspection: this.#inspection,
							allowedSystemIds: new Set([job.system_id]),
							...(this.#options.semanticMatcher ? { semantic: this.#options.semanticMatcher } : {}),
							authorizeSystem: () => {
								guard.assertAuthorized?.();
								const latest = this.#remainingSbomSources(job, scopes);
								if (
									latest.size !== remainingSources.size ||
									[...remainingSources].some((source) => !latest.has(source))
								)
									throw superseded;
							},
						});
						guard.assertAuthorized?.();
					} catch (error) {
						if (error !== superseded) throw error;
					}
				}
			}
		} else if (job.job_type === "readonly_probe") {
			guard.assertAuthorized?.();
			if (!job.campaign_id && !job.system_id && !job.dispatch_id && !job.checklist_item_id) return;
			if (!job.campaign_id || !job.system_id || !job.dispatch_id || !job.checklist_item_id)
				throw new Error("Durable probe job is missing its business result binding");
			const campaign = this.#inspection.campaigns.get(job.campaign_id);
			const item = this.#inspection.checklistItems.get(job.checklist_item_id);
			if (!campaign || !item) throw new Error("Durable probe target disappeared before result commit");
			const newer = this.#db
				.prepare(
					"SELECT agent_job_created_at AS createdAt, agent_job_req_id AS reqId FROM inspection_results WHERE campaign_id = ? AND system_id = ? AND checklist_item_id = ? AND source_type = 'agent_auto' ORDER BY updated_at DESC LIMIT 1",
				)
				.get(campaign.id, job.system_id, item.id) as { createdAt: number; reqId: string | null } | undefined;
			if (
				newer &&
				(newer.createdAt > job.created_at || (newer.createdAt === job.created_at && (newer.reqId ?? "") > job.id))
			)
				return;
			const provenance = ` [reqId=${job.id}; sha256=${result.sha256 || "none"}]`;
			if (!result.ok) {
				const safeErr = stripAnsiAndUnsafeControls(result.error).slice(0, 2048);
				this.#upsertAgentAutoResult({
					campaignId: campaign.id,
					dispatchId: job.dispatch_id,
					systemId: job.system_id,
					checklistItemId: item.id,
					verdict: "error",
					evidenceText: `${safeErr}${provenance}`,
					job,
				});
			} else {
				let probeKey = (item.probe_key ?? "software_inventory_search") as ProbeKey;
				let probeParams: ProbeParams = approvedProbeParams(item) ?? {};
				try {
					const parsed = JSON.parse(job.payload_json) as { probeKey?: unknown; params?: unknown };
					if (typeof parsed.probeKey === "string") probeKey = parsed.probeKey as ProbeKey;
					if (parsed.params && typeof parsed.params === "object" && !Array.isArray(parsed.params)) {
						probeParams = parsed.params as ProbeParams;
					}
				} catch {
					/* fall back to item spec */
				}
				const rawText = stripAnsiAndUnsafeControls(result.data.toString("utf8"));
				const affectedProducts = this.#noticeAffectedProducts(campaign);
				const evaluation = evaluateAgentProbeCompliance({
					probeKey,
					params: probeParams,
					rawOutput: rawText,
					affectedProducts,
					requirement: item.requirement,
				});
				this.#upsertAgentAutoResult({
					campaignId: campaign.id,
					dispatchId: job.dispatch_id,
					systemId: job.system_id,
					checklistItemId: item.id,
					verdict: evaluation.verdict,
					evidenceText: `${evaluation.summary.slice(0, 64 * 1024 - provenance.length)}${provenance}`,
					job,
				});
				if (evaluation.verdict === "hit") {
					const existingMatch = allMatches(this.#inspection, campaign.id).find((m) => m.system_id === job.system_id);
					const liveReason = `终端断联续传核查命中：${item.title}: ${evaluation.summary.slice(0, 200)}`.slice(0, 1024);
					const compJson = JSON.stringify(evaluation.matchedComponents.slice(0, 32));
					if (!existingMatch) {
						this.#inspection.impactMatches.create({
							id: randomUUID(),
							campaign_id: campaign.id,
							system_id: job.system_id,
							match_mode: "deterministic_sbom",
							confidence: 0.98,
							matched_components: compJson,
							reason: liveReason,
							operator_decision: "pending",
							updated_at: Date.now(),
						});
					} else if (existingMatch.operator_decision === "pending") {
						this.#inspection.impactMatches.update(existingMatch.id, {
							confidence: Math.max(existingMatch.confidence, 0.98),
							...(evaluation.matchedComponents.length > 0 ? { matched_components: compJson } : {}),
							reason: liveReason,
							updated_at: Date.now(),
						});
					}
				}
			}
		}
		guard.assertAuthorized?.();
		if (job.dispatch_id && this.#options.jobStore) {
			const stillPending = this.#options.jobStore.hasPendingForDispatch(job.dispatch_id);
			if (!stillPending) {
				const dispatchJobs = this.#options.jobStore
					.list({ agentId: job.agent_id, limit: 200 })
					.filter((entry) => entry.dispatch_id === job.dispatch_id);
				const anyFailed = dispatchJobs.some((entry) => entry.status === "failed");
				this.#inspection.dispatches.update(job.dispatch_id, {
					agent_job_status: anyFailed ? "failed" : "done",
				});
			}
		}
	}
}
