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
import type { AgentRequestResult, ProbeKey } from "../endpoint/agent-gateway.js";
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
import { type AffectedProduct, ingestAgentSbom, matchCampaign } from "./sbom-matcher.js";

type Inspection = ReturnType<typeof createInspectionStore>;
type Inventory = ReturnType<typeof createInventoryStore>;
const tokenPattern = /^[A-Za-z0-9_-]{43}$/;
const evidenceIdPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const mediaTypes = new Set(["image/png", "image/jpeg", "text/plain", "application/pdf"]);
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
	): Promise<AgentRequestResult>;
	collectSbom(
		agentId: string,
		scopes: Array<(typeof ALL_SBOM_SCOPES)[number]>,
		timeoutMs?: number,
	): Promise<AgentRequestResult>;
}
export interface DispatchOptions {
	db: DatabaseSync;
	inspection: Inspection;
	inventory: Inventory;
	dataDir: string;
	fillBaseUrl: string | (() => string);
	agent?: DispatchAgentPort;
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
	probeKey: ProbeKey;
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
	#upsertAgentAutoResult(input: {
		campaignId: string;
		dispatchId: string;
		systemId: string;
		checklistItemId: string;
		verdict: "hit" | "clear" | "na" | "error";
		evidenceText: string;
	}): InspectionResult {
		const now = Date.now();
		const existingRow = this.#db
			.prepare(
				"SELECT id FROM inspection_results WHERE campaign_id = ? AND system_id = ? AND checklist_item_id = ? AND source_type = 'agent_auto' ORDER BY updated_at DESC LIMIT 1",
			)
			.get(input.campaignId, input.systemId, input.checklistItemId) as { id: string } | undefined;
		const existing = existingRow ? this.#inspection.results.get(existingRow.id) : undefined;
		if (existing) {
			return (
				this.#inspection.results.update(existing.id, {
					dispatch_id: input.dispatchId,
					verdict: input.verdict,
					evidence_text: input.evidenceText,
					ai_triage_flag: "pending",
					ai_triage_reason: "",
					ai_triage_confidence: 0,
					updated_at: now,
				}) ?? existing
			);
		}
		return this.#inspection.results.create({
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
	async autoInspectCampaign(input: {
		campaignId: string;
		systemIds?: string[];
		allowedSystemIds?: ReadonlySet<string> | null;
		canUseAgent?: (agentId: string) => boolean;
		assertCanStart?: () => void;
		assertCanContinue?: (systemId: string, agentId: string) => void;
		assertCanMatchSystem?: (systemId: string) => void;
		refreshInventory?: boolean;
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
				details.push({
					systemId: system.id,
					systemName: system.name,
					agentId: boundAgent,
					online: false,
					sbomRefreshed: false,
					sbomCount: 0,
					nonCompliantCount: 0,
					compliantCount: 0,
					unassessedCount: 0,
					errorCount: 0,
					items: [],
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
					});
					sbomRefreshed = true;
					sbomCount = collected.length;
					anySbomRefreshed = true;
				} catch {
					// Non-fatal: continue executing declarative probes even if bulk SBOM refresh timed out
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

			for (const entry of executableItems) {
				assertAuthorized();
				totalChecks += 1;
				let probeResult: AgentRequestResult;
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
					);
				} catch {
					probeResult = { ok: false, error: "Agent probe unavailable" };
				}
				assertAuthorized();
				if (!probeResult.ok) {
					sysErr += 1;
					errorCount += 1;
					const safeErr = stripAnsiAndUnsafeControls(probeResult.error).slice(0, 2048);
					this.#upsertAgentAutoResult({
						campaignId: campaign.id,
						dispatchId: dispatchRow.id,
						systemId: system.id,
						checklistItemId: entry.item.id,
						verdict: "error",
						evidenceText: safeErr,
					});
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
				this.#upsertAgentAutoResult({
					campaignId: campaign.id,
					dispatchId: dispatchRow.id,
					systemId: system.id,
					checklistItemId: entry.item.id,
					verdict: evaluation.verdict,
					evidenceText: evaluation.summary.slice(0, 64 * 1024),
				});
				itemOutcomes.push({
					checklistItemId: entry.item.id,
					title: entry.item.title,
					probeKey: entry.probeKey,
					probeParams: entry.probeParams,
					verdict: evaluation.verdict,
					summary: evaluation.summary,
				});
			}

			this.#inspection.dispatches.update(dispatchRow.id, {
				agent_job_status: sysErr > 0 ? "failed" : "done",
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
				try {
					const recheckTimeoutMs =
						probeKey === "file_indicator_check" ||
						probeKey === "config_audit" ||
						probeKey === "software_inventory_search"
							? 90_000
							: 30_000;
					result = await this.#options.agent.executeReadOnly(selectedAgent, probeKey, params, recheckTimeoutMs);
				} catch {
					result = { ok: false, error: "Agent probe unavailable" };
				}
				assertCanContinue();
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
			this.#inspection.dispatches.update(dispatch.id, { agent_job_status: failed ? "failed" : "done" });
		}
		return {
			dispatch: this.#inspection.dispatches.get(dispatch.id) ?? dispatch,
			fillToken,
			queued: outcome.queued || !!outcome.error,
			fillUrl,
		};
	}
}
