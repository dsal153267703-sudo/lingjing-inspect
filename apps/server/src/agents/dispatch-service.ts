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
import type { AgentRequestResult } from "../endpoint/agent-gateway.js";
import { type ImOutcome, sendImNotification } from "../im/notify-app.js";
import { type ImRecipient, privateEndpointUrl } from "../im/notify-webhook.js";
import {
	type CampaignDispatch,
	type ChecklistItem,
	type createInspectionStore,
	hashFillToken,
} from "../inspection-store.js";
import type { createInventoryStore, SystemOwner } from "../inventory-store.js";

type Inspection = ReturnType<typeof createInspectionStore>;
type Inventory = ReturnType<typeof createInventoryStore>;
type ProbeKey = "process_cmdlines" | "service_version" | "config_grep" | "port_listen_check";
type Scope = "os_pkg" | "java_jar" | "python_pip" | "node_npm" | "ports_procs";
const tokenPattern = /^[A-Za-z0-9_-]{43}$/;
const evidenceIdPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const mediaTypes = new Set(["image/png", "image/jpeg", "text/plain", "application/pdf"]);
const probeKeys = new Set<ProbeKey>(["process_cmdlines", "service_version", "config_grep", "port_listen_check"]);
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
	collectSbom(agentId: string, scopes: Scope[], timeoutMs?: number): Promise<AgentRequestResult>;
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

function allChecklist(inspection: Inspection, campaignId: string): ChecklistItem[] {
	const items: ChecklistItem[] = [];
	for (let offset = 0; ; offset += 200) {
		const batch = inspection.listChecklistItems(campaignId, { limit: 200, offset });
		items.push(...batch);
		if (batch.length < 200) return items;
	}
}
function allMatches(inspection: Inspection, campaignId: string): ReturnType<Inspection["listImpactMatches"]> {
	const matches: ReturnType<Inspection["listImpactMatches"]> = [];
	for (let offset = 0; ; offset += 200) {
		const batch = inspection.listImpactMatches(campaignId, { limit: 200, offset });
		matches.push(...batch);
		if (batch.length < 200) return matches;
	}
}
function allDispatches(inspection: Inspection, campaignId: string): CampaignDispatch[] {
	const rows: CampaignDispatch[] = [];
	for (let offset = 0; ; offset += 200) {
		const batch = inspection.listDispatches(campaignId, { limit: 200, offset });
		rows.push(...batch);
		if (batch.length < 200) return rows;
	}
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
	if (!item.probe_key || !probeKeys.has(item.probe_key as ProbeKey)) return null;
	let parsed: unknown;
	try {
		parsed = JSON.parse(item.probe_params_json);
	} catch {
		return null;
	}
	if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || Object.keys(parsed).length > 32) return null;
	const params = parsed as Record<string, unknown>;
	if (
		Object.entries(params).some(
			([key, value]) =>
				!/^[A-Za-z0-9_.:-]{1,160}$/.test(key) ||
				!(
					value === null ||
					typeof value === "boolean" ||
					(typeof value === "number" && Number.isSafeInteger(value)) ||
					(typeof value === "string" && value.length <= 2048)
				),
		)
	)
		return null;
	const names = Object.keys(params);
	if (item.probe_key === "process_cmdlines" && names.length !== 0) return null;
	if (
		item.probe_key === "service_version" &&
		(names.length !== 1 || !["os", "nginx", "openssh", "apache2"].includes(String(params.service)))
	)
		return null;
	if (
		item.probe_key === "config_grep" &&
		(names.length !== 2 ||
			!["os-release", "proc-version", "os-version"].includes(String(params.config)) ||
			typeof params.pattern !== "string" ||
			params.pattern.length < 1 ||
			params.pattern.length > 128)
	)
		return null;
	if (
		item.probe_key === "port_listen_check" &&
		(names.length > 1 ||
			(names.length === 1 &&
				(names[0] !== "port" || typeof params.port !== "number" || params.port < 1 || params.port > 65535)))
	)
		return null;
	return params as Record<string, string | number | boolean | null>;
}
function contentType(bytes: Buffer, mediaType: string): boolean {
	if (mediaType === "image/png") return bytes.subarray(0, 8).equals(Buffer.from("89504e470d0a1a0a", "hex"));
	if (mediaType === "image/jpeg") return bytes.subarray(0, 3).equals(Buffer.from("ffd8ff", "hex"));
	if (mediaType === "application/pdf") return bytes.subarray(0, 5).toString("ascii") === "%PDF-";
	return mediaType === "text/plain" && !bytes.includes(0);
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
	async createAndSend(input: { campaignId: string; systemId: string; ownerId?: string; agentId?: string }): Promise<{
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
		if (allDispatches(this.#inspection, campaign.id).some((row) => row.system_id === system.id))
			throw new Error("System already dispatched");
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
			assets.find((asset) => asset.agentId && this.#options.agent?.online(asset.agentId))?.agentId ??
			null;
		const fillToken = randomBytes(32).toString("base64url");
		const fillUrl = `${this.#baseUrl()}/fill/${fillToken}`;
		const now = Date.now();
		let dispatch = this.#inspection.dispatches.create({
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
				? await this.#options.notify(message, recipient(owner))
				: await sendImNotification(this.#options.dataDir, message, recipient(owner));
		} catch {
			outcome = { deliveries: [], queued: true, error: "IM gateway unavailable" };
		}
		dispatch = this.#inspection.dispatches.update(dispatch.id, {
			im_status: outcome.error && !outcome.queued ? "failed" : outcome.queued ? "skipped_offline" : "sent",
			im_error: outcome.error ?? null,
			sent_at: now,
		}) as CampaignDispatch;
		if (selectedAgent && this.#options.agent?.online(selectedAgent)) {
			const items = allChecklist(this.#inspection, campaign.id).filter((item) => approvedProbeParams(item));
			this.#inspection.dispatches.update(dispatch.id, { agent_job_status: "running" });
			let failed = false;
			for (const item of items) {
				const params = approvedProbeParams(item);
				if (!params || !item.probe_key) continue;
				let result: AgentRequestResult;
				try {
					result = await this.#options.agent.executeReadOnly(selectedAgent, item.probe_key as ProbeKey, params, 30_000);
				} catch {
					result = { ok: false, error: "Agent probe unavailable" };
				}
				if (!result.ok) failed = true;
				this.#inspection.results.create({
					id: randomUUID(),
					campaign_id: campaign.id,
					dispatch_id: dispatch.id,
					system_id: system.id,
					checklist_item_id: item.id,
					source_type: "agent_auto",
					verdict: result.ok ? "na" : "error",
					evidence_text: result.ok
						? `UNASSESSED_COLLECTED:${result.data.toString("utf8").slice(0, 64 * 1024)}`
						: result.error,
					evidence_files: "[]",
					ai_triage_flag: "pending",
					ai_triage_reason: "",
					ai_triage_confidence: 0,
					human_verdict: null,
					human_reviewer: null,
					created_at: Date.now(),
					updated_at: Date.now(),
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
