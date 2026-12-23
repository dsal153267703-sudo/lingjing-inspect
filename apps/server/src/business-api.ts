/** Independent inspection HTTP API: one SQLite database, no legacy project or executor routes. */
import { createHash, randomUUID } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { DatabaseSync } from "node:sqlite";
import { z } from "zod";
import type { AuditSeverity, createAgentStore } from "./agent-store.js";
import { DispatchService } from "./agents/dispatch-service.js";
import { computeRemediationProgress } from "./agents/export-shared.js";
import { collectInventoryAssetIssues, exportInventoryAssetDetails } from "./agents/inventory-exporter.js";
import {
	type CreateNoticeOutcome,
	createNotice,
	parseNoticeAffectedProducts,
	resumeNoticeExtraction,
	storedNoticeSchema,
	syncRulesFromAllNotices,
} from "./agents/notice-extractor.js";
import { ALLOWED_PROBE_KEYS, validateProbeSpec } from "./agents/probe-compiler.js";
import { RemediationService } from "./agents/remediation-cron.js";
import {
	archiveInspectionSummary,
	exportInspectionLedger,
	exportReportAsDocx,
	exportReportAsXlsx,
	renderSafeMarkdown,
} from "./agents/report-exporter.js";
import { importRuleBundle } from "./agents/rules-bundle.js";
import {
	type AffectedProduct,
	componentMatchConfidence,
	createLlmSemanticMatcher,
	importSbomDocument,
	matchCampaign,
	type SemanticMatcher,
} from "./agents/sbom-matcher.js";
import {
	buildSbomImportTemplate,
	importSbomSpreadsheetRows,
	isLegacyXlsMagic,
	isZipMagic,
	parseSbomSpreadsheet,
} from "./agents/sbom-spreadsheet.js";
import { finalizeTriage, triageCampaign } from "./agents/triage-engine.js";
import {
	type AuthPrincipal,
	getAdminUsernames,
	grantSystemAccessToUser,
	hasAnyPermission,
	pruneDeletedComponentFromUsers,
	readStoredAuth,
	readUserDirectory,
	toUserView,
	type UserPermission,
	updateSystemAssignments,
} from "./auth.js";
import { type AgentGateway, type AgentRequestResult, DEFAULT_SBOM_REQUEST_MS } from "./endpoint/agent-gateway.js";
import {
	type AgentJob,
	type AgentJobStore,
	createAgentJobStore,
	MAX_QUARANTINE_RESULT_BYTES,
	toAgentJobView,
} from "./endpoint/agent-job-store.js";
import { ALL_SBOM_SCOPES, probeKeySchema, safeIdSchema, sbomScopesSchema } from "./endpoint/agent-protocol.js";
import { deriveAgentOfflineReason, redactAuditDetailJson } from "./endpoint/audit-service.js";
import { sendImNotification } from "./im/notify-app.js";
import type { ImRecipient } from "./im/notify-webhook.js";
import {
	type CampaignDispatch,
	createInspectionStore,
	type ImpactMatch,
	type InspectionCampaign,
	type InspectionNotice,
} from "./inspection-store.js";
import { type BusinessSystem, createInventoryStore, type SbomComponent } from "./inventory-store.js";
import { collectAllPages } from "./lib/pagination.js";
import {
	createLlmCheckpointStore,
	LlmCheckpointBusyError,
	LlmCheckpointLeaseLostError,
	type LlmTaskCheckpoint,
	parseCheckpointPayload,
	toCheckpointView,
} from "./llm/checkpoint-store.js";
import { isLlmTransientDisconnectError, LlmClient, type StructuredLlm, testModelConnection } from "./llm/llm-client.js";
import {
	loadModelLibrary,
	type ModelEntry,
	modelLibraryView,
	resolveIncomingModelEntry,
	resolveIncomingModelLibrary,
	saveModelLibrary,
} from "./llm/model-library.js";
import { createReportStore } from "./report-store.js";

const key = safeIdSchema;
const short = z.string().trim().min(1).max(256);
const note = z.string().max(8192);
const pageSchema = z.object({
	limit: z.coerce.number().int().min(1).max(200).optional(),
	offset: z.coerce.number().int().min(0).optional(),
});
const systemSchema = z.strictObject({
	code: short,
	name: short,
	department: z.string().max(256).optional(),
	criticality: z.enum(["core", "important", "normal"]).optional(),
	env: z.enum(["prod", "staging", "test"]).optional(),
	techStack: z.array(z.string().max(256)).max(200).optional(),
	remark: note.optional(),
});
const ownerSchema = z.strictObject({
	name: short,
	role: z.enum(["owner", "primary", "backup", "sec_liaison"]).optional(),
	imChannel: z.enum(["feishu", "dingtalk", "wecom", "email"]),
	imUserId: short,
	email: z.string().max(256).optional(),
	phone: z.string().max(80).optional(),
});
const assetSchema = z.strictObject({
	agentId: key.nullable().optional(),
	hostIp: z.string().max(80).optional(),
	hostname: z.string().max(256).optional(),
	osType: z.enum(["", "windows", "linux", "kylinos"]).optional(),
	osArch: z.enum(["", "amd64", "arm64"]).optional(),
});
const probeKeyEnum = probeKeySchema;
const ruleSchema = z.strictObject({
	id: key.optional(),
	category: short,
	title: short,
	description: note,
	probeKey: probeKeyEnum.nullable(),
	tags: z.array(z.string().min(1).max(80)).max(32),
});
const checklistSchema = z.strictObject({
	title: short,
	category: short,
	requirement: note,
	fillGuide: note,
	mappedRuleId: key.nullable().optional(),
	probeKey: probeKeyEnum.nullable().optional(),
	probeParams: z
		.record(z.string().max(160), z.union([z.string().max(2048), z.number().int(), z.boolean(), z.null()]))
		.optional(),
	requiredEvidence: z.enum(["text", "screenshot", "command_output", "file"]),
});
const campaignSchema = z.strictObject({
	noticeId: key.nullable().optional(),
	title: short,
	riskType: short,
	scopeSummary: note,
	deadlineAt: z.number().int().positive(),
	checklistItems: z.array(checklistSchema).min(1).max(200).optional(),
	autoInspect: z.boolean().optional(),
	approveFileContentProbe: z.boolean().optional(),
});
const scopes = sbomScopesSchema;
const agentRequestId = z.string().regex(/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i);
const tokenPath = /^\/api\/fill\/([A-Za-z0-9_-]{43})(?:\/(evidence|dispute))?(?:\/([0-9a-f-]{36}))?$/;

export class BusinessHttpError extends Error {
	readonly status: number;
	constructor(status: number, message: string) {
		super(message);
		this.status = status;
	}
}
function send(response: ServerResponse, status: number, value: unknown): void {
	response.writeHead(status, {
		"content-type": "application/json; charset=utf-8",
		"cache-control": "no-store",
		"x-content-type-options": "nosniff",
		"x-frame-options": "DENY",
		"referrer-policy": "no-referrer",
		...(status === 413 ? { connection: "close" } : {}),
	});
	response.end(JSON.stringify(value));
}
async function readBodyBytes(request: IncomingMessage, max: number): Promise<Buffer> {
	const declaredLength = Number(request.headers["content-length"]);
	if (Number.isFinite(declaredLength) && declaredLength > max) {
		throw new BusinessHttpError(413, "Request body too large");
	}
	const chunks: Buffer[] = [];
	let size = 0;
	for await (const part of request) {
		const chunk = Buffer.isBuffer(part) ? part : Buffer.from(part);
		size += chunk.length;
		if (size > max) throw new BusinessHttpError(413, "Request body too large");
		chunks.push(chunk);
	}
	if (!size) throw new BusinessHttpError(400, "Request body required");
	return Buffer.concat(chunks);
}
async function parseJsonBody(request: IncomingMessage, max = 1024 * 1024): Promise<unknown> {
	if (!request.headers["content-type"]?.startsWith("application/json"))
		throw new BusinessHttpError(415, "Expected application/json");
	try {
		return JSON.parse((await readBodyBytes(request, max)).toString("utf8")) as unknown;
	} catch (error) {
		if (error instanceof BusinessHttpError) throw error;
		throw new BusinessHttpError(400, "Invalid JSON body");
	}
}
function page(url: URL): { limit: number; offset: number } {
	const input = pageSchema.parse({
		limit: url.searchParams.get("limit") ?? undefined,
		offset: url.searchParams.get("offset") ?? undefined,
	});
	return { limit: input.limit ?? 50, offset: input.offset ?? 0 };
}
function found<T>(value: T | null | undefined, label: string): T {
	if (value === null || value === undefined) throw new BusinessHttpError(404, `${label} not found`);
	return value;
}
function present<T extends object>(value: T): { [K in keyof T]: Exclude<T[K], undefined> } {
	return Object.fromEntries(Object.entries(value).filter(([, field]) => field !== undefined)) as {
		[K in keyof T]: Exclude<T[K], undefined>;
	};
}
function readMethod(request: IncomingMessage, expected: string): boolean {
	return request.method === expected;
}
function idPath(pathname: string, prefix: string): string | null {
	const match = new RegExp(`^${prefix}/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})$`).exec(pathname);
	return match?.[1] ?? null;
}
function safeDownloadName(filename: string): string {
	return filename.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 180) || "download.bin";
}
function safeUtf8DownloadName(filename: string): string {
	return (
		filename
			.replace(/[\\/:*?"<>|]/g, "_")
			.split("")
			.filter((char) => char.charCodeAt(0) >= 32 && char.charCodeAt(0) !== 127)
			.join("")
			.trim()
			.slice(0, 120) || "download.bin"
	);
}
function binary(response: ServerResponse, data: Buffer, type: string, filename?: string): void {
	response.writeHead(200, {
		"content-type": type,
		"content-length": data.length,
		"cache-control": "no-store",
		"x-content-type-options": "nosniff",
		"x-frame-options": "DENY",
		"referrer-policy": "no-referrer",
		"content-security-policy": "default-src 'none'; sandbox",
		...(filename
			? {
					"content-disposition": `attachment; filename="${safeDownloadName(filename)}"; filename*=UTF-8''${encodeURIComponent(safeUtf8DownloadName(filename))}`,
				}
			: {}),
	});
	response.end(data);
}

export interface BusinessApiOptions {
	db: DatabaseSync;
	dataDir: string;
	refreshPrincipal: (request: IncomingMessage) => AuthPrincipal | null;
	fillBaseUrl: () => string;
	gateway: AgentGateway;
	agentStore: ReturnType<typeof createAgentStore>;
	jobStore?: AgentJobStore;
	semanticMatcher?: SemanticMatcher;
	llm?: StructuredLlm;
	onAssignmentsChanged?: (userIds: readonly string[]) => void;
}

export function createBusinessApi(options: BusinessApiOptions) {
	const inventory = createInventoryStore(options.db);
	const inspection = createInspectionStore(options.db);
	const reports = createReportStore(options.db);
	const llmCheckpoints = createLlmCheckpointStore(options.db);
	const jobStore = options.jobStore ?? createAgentJobStore(options.db);
	const llm = options.llm ?? new LlmClient(options.dataDir);
	const dispatch = new DispatchService({
		db: options.db,
		dataDir: options.dataDir,
		inventory,
		inspection,
		fillBaseUrl: options.fillBaseUrl,
		agent: options.gateway,
		jobStore,
		...(options.semanticMatcher ? { semanticMatcher: options.semanticMatcher } : {}),
	});
	const remediation = new RemediationService(inspection, inventory, {
		db: options.db,
		jobStore,
		gateway: options.gateway,
		notify: async ({ task, kind, recipients, assertCanContinue }) => {
			let queued = false;
			const errors: string[] = [];
			for (const owner of recipients) {
				assertCanContinue?.();
				const recipient: ImRecipient = {
					ownerName: owner.name,
					...(owner.phone ? { mobile: owner.phone } : {}),
					...(owner.imChannel === "feishu" ? { feishuOpenId: owner.imUserId } : {}),
					...(owner.imChannel === "dingtalk" ? { dingtalkUserId: owner.imUserId } : {}),
					...(owner.imChannel === "wecom" ? { wecomUserId: owner.imUserId } : {}),
				};
				const delivery = await sendImNotification(
					options.dataDir,
					{
						title: kind === "overdue" ? "整改逾期催办" : "整改临期提醒",
						markdown: `系统 ${inventory.getSystem(task.system_id)?.name ?? task.system_id}：${task.title}\n截止：${new Date(task.due_at).toISOString()}`,
						urgent: kind === "overdue",
					},
					recipient,
					assertCanContinue,
				);
				queued ||= delivery.queued || !!delivery.error;
				if (delivery.error) errors.push(delivery.error);
			}
			assertCanContinue?.();
			return { queued, errors };
		},
	});
	remediation.start();

	async function handlePublic(request: IncomingMessage, response: ServerResponse, pathname: string): Promise<boolean> {
		const match = tokenPath.exec(pathname);
		if (!match) return false;
		const token = match[1] ?? "";
		try {
			if (readMethod(request, "GET") && !match[2]) {
				send(response, 200, dispatch.getFill(token));
				return true;
			}
			if (readMethod(request, "POST") && !match[2]) {
				const submitted = dispatch.submitFill(token, await parseJsonBody(request));
				send(response, 201, { ...submitted, dispatch: sanitizeDispatch(submitted.dispatch) });
				return true;
			}
			if (readMethod(request, "POST") && match[2] === "evidence" && !match[3]) {
				const type = (request.headers["content-type"] ?? "").split(";")[0]?.trim() ?? "";
				send(response, 201, dispatch.uploadEvidence(token, await readBodyBytes(request, 8 * 1024 * 1024), type));
				return true;
			}
			if (readMethod(request, "GET") && match[2] === "evidence" && match[3]) {
				const evidence = dispatch.readEvidence(token, match[3]);
				binary(response, evidence.bytes, evidence.file.mediaType);
				return true;
			}
			if (readMethod(request, "POST") && match[2] === "dispute" && !match[3]) {
				const input = z
					.strictObject({ reason: z.string().trim().min(1).max(2048) })
					.parse(await parseJsonBody(request));
				send(response, 200, { dispatch: sanitizeDispatch(dispatch.raiseDispute(token, input.reason)) });
				return true;
			}
		} catch (error) {
			if (error instanceof BusinessHttpError || error instanceof z.ZodError) throw error;
			const message = error instanceof Error ? error.message : "Fill request rejected";
			const status = message.includes("expired")
				? 410
				: message.includes("already used")
					? 409
					: message.includes("quota")
						? 413
						: message.includes("Invalid fill token") || message.includes("not found") || message.includes("ENOENT")
							? 404
							: 400;
			throw new BusinessHttpError(status, message);
		}
		return false;
	}

	const REMEDIATION_VIEW_PERMS: readonly UserPermission[] = [
		"remediation:read",
		"remediation:submit",
		"remediation:dispute",
		"remediation:escalate",
		"remediation:retest",
		"remediation:finalize",
		"remediation:resolve",
		"remediation:scan",
		"remediation:manage",
	];
	const INVENTORY_VIEW_PERMS: readonly UserPermission[] = ["inventory:read", "inventory:write", "inventory:delete"];
	const RULES_VIEW_PERMS: readonly UserPermission[] = ["rules:read", "rules:write", "rules:delete"];

	function requirePerm(principal: AuthPrincipal, ...permissions: UserPermission[]): void {
		if (!hasAnyPermission(principal, permissions)) throw new BusinessHttpError(403, "当前账号缺少执行该操作的权限");
	}
	function requireAdminRole(principal: AuthPrincipal): void {
		if (principal.role !== "admin") throw new BusinessHttpError(403, "仅管理员账号可执行该操作");
	}
	function collectAll<T>(read: (offset: number) => T[], size = 200): T[] {
		return collectAllPages(read, size);
	}
	function sanitizeNotice(notice: InspectionNotice): Omit<InspectionNotice, "storage_path"> {
		const { storage_path: _storagePath, ...safe } = notice;
		return safe;
	}
	function sanitizeDispatch(row: CampaignDispatch): Omit<CampaignDispatch, "fill_token_hash"> {
		const { fill_token_hash: _hash, ...safe } = row;
		return safe;
	}
	function parseAffectedProductsForNotice(notice: InspectionNotice | undefined): AffectedProduct[] {
		return parseNoticeAffectedProducts(notice);
	}
	interface AccessContext {
		adminUsernames: Set<string>;
		scope: {
			systemIds: Set<string> | null;
			componentIds: Set<string> | null;
			componentScopedSystemIds: Set<string> | null;
		};
		directCampaignIds: Set<string> | null;
		userComponents: SbomComponent[] | null;
		noticeById: Map<string, InspectionNotice> | null;
		noticeMatchCache: Map<string, boolean>;
	}
	function resolveUserScope(principal: AuthPrincipal): {
		systemIds: Set<string> | null;
		componentIds: Set<string> | null;
		componentScopedSystemIds: Set<string> | null;
	} {
		if (principal.role === "admin") return { systemIds: null, componentIds: null, componentScopedSystemIds: null };
		const systemIds = new Set(principal.assignedSystemIds);
		const componentIds = new Set(principal.assignedComponentIds);
		const componentScopedSystemIds = new Set(principal.componentScopedSystemIds);
		for (const compId of componentIds) {
			const comp = inventory.getComponent(compId);
			if (comp) {
				systemIds.add(comp.systemId);
				componentScopedSystemIds.add(comp.systemId);
			}
		}
		return { systemIds, componentIds, componentScopedSystemIds };
	}
	function buildAccessContext(principal: AuthPrincipal): AccessContext {
		return {
			adminUsernames: getAdminUsernames(options.dataDir),
			scope: resolveUserScope(principal),
			directCampaignIds: null,
			userComponents: null,
			noticeById: null,
			noticeMatchCache: new Map(),
		};
	}
	function isAdminUsername(username: string, ctx?: AccessContext): boolean {
		if (!username) return true;
		const admins = ctx ? ctx.adminUsernames : getAdminUsernames(options.dataDir);
		return admins.has(username);
	}
	function loadDirectCampaignIds(ctx: AccessContext): Set<string> {
		if (ctx.directCampaignIds) return ctx.directCampaignIds;
		const ids = new Set<string>();
		const sysList = ctx.scope.systemIds ? [...ctx.scope.systemIds] : [];
		if (sysList.length === 0) {
			ctx.directCampaignIds = ids;
			return ids;
		}
		const compScoped = ctx.scope.componentScopedSystemIds;
		const allowedComps = ctx.scope.componentIds;
		for (let start = 0; start < sysList.length; start += 400) {
			const chunk = sysList.slice(start, start + 400);
			const placeholders = chunk.map(() => "?").join(",");
			const matchRows = options.db
				.prepare(
					`SELECT campaign_id, system_id, matched_components FROM impact_matches WHERE system_id IN (${placeholders})`,
				)
				.all(...chunk) as Array<{ campaign_id: string; system_id: string; matched_components: string }>;
			for (const row of matchRows) {
				if (compScoped?.has(row.system_id)) {
					try {
						const parsed = JSON.parse(row.matched_components) as unknown;
						if (!Array.isArray(parsed) || parsed.length === 0) continue;
						const hasAssigned = parsed.some(
							(item) =>
								item &&
								typeof item === "object" &&
								"id" in item &&
								typeof item.id === "string" &&
								allowedComps?.has(item.id),
						);
						if (!hasAssigned) continue;
					} catch {
						continue;
					}
				}
				ids.add(row.campaign_id);
			}
			const fullChunk = compScoped ? chunk.filter((sid) => !compScoped.has(sid)) : chunk;
			if (fullChunk.length > 0) {
				const fullPlaceholders = fullChunk.map(() => "?").join(",");
				for (const table of ["campaign_dispatches", "inspection_results", "remediation_tasks"] as const) {
					const rows = options.db
						.prepare(`SELECT DISTINCT campaign_id FROM ${table} WHERE system_id IN (${fullPlaceholders})`)
						.all(...fullChunk) as Array<{ campaign_id: string }>;
					for (const row of rows) ids.add(row.campaign_id);
				}
			}
		}
		ctx.directCampaignIds = ids;
		return ids;
	}
	function loadUserComponents(ctx: AccessContext): SbomComponent[] {
		if (ctx.userComponents) return ctx.userComponents;
		const out: SbomComponent[] = [];
		const sysIds = ctx.scope.systemIds;
		if (!sysIds || sysIds.size === 0) {
			ctx.userComponents = out;
			return out;
		}
		const compScoped = ctx.scope.componentScopedSystemIds;
		const allowedComps = ctx.scope.componentIds;
		for (const sysId of sysIds) {
			const raw = collectAll((offset) => inventory.listComponents(sysId, { limit: 200, offset }));
			if (compScoped?.has(sysId)) {
				for (const comp of raw) {
					if (allowedComps?.has(comp.id)) out.push(comp);
				}
			} else {
				out.push(...raw);
			}
		}
		ctx.userComponents = out;
		return out;
	}
	function noticeMatchesUserScope(noticeId: string, ctx: AccessContext, noticeObj?: InspectionNotice): boolean {
		const cached = ctx.noticeMatchCache.get(noticeId);
		if (cached !== undefined) return cached;
		const userComps = loadUserComponents(ctx);
		if (userComps.length === 0) {
			ctx.noticeMatchCache.set(noticeId, false);
			return false;
		}
		const notice = noticeObj ?? ctx.noticeById?.get(noticeId) ?? inspection.notices.get(noticeId);
		const products = parseAffectedProductsForNotice(notice);
		if (products.length === 0) {
			ctx.noticeMatchCache.set(noticeId, false);
			return false;
		}
		let hit = false;
		for (const comp of userComps) {
			for (const product of products) {
				if (componentMatchConfidence(comp, product) !== null) {
					hit = true;
					break;
				}
			}
			if (hit) break;
		}
		ctx.noticeMatchCache.set(noticeId, hit);
		return hit;
	}
	function sanitizeMatchForPrincipal(
		principal: AuthPrincipal,
		scope: AccessContext["scope"],
		match: ImpactMatch,
	): ImpactMatch | null {
		if (principal.role === "admin") return match;
		if (!scope.systemIds?.has(match.system_id)) return null;
		if (!scope.componentScopedSystemIds?.has(match.system_id)) return match;
		try {
			const parsed = JSON.parse(match.matched_components) as unknown;
			if (!Array.isArray(parsed) || parsed.length === 0) return null;
			const filtered = parsed.filter(
				(item) =>
					item &&
					typeof item === "object" &&
					"id" in item &&
					typeof item.id === "string" &&
					scope.componentIds?.has(item.id),
			);
			if (filtered.length === 0) return null;
			return {
				...match,
				matched_components: JSON.stringify(filtered),
				reason: `SBOM 确定性命中 ${filtered.length} 项（已按分配组件范围过滤）`,
			};
		} catch {
			return null;
		}
	}
	function canDecideEntireMatch(principal: AuthPrincipal, scope: AccessContext["scope"], match: ImpactMatch): boolean {
		if (principal.role === "admin" || !scope.componentScopedSystemIds?.has(match.system_id)) return true;
		try {
			const parsed: unknown = JSON.parse(match.matched_components);
			return (
				Array.isArray(parsed) &&
				parsed.length > 0 &&
				parsed.every(
					(item) =>
						item !== null &&
						typeof item === "object" &&
						"id" in item &&
						typeof item.id === "string" &&
						Boolean(scope.componentIds?.has(item.id)),
				)
			);
		} catch {
			return false;
		}
	}
	function isComponentRestrictedOnSystem(principal: AuthPrincipal, targetSystemId: string): boolean {
		if (principal.role === "admin") return false;
		if (principal.componentScopedSystemIds.includes(targetSystemId)) return true;
		if (principal.assignedComponentIds.length === 0) return false;
		const compIds = new Set(principal.assignedComponentIds);
		const all = collectAll((offset) => inventory.listComponents(targetSystemId, { limit: 200, offset }));
		return all.some((comp) => compIds.has(comp.id));
	}
	function visibleSystem(principal: AuthPrincipal, system: BusinessSystem): BusinessSystem {
		return isComponentRestrictedOnSystem(principal, system.id) ? { ...system, techStack: [], remark: "" } : system;
	}
	function requireSystemAccess(principal: AuthPrincipal, targetSystemId: string): void {
		if (principal.role === "admin") return;
		const scope = resolveUserScope(principal);
		if (!scope.systemIds?.has(targetSystemId)) {
			throw new BusinessHttpError(403, "管理员尚未将该业务系统资产分配给当前账号");
		}
	}
	function requireFullSystemAccess(principal: AuthPrincipal, targetSystemId: string): void {
		requireSystemAccess(principal, targetSystemId);
		if (principal.role !== "admin" && isComponentRestrictedOnSystem(principal, targetSystemId)) {
			throw new BusinessHttpError(403, "仅被分配单个组件权限的账号不可对整个业务系统执行此操作");
		}
	}
	const agentSystemBindings = options.db.prepare(`
		SELECT system_id FROM system_assets WHERE agent_id = ?
		UNION
		SELECT token.default_system_id AS system_id
		FROM check_agents AS agent
		JOIN agent_tokens AS token ON token.id = agent.token_id
		WHERE agent.id = ? AND token.default_system_id IS NOT NULL
	`);
	const tokenAgents = options.db.prepare("SELECT id FROM check_agents WHERE token_id = ?");
	function fullAgentSystemScope(principal: AuthPrincipal): Set<string> {
		const scope = resolveUserScope(principal);
		return new Set([...(scope.systemIds ?? [])].filter((id) => !scope.componentScopedSystemIds?.has(id)));
	}
	function hasCompleteAgentScope(
		principal: AuthPrincipal,
		agentId: string,
		fullSystems = fullAgentSystemScope(principal),
	): boolean {
		if (principal.role === "admin") return true;
		const bindings = agentSystemBindings.all(agentId, agentId) as Array<{ system_id: string }>;
		// One host can serve several business systems. Partial ownership must never
		// reveal the other system's host, audit, secrets, or command channel.
		return bindings.length > 0 && bindings.every(({ system_id }) => fullSystems.has(system_id));
	}
	function resolveAllowedAgentIds(principal: AuthPrincipal): Set<string> | null {
		if (principal.role === "admin") return null;
		const agentIds = new Set<string>();
		const fullSystems = fullAgentSystemScope(principal);
		for (const agent of collectAll((offset) => options.agentStore.listAgents({ limit: 200, offset }))) {
			if (hasCompleteAgentScope(principal, agent.id, fullSystems)) agentIds.add(agent.id);
		}
		return agentIds;
	}
	function canAccessSystem(principal: AuthPrincipal, targetSystemId: string): boolean {
		if (principal.role === "admin") return true;
		return resolveUserScope(principal).systemIds?.has(targetSystemId) ?? false;
	}
	function canManageSystem(principal: AuthPrincipal, targetSystemId: string): boolean {
		if (principal.role === "admin") return true;
		const scope = resolveUserScope(principal);
		return Boolean(scope.systemIds?.has(targetSystemId) && !scope.componentScopedSystemIds?.has(targetSystemId));
	}
	function canAccessAgent(principal: AuthPrincipal, targetAgentId: string): boolean {
		return hasCompleteAgentScope(principal, targetAgentId);
	}
	function canManageAgent(principal: AuthPrincipal, targetAgentId: string): boolean {
		return hasCompleteAgentScope(principal, targetAgentId);
	}
	function agentStillBoundToSystem(agentId: string, systemId: string): boolean {
		return collectAll((offset) => inventory.listAssets(systemId, { limit: 200, offset })).some(
			(asset) => asset.agentId === agentId,
		);
	}
	function canReadAgentJob(principal: AuthPrincipal, job: AgentJob): boolean {
		if (principal.role === "admin") return true;
		if (!job.requested_by || job.requested_by !== principal.username || !canAccessAgent(principal, job.agent_id))
			return false;
		if (job.manual_request === 1) return hasAnyPermission(principal, ["agents:manage"]);
		if (!job.system_id || !canManageSystem(principal, job.system_id)) return false;
		if (!agentStillBoundToSystem(job.agent_id, job.system_id)) return false;
		if (job.campaign_id) {
			const campaign = inspection.campaigns.get(job.campaign_id);
			if (!campaign || !canAccessCampaign(principal, campaign)) return false;
			if (job.remediation_task_id) {
				const task = inspection.remediationTasks.get(job.remediation_task_id);
				return Boolean(
					task &&
						task.campaign_id === job.campaign_id &&
						task.system_id === job.system_id &&
						hasAnyPermission(principal, REMEDIATION_VIEW_PERMS),
				);
			}
			return hasAnyPermission(principal, ["campaigns:manage"]);
		}
		return job.job_type === "sbom_collect" && hasAnyPermission(principal, INVENTORY_VIEW_PERMS);
	}
	function canManageAgentToken(principal: AuthPrincipal, tokenId: string): boolean {
		if (principal.role === "admin") return true;
		const token = options.agentStore.getToken(tokenId);
		const fullSystems = fullAgentSystemScope(principal);
		if (!token?.defaultSystemId || !fullSystems.has(token.defaultSystemId)) return false;
		const users = tokenAgents.all(tokenId) as Array<{ id: string }>;
		return users.every(({ id }) => hasCompleteAgentScope(principal, id, fullSystems));
	}
	function enrichPrincipalScope(principal: AuthPrincipal): AuthPrincipal {
		if (principal.role === "admin") return principal;
		const scope = resolveUserScope(principal);
		return {
			...principal,
			assignedSystemIds: scope.systemIds ? [...scope.systemIds] : [],
			componentScopedSystemIds: scope.componentScopedSystemIds ? [...scope.componentScopedSystemIds] : [],
		};
	}
	function scopedLookup<T>(
		principal: AuthPrincipal,
		target: T | null | undefined,
		getSystemId: (value: T) => string,
		label: string,
	): T {
		if (principal.role === "admin") return found(target, label);
		if (target === null || target === undefined) {
			throw new BusinessHttpError(403, "管理员尚未将该业务系统资产分配给当前账号");
		}
		requireSystemAccess(principal, getSystemId(target));
		return target;
	}
	function campaignSystemIds(targetCampaignId: string): Set<string> {
		const ids = new Set<string>();
		for (const table of ["impact_matches", "campaign_dispatches", "inspection_results", "remediation_tasks"] as const) {
			const rows = options.db
				.prepare(`SELECT DISTINCT system_id FROM ${table} WHERE campaign_id = ?`)
				.all(targetCampaignId) as Array<{ system_id: string }>;
			for (const row of rows) ids.add(row.system_id);
		}
		const campaign = inspection.campaigns.get(targetCampaignId);
		if (campaign?.notice_id) {
			const products = parseAffectedProductsForNotice(inspection.notices.get(campaign.notice_id));
			if (products.length > 0) {
				for (const sys of collectAll((offset) => inventory.listSystems({ limit: 200, offset }))) {
					if (ids.has(sys.id)) continue;
					const comps = collectAll((offset) => inventory.listComponents(sys.id, { limit: 200, offset }));
					if (comps.some((comp) => products.some((prod) => componentMatchConfidence(comp, prod) !== null))) {
						ids.add(sys.id);
					}
				}
			}
		}
		return ids;
	}
	function canAccessCampaign(principal: AuthPrincipal, campaign: InspectionCampaign, ctx?: AccessContext): boolean {
		if (principal.role === "admin") return true;
		if (campaign.created_by === principal.username) return true;
		const resolved = ctx ?? buildAccessContext(principal);
		if (!isAdminUsername(campaign.created_by, resolved)) return false;
		if (!resolved.scope.systemIds || resolved.scope.systemIds.size === 0) return false;
		if (loadDirectCampaignIds(resolved).has(campaign.id)) return true;
		if (campaign.notice_id && noticeMatchesUserScope(campaign.notice_id, resolved)) return true;
		return false;
	}
	function requireCampaignAccess(principal: AuthPrincipal, targetCampaignId: string): InspectionCampaign {
		const campaign = inspection.campaigns.get(targetCampaignId);
		if (principal.role === "admin") return found(campaign, "Campaign");
		if (!campaign || !canAccessCampaign(principal, campaign)) {
			throw new BusinessHttpError(403, "管理员尚未将该排查专项涉及的业务系统分配给当前账号");
		}
		return campaign;
	}
	function requireCampaignMutationAccess(principal: AuthPrincipal, targetCampaignId: string): InspectionCampaign {
		const campaign = requireCampaignAccess(principal, targetCampaignId);
		if (principal.role === "admin") return campaign;
		const scope = resolveUserScope(principal);
		if (!scope.systemIds || scope.systemIds.size === 0) {
			throw new BusinessHttpError(403, "本人旧专项的读取权限不授予已撤销资产的操作权限");
		}
		const linkedSystems = campaignSystemIds(campaign.id);
		if (linkedSystems.size > 0 && ![...linkedSystems].some((sysId) => scope.systemIds?.has(sysId))) {
			throw new BusinessHttpError(403, "当前账号没有该专项关联业务系统的操作权限");
		}
		return campaign;
	}
	function allowedNoticeIdsForIssues(principal: AuthPrincipal, ctx?: AccessContext): Set<string> | null {
		if (principal.role === "admin") return null;
		const resolved = ctx ?? buildAccessContext(principal);
		const allowed = new Set<string>();
		for (const notice of collectAll((offset) => inspection.notices.list({ limit: 200, offset }))) {
			const creator = notice.created_by ?? "";
			if (creator === principal.username || isAdminUsername(creator, resolved)) {
				allowed.add(notice.id);
			}
		}
		return allowed;
	}
	function canAccessNotice(
		principal: AuthPrincipal,
		notice: InspectionNotice,
		ctx?: AccessContext,
		campaignsByNoticeId?: Map<string, InspectionCampaign[]>,
	): boolean {
		if (principal.role === "admin") return true;
		const creator = notice.created_by ?? "";
		if (creator === principal.username) return true;
		const resolved = ctx ?? buildAccessContext(principal);
		if (!isAdminUsername(creator, resolved)) return false;
		const linked =
			campaignsByNoticeId?.get(notice.id) ??
			collectAll((offset) => inspection.campaigns.list({ limit: 200, offset })).filter(
				(c) => c.notice_id === notice.id,
			);
		if (linked.length > 0) {
			return linked.some((c) => canAccessCampaign(principal, c, resolved));
		}
		if (!resolved.scope.systemIds || resolved.scope.systemIds.size === 0) return false;
		return noticeMatchesUserScope(notice.id, resolved, notice);
	}
	function requireNoticeAccess(principal: AuthPrincipal, targetNoticeId: string): InspectionNotice {
		const notice = inspection.notices.get(targetNoticeId);
		if (principal.role === "admin") return found(notice, "Notice");
		if (!notice || !canAccessNotice(principal, notice)) {
			throw new BusinessHttpError(403, "无权访问未分配业务系统或他人的排查通知");
		}
		return notice;
	}
	function reportScopeSystems(report: { campaign_id: string; scope_systems_json?: string }): string[] {
		if (report.scope_systems_json !== undefined && report.scope_systems_json !== "") {
			try {
				const parsed: unknown = JSON.parse(report.scope_systems_json);
				if (Array.isArray(parsed) && parsed.every((item): item is string => typeof item === "string")) {
					return parsed;
				}
			} catch {
				/* fallback to campaign systems */
			}
		}
		return [...campaignSystemIds(report.campaign_id)];
	}
	function canAccessReport(
		principal: AuthPrincipal,
		report: {
			campaign_id: string;
			created_by: string;
			created_by_role?: "admin" | "user";
			scope_systems_json?: string;
		},
		forWrite = false,
		ctx?: AccessContext,
	): boolean {
		if (principal.role === "admin") return true;
		const resolved = ctx ?? buildAccessContext(principal);
		const scope = resolved.scope;
		const covered = reportScopeSystems(report);
		if (report.created_by === principal.username) {
			if (!scope.systemIds || scope.systemIds.size === 0) return false;
			if (covered.length === 0) return true;
			return covered.every((sysId) => scope.systemIds?.has(sysId) && !scope.componentScopedSystemIds?.has(sysId));
		}
		if (forWrite) return false;
		const createdByAdmin =
			(report.created_by_role ? report.created_by_role === "admin" : true) &&
			isAdminUsername(report.created_by, resolved);
		if (!createdByAdmin) return false;
		if (!scope.systemIds || scope.systemIds.size === 0 || covered.length === 0) return false;
		for (const sysId of covered) {
			if (!scope.systemIds.has(sysId)) return false;
			if (scope.componentScopedSystemIds?.has(sysId)) return false;
		}
		return true;
	}
	function scopedComponentsForSystem(principal: AuthPrincipal, targetSystemId: string) {
		const all = collectAll((offset) => inventory.listComponents(targetSystemId, { limit: 200, offset }));
		if (principal.role === "admin") return all;
		if (isComponentRestrictedOnSystem(principal, targetSystemId)) {
			const compIds = new Set(principal.assignedComponentIds);
			return all.filter((comp) => compIds.has(comp.id));
		}
		return all;
	}
	function visibleCampaignIds(principal: AuthPrincipal, ctx?: AccessContext): Set<string> | null {
		if (principal.role === "admin") return null;
		const resolved = ctx ?? buildAccessContext(principal);
		if (!resolved.noticeById) {
			resolved.noticeById = new Map(
				collectAll((offset) => inspection.notices.list({ limit: 200, offset })).map((n) => [n.id, n]),
			);
		}
		const ids = new Set<string>();
		for (const campaign of collectAll((offset) => inspection.campaigns.list({ limit: 200, offset }))) {
			if (canAccessCampaign(principal, campaign, resolved)) ids.add(campaign.id);
		}
		return ids;
	}
	function canAccessLlmCheckpoint(
		principal: AuthPrincipal,
		checkpoint: LlmTaskCheckpoint,
		ctx?: AccessContext,
	): boolean {
		if (principal.role === "admin") return true;
		// Non-admin users can only inspect/resume checkpoints they initiated within their currently valid scope.
		if (checkpoint.created_by !== principal.username) return false;
		if (checkpoint.task_kind === "notice_extract") {
			if (!hasAnyPermission(principal, ["campaigns:manage", "triage:manage"])) return false;
			const notice = inspection.notices.get(checkpoint.target_id);
			return Boolean(notice && canAccessNotice(principal, notice, ctx));
		}
		const campaign = inspection.campaigns.get(checkpoint.target_id);
		if (!campaign || !canAccessCampaign(principal, campaign, ctx)) return false;
		if (checkpoint.task_kind === "campaign_match") return hasAnyPermission(principal, ["campaigns:manage"]);
		if (checkpoint.task_kind === "campaign_triage") return hasAnyPermission(principal, ["triage:manage"]);
		if (checkpoint.task_kind === "campaign_report")
			return hasAnyPermission(principal, ["reports:write", "reports:read"]);
		return false;
	}
	function checkpointViewForPrincipal(principal: AuthPrincipal, checkpoint: LlmTaskCheckpoint) {
		const view = toCheckpointView(checkpoint);
		if (principal.role === "admin") return view;
		// Checkpoint payloads and raw model errors are operational internals, not
		// scope-filtered campaign data. They can contain names of components that
		// the creator of a campaign is no longer permitted to inspect.
		return {
			...view,
			payload: {},
			lastError: view.lastError ? "内网模型任务已暂停或失败，详细错误仅管理员可见" : null,
		};
	}
	function finalizedResumeCheckpoint(original: LlmTaskCheckpoint, updated?: LlmTaskCheckpoint): LlmTaskCheckpoint {
		if (updated && updated.id !== original.id) {
			llmCheckpoints.markSuperseded(original.id, updated.id);
			return updated;
		}
		return updated ?? llmCheckpoints.get(original.id) ?? original;
	}
	function listVisibleLlmCheckpoints(
		principal: AuthPrincipal,
		status?: "paused_llm_offline" | "running" | "completed" | "failed",
		ctx?: AccessContext,
	) {
		const resolved = ctx ?? buildAccessContext(principal);
		return llmCheckpoints
			.list({ ...(status ? { status } : {}), limit: 100 })
			.filter((ckpt) => canAccessLlmCheckpoint(principal, ckpt, resolved))
			.map((ckpt) => checkpointViewForPrincipal(principal, ckpt));
	}
	function authorizeJobReplay(job: AgentJob): boolean {
		if (job.manual_request === 1) {
			if (
				!job.requested_by ||
				job.campaign_id ||
				job.system_id ||
				job.dispatch_id ||
				job.checklist_item_id ||
				job.remediation_task_id ||
				!options.agentStore.getAgent(job.agent_id)
			)
				return false;
			if (readStoredAuth(options.dataDir)?.username === job.requested_by) return true;
			const current = readUserDirectory(options.dataDir).users.find((user) => user.username === job.requested_by);
			if (!current || !current.enabled) return false;
			const view = toUserView(current);
			const manualPrincipal: AuthPrincipal = {
				id: view.id,
				username: view.username,
				displayName: view.displayName,
				role: view.role,
				isPrimaryAdmin: false,
				permissions: view.permissions,
				assignedSystemIds: view.assignedSystemIds,
				assignedComponentIds: view.assignedComponentIds,
				componentScopedSystemIds: view.componentScopedSystemIds,
			};
			return (
				view.role === "admin" ||
				(hasAnyPermission(manualPrincipal, ["agents:manage"]) && canManageAgent(manualPrincipal, job.agent_id))
			);
		}
		if (!job.campaign_id && !job.system_id && !job.dispatch_id && !job.checklist_item_id && !job.remediation_task_id)
			return false;
		// Verify agent is still bound to the target business system before re-dispatching or committing replay.
		if (job.system_id && !agentStillBoundToSystem(job.agent_id, job.system_id)) {
			return false;
		}
		if (job.remediation_task_id && !job.requested_by) return false;
		if (!job.requested_by) return true;
		const admins = getAdminUsernames(options.dataDir);
		if (admins.has(job.requested_by)) return true;
		const dir = readUserDirectory(options.dataDir);
		const user = dir.users.find((u) => u.username === job.requested_by);
		if (!user || !user.enabled) return false;
		const view = toUserView(user);
		const syntheticPrincipal: AuthPrincipal = {
			id: view.id,
			username: view.username,
			displayName: view.displayName,
			role: view.role,
			isPrimaryAdmin: false,
			permissions: view.permissions,
			assignedSystemIds: view.assignedSystemIds,
			assignedComponentIds: view.assignedComponentIds,
			componentScopedSystemIds: view.componentScopedSystemIds,
		};
		if (job.remediation_task_id) {
			const task = inspection.remediationTasks.get(job.remediation_task_id);
			const original = task ? inspection.results.get(task.result_id) : undefined;
			if (
				!task ||
				task.status !== "pending_verify" ||
				!original ||
				task.campaign_id !== job.campaign_id ||
				task.system_id !== job.system_id ||
				original.checklist_item_id !== job.checklist_item_id ||
				!hasAnyPermission(syntheticPrincipal, ["remediation:submit", "remediation:retest", "remediation:manage"])
			)
				return false;
		} else {
			const requiredPerm: UserPermission = job.campaign_id ? "campaigns:manage" : "inventory:write";
			if (!hasAnyPermission(syntheticPrincipal, [requiredPerm])) return false;
		}
		if (!canManageAgent(syntheticPrincipal, job.agent_id)) return false;
		if (job.system_id && !canManageSystem(syntheticPrincipal, job.system_id)) return false;
		if (job.campaign_id) {
			const campaign = inspection.campaigns.get(job.campaign_id);
			if (!campaign || !canAccessCampaign(syntheticPrincipal, campaign)) return false;
		}
		return true;
	}
	async function applyDurableJobResult(job: AgentJob, result: AgentRequestResult & { sha256: string }): Promise<void> {
		if (job.manual_request === 1) {
			jobStore.captureManualOutput({ job, result });
			return;
		}
		if (job.remediation_task_id) {
			remediation.applyDurableRetestResult(job, result);
			return;
		}
		const stageId = `agent-job-inventory-stage:${job.id}`;
		let stageDetail: string | null = null;
		if (job.job_type === "sbom_collect" && result.ok) {
			if (createHash("sha256").update(job.payload_json, "utf8").digest("hex") !== job.payload_sha256)
				throw new Error("Durable SBOM request payload integrity is unproven");
			if (createHash("sha256").update(result.data).digest("hex") !== result.sha256)
				throw new Error("Durable SBOM result SHA-256 is unproven");
			stageDetail = JSON.stringify({
				reqId: job.id,
				resultSha256: result.sha256,
				payloadSha256: job.payload_sha256,
				agentId: job.agent_id,
				systemId: job.system_id,
				campaignId: job.campaign_id,
				jobCreatedAt: job.created_at,
			});
		}
		const previousStage = options.agentStore.getAudit(stageId);
		let inventoryCommitted = false;
		try {
			if (
				previousStage &&
				(previousStage.eventType !== "agent_job_inventory_staged" ||
					previousStage.agentId !== job.agent_id ||
					stageDetail === null ||
					previousStage.detailJson !== stageDetail)
			)
				throw new Error("Durable SBOM inventory stage conflicts with the original reqId/SHA receipt");
			await dispatch.applyDurableJobResult(job, result, {
				assertAuthorized: () => {
					if (!authorizeJobReplay(job)) throw new Error("Agent job authorization changed before business commit");
				},
				commitInventoryStage: () => {
					if (stageDetail === null) throw new Error("Durable SBOM inventory receipt is missing a verified result");
					if (previousStage) return;
					options.agentStore.appendAudit({
						id: stageId,
						agentId: job.agent_id,
						hostname: options.agentStore.getAgent(job.agent_id)?.hostname ?? job.agent_id,
						eventType: "agent_job_inventory_staged",
						severity: "info",
						detailJson: stageDetail,
						occurredAt: Date.now(),
					});
				},
				onInventoryCommitted: () => {
					inventoryCommitted = true;
				},
			});
		} catch (error) {
			if ((inventoryCommitted || previousStage) && !options.agentStore.getAudit(`agent-job-partial:${job.id}`)) {
				options.agentStore.appendAudit({
					id: `agent-job-partial:${job.id}`,
					agentId: job.agent_id,
					hostname: options.agentStore.getAgent(job.agent_id)?.hostname ?? job.agent_id,
					eventType: "agent_job_partial_business_commit",
					severity: "high",
					detailJson: JSON.stringify({
						reqId: job.id,
						resultSha256: result.sha256,
						systemId: job.system_id,
						campaignId: job.campaign_id,
						authorizationCurrent: authorizeJobReplay(job),
						operatorAction: "Inventory changed before Agent job completed; reconcile before retry or approval",
					}),
					occurredAt: Date.now(),
				});
			}
			throw error;
		}
	}
	/** Startup-only detection: a committed inventory stage is not proof of matching or the final Agent ACK. */
	function reconcilePartialInventoryStages(): number {
		const rows = options.db
			.prepare(`SELECT j.id AS id,j.agent_id AS agentId,j.system_id AS systemId,
				j.campaign_id AS campaignId,j.payload_sha256 AS payloadSha256,
				j.created_at AS jobCreatedAt,a.event_type AS stageType,a.detail_json AS stageDetail,'active' AS source
				FROM agent_jobs j JOIN agent_audit_events a ON a.id='agent-job-inventory-stage:' || j.id
				WHERE j.job_type='sbom_collect' AND j.business_committed_at=0
				UNION ALL
				SELECT t.id AS id,t.agent_id AS agentId,t.system_id AS systemId,
				t.campaign_id AS campaignId,t.payload_sha256 AS payloadSha256,
				t.created_at AS jobCreatedAt,a.event_type AS stageType,a.detail_json AS stageDetail,'retired' AS source
				FROM agent_job_tombstones t JOIN agent_audit_events a ON a.id='agent-job-inventory-stage:' || t.id
				WHERE t.job_type='sbom_collect' AND t.prior_business_committed_at=0`)
			.all() as Array<{
			id: string;
			agentId: string;
			systemId: string | null;
			campaignId: string | null;
			payloadSha256: string;
			jobCreatedAt: number;
			stageType: string;
			stageDetail: string;
			source: string;
		}>;
		let newlyFlagged = 0;
		for (const row of rows) {
			const partialId = `agent-job-partial:${row.id}`;
			if (options.agentStore.getAudit(partialId)) continue;
			let resultSha256 = "";
			let stageIntegrityValid = false;
			try {
				const detail: unknown = JSON.parse(row.stageDetail);
				if (
					detail &&
					typeof detail === "object" &&
					"reqId" in detail &&
					"resultSha256" in detail &&
					"payloadSha256" in detail &&
					"agentId" in detail &&
					"systemId" in detail &&
					"campaignId" in detail &&
					"jobCreatedAt" in detail
				) {
					resultSha256 = typeof detail.resultSha256 === "string" ? detail.resultSha256 : "";
					stageIntegrityValid =
						row.stageType === "agent_job_inventory_staged" &&
						detail.reqId === row.id &&
						/^[0-9a-f]{64}$/.test(resultSha256) &&
						detail.payloadSha256 === row.payloadSha256 &&
						detail.agentId === row.agentId &&
						detail.systemId === row.systemId &&
						detail.campaignId === row.campaignId &&
						detail.jobCreatedAt === row.jobCreatedAt;
				}
			} catch {
				// Preserve the immutable stage and flag malformed evidence for manual review.
			}
			options.agentStore.appendAudit({
				id: partialId,
				agentId: row.agentId,
				hostname: options.agentStore.getAgent(row.agentId)?.hostname ?? row.agentId,
				eventType: "agent_job_partial_business_commit",
				severity: "high",
				detailJson: JSON.stringify({
					reqId: row.id,
					resultSha256,
					systemId: row.systemId,
					campaignId: row.campaignId,
					stageIntegrityValid,
					source: row.source,
					operatorAction: "Inventory stage committed without a final business receipt; replay or reconcile before ACK",
				}),
				occurredAt: Date.now(),
			});
			newlyFlagged += 1;
		}
		return newlyFlagged;
	}
	function scopedProgress(
		principal: AuthPrincipal,
		campaignId?: string,
		ctx?: AccessContext,
		allowedCampaignIds?: Set<string> | null,
	) {
		if (principal.role === "admin") return remediation.progress(Date.now(), campaignId);
		const resolved = ctx ?? buildAccessContext(principal);
		const scope = resolved.scope;
		const allowedCamps =
			allowedCampaignIds !== undefined ? allowedCampaignIds : visibleCampaignIds(principal, resolved);
		const now = Date.now();
		const allTasks = campaignId
			? collectAll((offset) => inspection.listRemediationTasks(campaignId, { limit: 200, offset }))
			: collectAll((offset) => inspection.remediationTasks.list({ limit: 200, offset }));
		const visible = allTasks.filter(
			(task) =>
				scope.systemIds?.has(task.system_id) &&
				!scope.componentScopedSystemIds?.has(task.system_id) &&
				(!allowedCamps || allowedCamps.has(task.campaign_id)),
		);
		return computeRemediationProgress(visible, inventory, now);
	}

	async function handleAdmin(
		request: IncomingMessage,
		response: ServerResponse,
		pathname: string,
		url: URL,
		principal: AuthPrincipal,
	): Promise<boolean> {
		// A request can be held half-open while an administrator revokes the user's
		// role, permission, assignment, or session. Re-check on resume so revocations
		// or scope narrowings abort immediately while benign concurrent additions do not.
		const originalComponentScoped = new Set(principal.componentScopedSystemIds);
		const requireUnchangedAuthorization = (): AuthPrincipal => {
			const current = options.refreshPrincipal(request);
			if (
				!current ||
				current.id !== principal.id ||
				current.username !== principal.username ||
				current.role !== principal.role ||
				current.isPrimaryAdmin !== principal.isPrimaryAdmin
			) {
				throw new BusinessHttpError(403, "请求处理期间账号权限或会话已变更");
			}
			const currentPerms = new Set(current.permissions);
			const currentSystems = new Set(current.assignedSystemIds);
			const currentComponents = new Set(current.assignedComponentIds);
			if (
				principal.permissions.some((perm) => !currentPerms.has(perm)) ||
				principal.assignedSystemIds.some((id) => !currentSystems.has(id)) ||
				principal.assignedComponentIds.some((id) => !currentComponents.has(id)) ||
				current.componentScopedSystemIds.some(
					(id) => !originalComponentScoped.has(id) && principal.assignedSystemIds.includes(id),
				)
			) {
				throw new BusinessHttpError(403, "请求处理期间账号权限或会话已变更");
			}
			return current;
		};
		const jsonBody = async (_request: IncomingMessage, max = 1024 * 1024): Promise<unknown> => {
			const parsed = await parseJsonBody(request, max);
			requireUnchangedAuthorization();
			return parsed;
		};
		const bytes = async (_request: IncomingMessage, max: number): Promise<Buffer> => {
			const body = await readBodyBytes(request, max);
			requireUnchangedAuthorization();
			return body;
		};
		const assertCampaignCurrent = (campaignId: string): AuthPrincipal => {
			const current = requireUnchangedAuthorization();
			requirePerm(current, "campaigns:manage");
			requireCampaignMutationAccess(current, campaignId);
			return current;
		};
		const assertAgentCampaignDispatch = (campaignId: string, systemId: string, agentId: string): void => {
			const current = assertCampaignCurrent(campaignId);
			requireFullSystemAccess(current, systemId);
			if (!canManageAgent(current, agentId)) {
				throw new BusinessHttpError(403, "当前账号无权对该检查端下发整机任务");
			}
			if (!agentStillBoundToSystem(agentId, systemId)) {
				throw new BusinessHttpError(403, "检查端已不再绑定目标业务系统");
			}
		};
		const assertMatchingSystem = (campaignId: string, systemId: string): void => {
			const current = assertCampaignCurrent(campaignId);
			requireSystemAccess(current, systemId);
			const scope = resolveUserScope(current);
			if (!scope.componentScopedSystemIds?.has(systemId)) return;
			const existing = collectAll((offset) => inspection.listImpactMatches(campaignId, { limit: 200, offset })).find(
				(match) => match.system_id === systemId,
			);
			if (existing && !canDecideEntireMatch(current, scope, existing)) {
				throw new BusinessHttpError(403, "仅组件级权限不可覆盖包含其他组件的系统级命中记录");
			}
		};
		const assertRemediationCurrent = (taskId: string, permission: UserPermission, agentId?: string): void => {
			const current = requireUnchangedAuthorization();
			requirePerm(current, permission, "remediation:manage");
			const task = inspection.remediationTasks.get(taskId);
			if (!task) throw new BusinessHttpError(404, "Remediation task not found");
			requireFullSystemAccess(current, task.system_id);
			requireCampaignAccess(current, task.campaign_id);
			if (agentId && !canManageAgent(current, agentId)) {
				throw new BusinessHttpError(403, "当前账号无权对该检查端下发整机任务");
			}
			if (agentId && !agentStillBoundToSystem(agentId, task.system_id)) {
				throw new BusinessHttpError(403, "检查端已不再绑定整改所属业务系统");
			}
		};
		const admin = principal.username;
		if (pathname === "/api/dashboard/summary" && readMethod(request, "GET")) {
			requirePerm(principal, "dashboard:view");
			const ctx = buildAccessContext(principal);
			const scope = ctx.scope;
			const allowedAgents = resolveAllowedAgentIds(principal);
			const canSeeCampaigns = hasAnyPermission(principal, [
				"campaigns:manage",
				"triage:manage",
				...REMEDIATION_VIEW_PERMS,
				"reports:read",
				"reports:write",
				...INVENTORY_VIEW_PERMS,
			]);
			const canSeeNotices = hasAnyPermission(principal, ["campaigns:manage", "triage:manage"]);
			const canSeeInventory = hasAnyPermission(principal, INVENTORY_VIEW_PERMS);
			const canSeeAgents = hasAnyPermission(principal, [
				"agents:read",
				"agents:manage",
				"exit_audit:read",
				"exit_audit:approve",
				"inventory:read",
				"inventory:write",
			]);
			const canSeeAudits = hasAnyPermission(principal, ["exit_audit:read", "exit_audit:approve"]);
			const canSeeRemediation = hasAnyPermission(principal, REMEDIATION_VIEW_PERMS);
			const affected = new Set<string>();
			const affectedCampaignsBySystem = new Map<
				string,
				Array<{ id: string; title: string; status: string; matchMode: string; reason: string }>
			>();
			const visibleCampaigns: Array<{
				id: string;
				title: string;
				status: string;
				deadline_at: number | null;
				notice_id: string | null;
			}> = [];
			const allNotices = canSeeCampaigns ? collectAll((offset) => inspection.notices.list({ limit: 200, offset })) : [];
			if (canSeeCampaigns) {
				ctx.noticeById = new Map(allNotices.map((n) => [n.id, n]));
				const allCampaigns = collectAll((offset) => inspection.campaigns.list({ limit: 200, offset }));
				for (const campaign of allCampaigns) {
					if (!canAccessCampaign(principal, campaign, ctx)) continue;
					const matches = collectAll((offset) => inspection.listImpactMatches(campaign.id, { limit: 200, offset }));
					for (const match of matches) {
						const sanitized = sanitizeMatchForPrincipal(principal, scope, match);
						if (!sanitized || sanitized.operator_decision !== "confirmed_in") continue;
						affected.add(sanitized.system_id);
						const list = affectedCampaignsBySystem.get(sanitized.system_id) ?? [];
						if (!list.some((item) => item.id === campaign.id)) {
							list.push({
								id: campaign.id,
								title: campaign.title,
								status: campaign.status,
								matchMode: sanitized.match_mode,
								reason: sanitized.reason,
							});
							affectedCampaignsBySystem.set(sanitized.system_id, list);
						}
					}
					visibleCampaigns.push({
						id: campaign.id,
						title: campaign.title,
						status: campaign.status,
						deadline_at: campaign.deadline_at,
						notice_id: campaign.notice_id,
					});
				}
			}
			const visibleNoticeIds = new Set(
				visibleCampaigns.map((c) => c.notice_id).filter((id): id is string => typeof id === "string" && id.length > 0),
			);
			const campaignsByNoticeId = new Map<string, Array<{ id: string; title: string; status: string }>>();
			for (const campaign of visibleCampaigns) {
				if (!campaign.notice_id) continue;
				const list = campaignsByNoticeId.get(campaign.notice_id) ?? [];
				list.push({ id: campaign.id, title: campaign.title, status: campaign.status });
				campaignsByNoticeId.set(campaign.notice_id, list);
			}
			const notices = canSeeNotices
				? allNotices
						.filter(
							(n) =>
								principal.role === "admin" || visibleNoticeIds.has(n.id) || (n.created_by ?? "") === principal.username,
						)
						.map((n) => ({
							id: n.id,
							title: n.title,
							source_filename: n.source_filename,
							file_type: n.file_type,
							parse_status: n.parse_status,
							parse_error: n.parse_error,
							created_at: n.created_at,
							linkedCampaigns: campaignsByNoticeId.get(n.id) ?? [],
						}))
				: [];
			const systemCache = new Map<string, ReturnType<typeof inventory.getSystem>>();
			const getCachedSystem = (sysId: string) => {
				if (!systemCache.has(sysId)) systemCache.set(sysId, inventory.getSystem(sysId));
				return systemCache.get(sysId) ?? null;
			};
			const criticalityOrder: Record<string, number> = { core: 0, important: 1, normal: 2 };
			const affectedSystemDetails = canSeeCampaigns
				? [...affected]
						.map((sysId) => {
							const sys = getCachedSystem(sysId);
							const hosts =
								canSeeInventory && sys && !scope.componentScopedSystemIds?.has(sysId)
									? collectAll((offset) => inventory.listAssets(sysId, { limit: 200, offset }))
											.slice(0, 20)
											.map((asset) => ({
												hostname: asset.hostname,
												hostIp: asset.hostIp,
												osType: asset.osType,
											}))
									: [];
							return {
								id: sysId,
								code: sys?.code ?? sysId,
								name: sys?.name ?? sysId,
								department: sys?.department ?? "未分类",
								criticality: sys?.criticality ?? "normal",
								env: sys?.env ?? "prod",
								hosts,
								campaigns: affectedCampaignsBySystem.get(sysId) ?? [],
							};
						})
						.sort((a, b) => {
							const diff = (criticalityOrder[a.criticality] ?? 3) - (criticalityOrder[b.criticality] ?? 3);
							return diff !== 0 ? diff : a.name.localeCompare(b.name, "zh-CN");
						})
				: [];
			type RawAuditRow = {
				id: string;
				agent_id: string;
				hostname: string;
				event_type: string;
				severity: AuditSeverity;
				detail_json: string;
				notified: number;
				occurred_at: number;
				recorded_at: number;
			};
			let rawAuditRows: RawAuditRow[] = [];
			if (canSeeAudits) {
				if (allowedAgents === null) {
					rawAuditRows = options.db
						.prepare(
							"SELECT id, agent_id, hostname, event_type, severity, detail_json, notified, occurred_at, recorded_at FROM agent_audit_events ORDER BY occurred_at DESC, id DESC LIMIT 100",
						)
						.all() as RawAuditRow[];
				} else if (allowedAgents.size > 0) {
					const ids = [...allowedAgents];
					const collected: RawAuditRow[] = [];
					for (let offset = 0; offset < ids.length; offset += 200) {
						const chunk = ids.slice(offset, offset + 200);
						const placeholders = chunk.map(() => "?").join(",");
						const rows = options.db
							.prepare(
								`SELECT id, agent_id, hostname, event_type, severity, detail_json, notified, occurred_at, recorded_at FROM agent_audit_events WHERE agent_id IN (${placeholders}) ORDER BY occurred_at DESC, id DESC LIMIT 100`,
							)
							.all(...chunk) as RawAuditRow[];
						collected.push(...rows);
					}
					collected.sort((a, b) => b.occurred_at - a.occurred_at || (b.id > a.id ? 1 : b.id < a.id ? -1 : 0));
					rawAuditRows = collected.slice(0, 100);
				}
			}
			const canSeeAgentExitStatus =
				principal.role === "admin" ||
				hasAnyPermission(principal, ["agents:read", "agents:manage", "exit_audit:read", "exit_audit:approve"]);
			const pendingJobsMap = jobStore.pendingCountsByAgent();
			const agents = canSeeAgents
				? collectAll((offset) => options.agentStore.listAgents({ limit: 200, offset }))
						.filter((a) => !allowedAgents || allowedAgents.has(a.id))
						.map((a) => {
							const exitStatus = canSeeAgentExitStatus
								? deriveAgentOfflineReason(
										a,
										options.agentStore.listAudit(a.id, { limit: 10 }),
										options.agentStore.getGuardSessionNonce(a.id) ?? "",
									)
								: {
										killerApp: null,
										offlineReason: null,
										abnormalMarked: false,
										abnormalRecovered: false,
										abnormalCount: 0,
										lastAbnormalAt: null,
									};
							return {
								id: a.id,
								hostname: a.hostname,
								displayName: a.displayName,
								osType: a.osType,
								osDistro: a.osDistro,
								osArch: a.osArch,
								ipAddrs: a.ipAddrs,
								online: a.online,
								stale: a.stale,
								protectionState: a.protectionState,
								lastHeartbeatAt: a.lastHeartbeatAt,
								pendingJobsCount: pendingJobsMap.get(a.id) ?? 0,
								...exitStatus,
							};
						})
				: [];
			const audits = canSeeAudits
				? rawAuditRows.slice(0, 100).map((ev) => ({
						id: ev.id,
						agentId: ev.agent_id,
						hostname: ev.hostname,
						eventType: ev.event_type,
						severity: ev.severity,
						detailJson: redactAuditDetailJson(ev.detail_json),
						occurredAt: ev.occurred_at,
					}))
				: [];
			const emptyProgress = {
				total: 0,
				closed: 0,
				onTime: 0,
				overdue: 0,
				onTimeRate: 0,
				overdueRate: 0,
				byDepartment: {},
			};
			const campaignTitleById = new Map(visibleCampaigns.map((c) => [c.id, c.title]));
			const visibleCampaignIdSet = principal.role === "admin" ? null : new Set(visibleCampaigns.map((c) => c.id));
			const nowMs = Date.now();
			const remediationTasks = canSeeRemediation
				? collectAll((offset) => inspection.remediationTasks.list({ limit: 200, offset }))
						.filter(
							(task) =>
								principal.role === "admin" ||
								(Boolean(scope.systemIds?.has(task.system_id)) &&
									!scope.componentScopedSystemIds?.has(task.system_id) &&
									Boolean(visibleCampaignIdSet?.has(task.campaign_id))),
						)
						.map((task) => {
							const sys = getCachedSystem(task.system_id);
							let campaignTitle = campaignTitleById.get(task.campaign_id);
							if (campaignTitle === undefined) {
								campaignTitle =
									principal.role === "admin"
										? (inspection.campaigns.get(task.campaign_id)?.title ?? task.campaign_id)
										: task.campaign_id;
								campaignTitleById.set(task.campaign_id, campaignTitle);
							}
							const closed = task.status === "verified_closed" || task.status === "accepted_risk";
							const overdue = !closed && task.due_at < nowMs;
							const onTime =
								task.status === "verified_closed" && task.closed_at !== null && task.closed_at <= task.due_at;
							return {
								id: task.id,
								campaignId: task.campaign_id,
								campaignTitle,
								systemId: task.system_id,
								systemName: sys?.name ?? task.system_id,
								department: sys?.department ?? "未分类",
								title: task.title,
								severity: task.severity,
								status: task.status,
								dueAt: task.due_at,
								remindCount: task.remind_count,
								closedAt: task.closed_at,
								overdue,
								onTime,
							};
						})
						.sort((a, b) => {
							const rank = (item: { status: string; overdue: boolean }) => {
								if (item.overdue) return 0;
								if (item.status !== "verified_closed" && item.status !== "accepted_risk") return 1;
								return 2;
							};
							const diff = rank(a) - rank(b);
							if (diff !== 0) return diff;
							if (rank(a) < 2) return a.dueAt - b.dueAt;
							return (b.closedAt ?? b.dueAt) - (a.closedAt ?? a.dueAt);
						})
						.slice(0, 500)
				: [];
			send(response, 200, {
				notices,
				campaigns: visibleCampaigns.map(({ notice_id: _nid, ...rest }) => rest),
				agents,
				audits,
				progress: canSeeRemediation ? scopedProgress(principal, undefined, ctx, visibleCampaignIdSet) : emptyProgress,
				affectedSystems: affected.size,
				affectedSystemDetails,
				remediationTasks,
				llmCheckpoints: listVisibleLlmCheckpoints(principal, "paused_llm_offline", ctx),
			});
			return true;
		}
		if (pathname === "/api/models" && readMethod(request, "GET")) {
			requirePerm(principal, "settings:models");
			send(response, 200, modelLibraryView(loadModelLibrary(options.dataDir)));
			return true;
		}
		if (pathname === "/api/models" && readMethod(request, "PUT")) {
			requirePerm(principal, "settings:models");
			const existing = loadModelLibrary(options.dataDir);
			try {
				saveModelLibrary(options.dataDir, resolveIncomingModelLibrary(await jsonBody(request), existing));
			} catch (error) {
				if (error instanceof BusinessHttpError || error instanceof z.ZodError) throw error;
				throw new BusinessHttpError(400, error instanceof Error ? error.message : "模型配置无效");
			}
			send(response, 200, modelLibraryView(loadModelLibrary(options.dataDir)));
			return true;
		}
		if (pathname === "/api/models/test" && readMethod(request, "POST")) {
			requirePerm(principal, "settings:models");
			const payload = z
				.strictObject({
					modelIdRef: z
						.string()
						.regex(/^[A-Za-z0-9_-]{1,80}$/)
						.optional(),
					model: z.unknown().optional(),
					preserveSecretsFromId: z
						.string()
						.regex(/^[A-Za-z0-9_-]{1,80}$/)
						.optional(),
				})
				.parse(await jsonBody(request));
			const existing = loadModelLibrary(options.dataDir);
			let target: ModelEntry;
			try {
				if (payload.modelIdRef) {
					target = found(
						existing.models.find((item) => item.id === payload.modelIdRef),
						"Model",
					);
				} else if (payload.model !== undefined) {
					target = resolveIncomingModelEntry(payload.model, existing, payload.preserveSecretsFromId);
				} else {
					throw new BusinessHttpError(400, "请提供待测试的模型配置或模型 ID");
				}
			} catch (error) {
				if (error instanceof BusinessHttpError || error instanceof z.ZodError) throw error;
				throw new BusinessHttpError(400, error instanceof Error ? error.message : "模型参数无效");
			}
			const result = await testModelConnection(target);
			requireUnchangedAuthorization();
			send(response, 200, result);
			return true;
		}
		if (pathname === "/api/inventory/assignable" && readMethod(request, "GET")) {
			requireAdminRole(principal);
			const systems = collectAll((offset) => inventory.listSystems({ limit: 200, offset }));
			const items = systems.map((sys) => ({
				system: sys,
				assets: collectAll((offset) => inventory.listAssets(sys.id, { limit: 200, offset })),
				components: collectAll((offset) => inventory.listComponents(sys.id, { limit: 200, offset })),
			}));
			send(response, 200, { items });
			return true;
		}
		if (pathname === "/api/inventory/issues" && readMethod(request, "GET")) {
			requirePerm(principal, ...INVENTORY_VIEW_PERMS);
			const campaignFilter = url.searchParams.get("campaignId");
			const systemFilter = url.searchParams.get("systemId");
			const parsedCampaign = campaignFilter ? key.parse(campaignFilter) : undefined;
			const parsedSystem = systemFilter ? key.parse(systemFilter) : undefined;
			if (parsedSystem) requireSystemAccess(principal, parsedSystem);
			if (parsedCampaign) requireCampaignAccess(principal, parsedCampaign);
			const ctx = buildAccessContext(principal);
			const scope = ctx.scope;
			const summary = collectInventoryAssetIssues({
				inventory,
				inspection,
				...(parsedCampaign ? { campaignId: parsedCampaign } : {}),
				...(parsedSystem ? { systemId: parsedSystem } : {}),
				allowedSystemIds: scope.systemIds,
				allowedComponentIds: scope.componentIds,
				componentScopedSystemIds: scope.componentScopedSystemIds,
				allowedNoticeIds: allowedNoticeIdsForIssues(principal, ctx),
				allowedCampaignIds: visibleCampaignIds(principal, ctx),
			});
			send(response, 200, summary);
			return true;
		}
		if (pathname === "/api/inventory/sbom-template" && readMethod(request, "GET")) {
			requirePerm(principal, ...INVENTORY_VIEW_PERMS);
			const template = await buildSbomImportTemplate();
			requireUnchangedAuthorization();
			response.writeHead(200, {
				"content-type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
				"content-disposition":
					"attachment; filename=\"lingjing-sbom-import-template.xlsx\"; filename*=UTF-8''lingjing-sbom-import-template.xlsx",
				"content-length": String(template.length),
				"cache-control": "no-store",
				"content-security-policy": "default-src 'none'; sandbox",
				"x-content-type-options": "nosniff",
				"x-frame-options": "DENY",
				"referrer-policy": "no-referrer",
			});
			response.end(template);
			return true;
		}
		if (pathname === "/api/inventory/export" && readMethod(request, "GET")) {
			requirePerm(principal, ...INVENTORY_VIEW_PERMS);
			const campaignFilter = url.searchParams.get("campaignId");
			const systemFilter = url.searchParams.get("systemId");
			const parsedCampaign = campaignFilter ? key.parse(campaignFilter) : undefined;
			const parsedSystem = systemFilter ? key.parse(systemFilter) : undefined;
			if (parsedSystem) {
				requireSystemAccess(principal, parsedSystem);
				found(inventory.getSystem(parsedSystem), "System");
			}
			if (parsedCampaign) requireCampaignAccess(principal, parsedCampaign);
			const ctx = buildAccessContext(principal);
			const scope = ctx.scope;
			const data = await exportInventoryAssetDetails({
				inventory,
				inspection,
				...(parsedCampaign ? { campaignId: parsedCampaign } : {}),
				...(parsedSystem ? { systemId: parsedSystem } : {}),
				allowedSystemIds: scope.systemIds,
				allowedComponentIds: scope.componentIds,
				componentScopedSystemIds: scope.componentScopedSystemIds,
				allowedNoticeIds: allowedNoticeIdsForIssues(principal, ctx),
				allowedCampaignIds: visibleCampaignIds(principal, ctx),
			});
			requireUnchangedAuthorization();
			if (parsedSystem) requireSystemAccess(principal, parsedSystem);
			if (parsedCampaign) requireCampaignAccess(principal, parsedCampaign);
			const filename = parsedSystem
				? `inventory-assets-${parsedSystem}.xlsx`
				: parsedCampaign
					? `inventory-assets-${parsedCampaign}.xlsx`
					: "inventory-asset-details.xlsx";
			binary(response, data, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", filename);
			return true;
		}
		if (pathname === "/api/inventory/systems") {
			if (readMethod(request, "GET")) {
				requirePerm(principal, ...INVENTORY_VIEW_PERMS, "campaigns:manage", "triage:manage", ...REMEDIATION_VIEW_PERMS);
				const paging = page(url);
				if (principal.role === "admin") {
					send(response, 200, { systems: inventory.listSystems(paging) });
				} else {
					const scope = resolveUserScope(principal);
					const scoped = collectAll((offset) => inventory.listSystems({ limit: 200, offset }))
						.filter((sys) => scope.systemIds?.has(sys.id))
						.map((sys) => visibleSystem(principal, sys));
					send(response, 200, { systems: scoped.slice(paging.offset, paging.offset + paging.limit) });
				}
				return true;
			}
			if (readMethod(request, "POST")) {
				requirePerm(principal, "inventory:write");
				const created = inventory.createSystem(present(systemSchema.parse(await jsonBody(request))));
				if (principal.role !== "admin") {
					grantSystemAccessToUser(options.dataDir, principal.id, created.id);
					options.onAssignmentsChanged?.([principal.id]);
				}
				send(response, 201, created);
				return true;
			}
		}
		const systemId = idPath(pathname, "/api/inventory/systems");
		if (systemId) {
			if (readMethod(request, "GET")) {
				requirePerm(principal, ...INVENTORY_VIEW_PERMS, "campaigns:manage", "triage:manage", ...REMEDIATION_VIEW_PERMS);
				requireSystemAccess(principal, systemId);
				send(response, 200, visibleSystem(principal, found(inventory.getSystem(systemId), "System")));
				return true;
			}
			if (readMethod(request, "PATCH")) {
				requirePerm(principal, "inventory:write");
				requireFullSystemAccess(principal, systemId);
				send(
					response,
					200,
					found(
						inventory.updateSystem(systemId, present(systemSchema.partial().parse(await jsonBody(request)))),
						"System",
					),
				);
				return true;
			}
			if (readMethod(request, "DELETE")) {
				requirePerm(principal, "inventory:delete");
				requireFullSystemAccess(principal, systemId);
				send(response, 200, { deleted: inventory.deleteSystem(systemId) });
				return true;
			}
		}
		const assignMatch = /^\/api\/inventory\/systems\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/assignments$/.exec(pathname);
		if (assignMatch) {
			requireAdminRole(principal);
			const targetSysId = assignMatch[1] ?? "";
			found(inventory.getSystem(targetSysId), "System");
			const sysComponents = collectAll((offset) => inventory.listComponents(targetSysId, { limit: 200, offset }));
			const sysCompIds = new Set(sysComponents.map((c) => c.id));
			if (readMethod(request, "GET")) {
				const normalUsers = readUserDirectory(options.dataDir)
					.users.filter((u) => u.role === "user")
					.map((u) => {
						const view = toUserView(u);
						const selectedComps = view.assignedComponentIds.filter((cid) => sysCompIds.has(cid));
						return {
							userId: view.id,
							username: view.username,
							displayName: view.displayName,
							enabled: view.enabled,
							assigned: view.assignedSystemIds.includes(targetSysId) || selectedComps.length > 0,
							componentIds: selectedComps,
						};
					});
				send(response, 200, { systemId: targetSysId, components: sysComponents, users: normalUsers });
				return true;
			}
			if (readMethod(request, "PUT")) {
				const body = z
					.strictObject({
						assignments: z
							.array(
								z.strictObject({
									userId: key,
									componentIds: z.array(key).max(1000).optional(),
								}),
							)
							.max(500),
					})
					.parse(await jsonBody(request));
				const updatedUsers = updateSystemAssignments(
					options.dataDir,
					targetSysId,
					[...sysCompIds],
					body.assignments.map((entry) => ({
						userId: entry.userId,
						...(entry.componentIds !== undefined ? { componentIds: entry.componentIds } : {}),
					})),
				);
				options.onAssignmentsChanged?.(updatedUsers.map((u) => u.id));
				send(response, 200, { systemId: targetSysId, users: updatedUsers });
				return true;
			}
		}
		const child =
			/^\/api\/inventory\/systems\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/(owners|assets|sbom)(?:\/(collect))?$/.exec(
				pathname,
			);
		if (child) {
			const systemId = child[1] ?? "";
			if (child[2] === "owners" && !child[3]) {
				if (readMethod(request, "GET")) {
					requirePerm(principal, ...INVENTORY_VIEW_PERMS);
					requireFullSystemAccess(principal, systemId);
					found(inventory.getSystem(systemId), "System");
					send(response, 200, { owners: inventory.listOwners(systemId, page(url)) });
					return true;
				}
				if (readMethod(request, "POST")) {
					requirePerm(principal, "inventory:write");
					requireFullSystemAccess(principal, systemId);
					found(inventory.getSystem(systemId), "System");
					send(
						response,
						201,
						inventory.createOwner({ systemId, ...present(ownerSchema.parse(await jsonBody(request))) }),
					);
					return true;
				}
			}
			if (child[2] === "assets" && !child[3]) {
				if (readMethod(request, "GET")) {
					requirePerm(principal, ...INVENTORY_VIEW_PERMS);
					requireFullSystemAccess(principal, systemId);
					found(inventory.getSystem(systemId), "System");
					send(response, 200, { assets: inventory.listAssets(systemId, page(url)) });
					return true;
				}
				if (readMethod(request, "POST")) {
					requirePerm(principal, "inventory:write");
					requireFullSystemAccess(principal, systemId);
					found(inventory.getSystem(systemId), "System");
					const parsedAsset = present(assetSchema.parse(await jsonBody(request)));
					if (parsedAsset.agentId && !canManageAgent(principal, parsedAsset.agentId)) {
						throw new BusinessHttpError(403, "仅管理员或已分配该完整系统终端的账号可绑定此检查端");
					}
					send(response, 201, inventory.createAsset({ systemId, ...parsedAsset }));
					return true;
				}
			}
			if (child[2] === "sbom" && !child[3]) {
				if (readMethod(request, "GET")) {
					requirePerm(principal, ...INVENTORY_VIEW_PERMS);
					requireSystemAccess(principal, systemId);
					found(inventory.getSystem(systemId), "System");
					const paging = page(url);
					const scopedComps = scopedComponentsForSystem(principal, systemId);
					send(response, 200, { components: scopedComps.slice(paging.offset, paging.offset + paging.limit) });
					return true;
				}
				if (readMethod(request, "POST")) {
					requirePerm(principal, "inventory:write");
					requireFullSystemAccess(principal, systemId);
					found(inventory.getSystem(systemId), "System");
					const raw = await bytes(request, 32 * 1024 * 1024);
					requireFullSystemAccess(principal, systemId);
					const contentType = String(request.headers["content-type"] ?? "").toLowerCase();
					let filenameHint = "";
					const rawHeaderName = request.headers["x-filename"];
					if (typeof rawHeaderName === "string") {
						try {
							filenameHint = decodeURIComponent(rawHeaderName);
						} catch {
							filenameHint = rawHeaderName;
						}
						filenameHint = [...filenameHint]
							.filter((ch) => {
								const code = ch.charCodeAt(0);
								return code >= 32 && code !== 127;
							})
							.join("")
							.replace(/[/\\]+/g, "_")
							.slice(0, 256);
					}
					const isExcelOrCsv =
						isZipMagic(raw) ||
						isLegacyXlsMagic(raw) ||
						/\.(?:xlsx|xls|csv)$/i.test(filenameHint) ||
						contentType.includes("spreadsheetml") ||
						contentType.includes("ms-excel") ||
						contentType.includes("text/csv");
					let components: ReturnType<typeof importSbomDocument>;
					try {
						if (isExcelOrCsv) {
							const parsedRows = await parseSbomSpreadsheet(raw, filenameHint);
							requireUnchangedAuthorization();
							requireFullSystemAccess(principal, systemId);
							options.db.exec("BEGIN IMMEDIATE");
							try {
								components = importSbomSpreadsheetRows(inventory, systemId, parsedRows);
								options.db.exec("COMMIT");
							} catch (txError) {
								options.db.exec("ROLLBACK");
								throw txError;
							}
						} else {
							let parsedJson: unknown;
							try {
								parsedJson = JSON.parse(raw.toString("utf8")) as unknown;
							} catch {
								throw new BusinessHttpError(
									400,
									"文件格式无法识别，请上传标准 Excel (.xlsx)、CSV (.csv) 表格清单或 CycloneDX / SPDX (.json)",
								);
							}
							options.db.exec("BEGIN IMMEDIATE");
							try {
								components = importSbomDocument(inventory, systemId, parsedJson);
								options.db.exec("COMMIT");
							} catch (txError) {
								options.db.exec("ROLLBACK");
								throw txError;
							}
						}
					} catch (error) {
						if (error instanceof BusinessHttpError || error instanceof z.ZodError) throw error;
						throw new BusinessHttpError(
							400,
							error instanceof Error
								? error.message
								: "请上传有效的 Excel (.xlsx)、CSV (.csv) 表格或 CycloneDX / SPDX JSON 清单",
						);
					}
					send(response, 201, {
						components,
					});
					return true;
				}
			}
			if (child[2] === "sbom" && child[3] === "collect" && readMethod(request, "POST")) {
				requirePerm(principal, "inventory:write");
				requireFullSystemAccess(principal, systemId);
				found(inventory.getSystem(systemId), "System");
				const input = z
					.strictObject({ agentId: key, scopes: scopes.optional(), requestId: agentRequestId.optional() })
					.parse(await jsonBody(request));
				const current = requireUnchangedAuthorization();
				requirePerm(current, "inventory:write");
				requireFullSystemAccess(current, systemId);
				const systemAssets = collectAll((offset) => inventory.listAssets(systemId, { limit: 200, offset }));
				if (
					!options.agentStore.getAgent(input.agentId) ||
					!systemAssets.some((asset) => asset.agentId === input.agentId) ||
					!canAccessAgent(current, input.agentId)
				) {
					throw new BusinessHttpError(
						current.role === "admin" ? 400 : 403,
						"该检查端未绑定至当前业务系统或未分配给当前账号",
					);
				}
				const requestedScopes = input.scopes ?? [...ALL_SBOM_SCOPES];
				const reqId = input.requestId ?? randomUUID();
				const payloadSha256 = createHash("sha256")
					.update(JSON.stringify({ scopes: requestedScopes, timeoutMs: DEFAULT_SBOM_REQUEST_MS }), "utf8")
					.digest("hex");
				const existing = jobStore.get(reqId);
				if (jobStore.getTombstone(reqId)) throw new BusinessHttpError(409, "Agent requestId was retired");
				if (existing) {
					if (
						existing.agent_id !== input.agentId ||
						existing.system_id !== systemId ||
						existing.job_type !== "sbom_collect" ||
						existing.manual_request !== 0 ||
						existing.requested_by !== current.username ||
						existing.payload_sha256 !== payloadSha256
					)
						throw new BusinessHttpError(409, "Agent requestId conflicts with an existing task");
					send(response, 202, {
						reqId,
						status: existing.status,
						queued: existing.status === "queued" || existing.status === "dispatched",
						jobUrl: `/api/agent-jobs/${reqId}`,
					});
					return true;
				}
				const pending = options.gateway.collectSbom(input.agentId, requestedScopes, DEFAULT_SBOM_REQUEST_MS, {
					durable: true,
					reqId,
					systemId,
					requestedBy: current.username,
				});
				void pending.catch((error: unknown) => {
					try {
						options.agentStore.appendAudit({
							agentId: input.agentId,
							hostname: options.agentStore.getAgent(input.agentId)?.hostname ?? input.agentId,
							eventType: "agent_inventory_sbom_async_error",
							severity: "high",
							detailJson: JSON.stringify({
								reqId,
								errorName: error instanceof Error ? error.name.slice(0, 80) : "unknown",
								operatorAction: "Review durable Agent job status",
							}),
							occurredAt: Date.now(),
						});
					} catch {
						console.error("Inventory Agent SBOM asynchronous error could not be audited", reqId);
					}
				});
				const queued = jobStore.get(reqId);
				if (!queued) throw new BusinessHttpError(500, "Durable Agent SBOM job was not persisted");
				send(response, 202, {
					reqId,
					status: queued.status,
					queued: queued.status === "queued" || queued.status === "dispatched",
					jobUrl: `/api/agent-jobs/${reqId}`,
				});
				return true;
			}
		}
		const ownerId = idPath(pathname, "/api/inventory/owners");
		if (ownerId) {
			if (readMethod(request, "GET")) {
				requirePerm(principal, ...INVENTORY_VIEW_PERMS);
				const target = scopedLookup(principal, inventory.getOwner(ownerId), (o) => o.systemId, "Owner");
				requireFullSystemAccess(principal, target.systemId);
				send(response, 200, target);
				return true;
			}
			if (readMethod(request, "PATCH")) {
				requirePerm(principal, "inventory:write");
				const target = scopedLookup(principal, inventory.getOwner(ownerId), (o) => o.systemId, "Owner");
				requireFullSystemAccess(principal, target.systemId);
				send(
					response,
					200,
					found(inventory.updateOwner(ownerId, present(ownerSchema.partial().parse(await jsonBody(request)))), "Owner"),
				);
				return true;
			}
			if (readMethod(request, "DELETE")) {
				requirePerm(principal, "inventory:delete");
				const target = inventory.getOwner(ownerId);
				if (principal.role !== "admin") {
					const verified = scopedLookup(principal, target, (o) => o.systemId, "Owner");
					requireFullSystemAccess(principal, verified.systemId);
				}
				send(response, 200, { deleted: inventory.deleteOwner(ownerId) });
				return true;
			}
		}
		const assetId = idPath(pathname, "/api/inventory/assets");
		if (assetId) {
			if (readMethod(request, "GET")) {
				requirePerm(principal, ...INVENTORY_VIEW_PERMS);
				const target = scopedLookup(principal, inventory.getAsset(assetId), (a) => a.systemId, "Asset");
				requireFullSystemAccess(principal, target.systemId);
				send(response, 200, target);
				return true;
			}
			if (readMethod(request, "PATCH")) {
				requirePerm(principal, "inventory:write");
				const target = scopedLookup(principal, inventory.getAsset(assetId), (a) => a.systemId, "Asset");
				requireFullSystemAccess(principal, target.systemId);
				const patch = present(assetSchema.partial().parse(await jsonBody(request)));
				if (patch.agentId && !canManageAgent(principal, patch.agentId)) {
					throw new BusinessHttpError(403, "仅管理员或已分配该完整系统终端的账号可绑定此检查端");
				}
				send(response, 200, found(inventory.updateAsset(assetId, patch), "Asset"));
				return true;
			}
			if (readMethod(request, "DELETE")) {
				requirePerm(principal, "inventory:delete");
				const target = inventory.getAsset(assetId);
				if (principal.role !== "admin") {
					const verified = scopedLookup(principal, target, (a) => a.systemId, "Asset");
					requireFullSystemAccess(principal, verified.systemId);
				}
				send(response, 200, { deleted: inventory.deleteAsset(assetId) });
				return true;
			}
		}
		const componentId = idPath(pathname, "/api/inventory/components");
		if (componentId) {
			if (readMethod(request, "GET")) {
				requirePerm(principal, ...INVENTORY_VIEW_PERMS);
				const target = scopedLookup(principal, inventory.getComponent(componentId), (c) => c.systemId, "Component");
				if (!scopedComponentsForSystem(principal, target.systemId).some((c) => c.id === target.id)) {
					throw new BusinessHttpError(403, "管理员尚未将该软件组件分配给当前账号");
				}
				send(response, 200, target);
				return true;
			}
			if (readMethod(request, "DELETE")) {
				requirePerm(principal, "inventory:delete");
				const target = inventory.getComponent(componentId);
				if (principal.role !== "admin") {
					const verified = scopedLookup(principal, target, (c) => c.systemId, "Component");
					if (!scopedComponentsForSystem(principal, verified.systemId).some((c) => c.id === verified.id)) {
						throw new BusinessHttpError(403, "管理员尚未将该软件组件分配给当前账号");
					}
				}
				const deleted = inventory.deleteComponent(componentId);
				if (deleted && target) {
					const affected = pruneDeletedComponentFromUsers(options.dataDir, componentId, target.systemId);
					if (affected.length > 0) options.onAssignmentsChanged?.(affected);
				}
				send(response, 200, { deleted });
				return true;
			}
		}
		if (pathname === "/api/rules/sync-from-notices" && readMethod(request, "POST")) {
			requirePerm(principal, "rules:write");
			if (principal.role === "admin") {
				send(response, 200, syncRulesFromAllNotices(options.db));
			} else {
				const ctx = buildAccessContext(principal);
				const allNotices = collectAll((offset) => inspection.notices.list({ limit: 200, offset }));
				ctx.noticeById = new Map(allNotices.map((n) => [n.id, n]));
				const campaignsByNoticeId = new Map<string, InspectionCampaign[]>();
				for (const c of collectAll((offset) => inspection.campaigns.list({ limit: 200, offset }))) {
					if (!c.notice_id) continue;
					const list = campaignsByNoticeId.get(c.notice_id) ?? [];
					list.push(c);
					campaignsByNoticeId.set(c.notice_id, list);
				}
				const accessibleNotices = allNotices.filter((item) =>
					canAccessNotice(principal, item, ctx, campaignsByNoticeId),
				);
				const allowedIds = new Set(accessibleNotices.map((item) => item.id));
				const ownNoticeIds = new Set(
					accessibleNotices.filter((item) => (item.created_by ?? "") === principal.username).map((item) => item.id),
				);
				send(response, 200, syncRulesFromAllNotices(options.db, allowedIds, ownNoticeIds));
			}
			return true;
		}
		if (pathname === "/api/rules/import-bundle" && readMethod(request, "POST")) {
			requirePerm(principal, "rules:write");
			if (request.headers["content-type"] !== "application/zip")
				throw new BusinessHttpError(415, "Expected application/zip");
			const archive = await bytes(request, 16 * 1024 * 1024);
			let imported: ReturnType<typeof importRuleBundle>;
			try {
				imported = importRuleBundle(options.db, archive);
			} catch (error) {
				if (error instanceof z.ZodError) throw error;
				throw new BusinessHttpError(400, error instanceof Error ? error.message : "Invalid rule bundle");
			}
			send(response, 201, imported);
			return true;
		}
		if (pathname === "/api/rules") {
			if (readMethod(request, "GET")) {
				requirePerm(principal, ...RULES_VIEW_PERMS);
				send(response, 200, { rules: inspection.rules.list(page(url)) });
				return true;
			}
			if (readMethod(request, "POST")) {
				requirePerm(principal, "rules:write");
				const input = ruleSchema.parse(await jsonBody(request));
				const now = Date.now();
				send(
					response,
					201,
					inspection.rules.create({
						id: input.id ?? randomUUID(),
						category: input.category,
						title: input.title,
						description: input.description,
						probe_key: input.probeKey,
						tags: JSON.stringify(input.tags),
						created_at: now,
						updated_at: now,
					}),
				);
				return true;
			}
		}
		const ruleId = idPath(pathname, "/api/rules");
		if (ruleId) {
			if (readMethod(request, "GET")) {
				requirePerm(principal, ...RULES_VIEW_PERMS);
				send(response, 200, found(inspection.rules.get(ruleId), "Rule"));
				return true;
			}
			if (readMethod(request, "DELETE")) {
				requirePerm(principal, "rules:delete");
				send(response, 200, { deleted: inspection.rules.delete(ruleId) });
				return true;
			}
		}
		if (pathname === "/api/notices") {
			if (readMethod(request, "GET")) {
				requirePerm(principal, "campaigns:manage", "triage:manage");
				const paging = page(url);
				if (principal.role === "admin") {
					send(response, 200, { notices: inspection.notices.list(paging).map(sanitizeNotice) });
				} else {
					const ctx = buildAccessContext(principal);
					const allNotices = collectAll((offset) => inspection.notices.list({ limit: 200, offset }));
					ctx.noticeById = new Map(allNotices.map((n) => [n.id, n]));
					const campaignsByNoticeId = new Map<string, InspectionCampaign[]>();
					for (const c of collectAll((offset) => inspection.campaigns.list({ limit: 200, offset }))) {
						if (!c.notice_id) continue;
						const list = campaignsByNoticeId.get(c.notice_id) ?? [];
						list.push(c);
						campaignsByNoticeId.set(c.notice_id, list);
					}
					const visible = allNotices
						.filter((item) => canAccessNotice(principal, item, ctx, campaignsByNoticeId))
						.map(sanitizeNotice);
					send(response, 200, { notices: visible.slice(paging.offset, paging.offset + paging.limit) });
				}
				return true;
			}
			if (readMethod(request, "POST")) {
				requirePerm(principal, "campaigns:manage");
				const filename = z.string().min(1).max(255).parse(request.headers["x-filename"]);
				const source = await bytes(request, 16 * 1024 * 1024);
				let created: CreateNoticeOutcome;
				try {
					created = await createNotice(
						options.db,
						options.dataDir,
						llm,
						{ filename, data: source },
						{
							createdBy: principal.username,
							syncRules: hasAnyPermission(principal, ["rules:write"]),
							savePendingOnLlmOutage: true,
							authorizeBeforePersist: () => {
								const current = requireUnchangedAuthorization();
								requirePerm(current, "campaigns:manage");
							},
							enablePdftotext: process.env.SENTINEL_PDFTOTEXT === "1",
							...(process.env.SENTINEL_PDFTOTEXT_PATH
								? { pdftotextExecutable: process.env.SENTINEL_PDFTOTEXT_PATH }
								: {}),
						},
					);
				} catch (error) {
					if (error instanceof Error && error.message.startsWith("No private model configured"))
						throw new BusinessHttpError(503, "Private extractor model is not configured");
					if (error instanceof Error && /Notice|DOCX|PDF|zip|Unsupported|Only \.docx/i.test(error.message))
						throw new BusinessHttpError(400, error.message);
					throw error;
				}
				send(response, created.pendingLlm ? 202 : 201, { ...created, record: sanitizeNotice(created.record) });
				return true;
			}
		}
		const noticeResume = /^\/api\/notices\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/resume$/.exec(pathname);
		if (noticeResume && readMethod(request, "POST")) {
			requirePerm(principal, "campaigns:manage");
			const targetNotice = requireNoticeAccess(principal, noticeResume[1] ?? "");
			try {
				const resumed = await resumeNoticeExtraction(options.db, llm, targetNotice.id, {
					syncRules: hasAnyPermission(principal, ["rules:write"]),
					authorizeBeforePersist: () => {
						const current = requireUnchangedAuthorization();
						requirePerm(current, "campaigns:manage");
						requireNoticeAccess(current, targetNotice.id);
					},
					enablePdftotext: process.env.SENTINEL_PDFTOTEXT === "1",
					...(process.env.SENTINEL_PDFTOTEXT_PATH ? { pdftotextExecutable: process.env.SENTINEL_PDFTOTEXT_PATH } : {}),
				});
				send(response, 200, { ...resumed, record: sanitizeNotice(resumed.record) });
			} catch (error) {
				if (error instanceof BusinessHttpError) throw error;
				if (error instanceof LlmCheckpointBusyError || error instanceof LlmCheckpointLeaseLostError)
					throw new BusinessHttpError(409, "该通知断点正在续跑或租约已失效，请刷新状态后重试");
				if (isLlmTransientDisconnectError(error)) {
					throw new BusinessHttpError(503, "内网大模型仍处于断联状态，通知断点已继续保留，待模型恢复后可再次一键续跑");
				}
				throw new BusinessHttpError(400, error instanceof Error ? error.message : "通知续跑解析失败");
			}
			return true;
		}
		const inventoryJobPath = /^\/api\/agent-jobs\/([a-f0-9-]{36})$/i.exec(pathname);
		if (inventoryJobPath && readMethod(request, "GET")) {
			requirePerm(principal, ...INVENTORY_VIEW_PERMS);
			const reqId = agentRequestId.parse(inventoryJobPath[1]);
			const job = jobStore.get(reqId);
			if (
				!job ||
				job.job_type !== "sbom_collect" ||
				job.manual_request !== 0 ||
				!job.system_id ||
				job.campaign_id ||
				job.dispatch_id
			)
				throw new BusinessHttpError(404, "Inventory Agent SBOM job not found");
			if (!canReadAgentJob(principal, job))
				throw new BusinessHttpError(403, "Current account cannot access this Agent and business system");
			options.agentStore.appendAudit({
				agentId: job.agent_id,
				hostname: options.agentStore.getAgent(job.agent_id)?.hostname ?? job.agent_id,
				eventType: "agent_inventory_sbom_job_viewed",
				severity: "info",
				detailJson: JSON.stringify({ reqId, username: principal.username, systemId: job.system_id }),
				occurredAt: Date.now(),
			});
			send(response, 200, {
				job: toAgentJobView(job),
				businessCommitted: job.business_committed_at > 0,
				...(job.status === "completed" && job.business_committed_at > 0
					? { inventoryUrl: `/api/inventory/systems/${job.system_id}/sbom` }
					: {}),
			});
			return true;
		}
		if (pathname === "/api/agent-jobs" && readMethod(request, "GET")) {
			requirePerm(
				principal,
				"agents:read",
				"agents:manage",
				"campaigns:manage",
				"dashboard:view",
				...INVENTORY_VIEW_PERMS,
				...REMEDIATION_VIEW_PERMS,
			);
			const agentFilter = url.searchParams.get("agentId");
			const campaignFilter = url.searchParams.get("campaignId");
			const rawStatus = url.searchParams.get("status");
			const parsedAgent = agentFilter ? key.parse(agentFilter) : undefined;
			const parsedCampaign = campaignFilter ? key.parse(campaignFilter) : undefined;
			const parsedStatus = rawStatus
				? z.enum(["queued", "dispatched", "completed", "failed", "cancelled_revoked"]).parse(rawStatus)
				: undefined;
			if (parsedAgent && !canAccessAgent(principal, parsedAgent)) {
				throw new BusinessHttpError(403, "无权查看该终端的任务队列");
			}
			if (parsedCampaign) requireCampaignAccess(principal, parsedCampaign);
			const allowedAgents = resolveAllowedAgentIds(principal);
			const jobs = jobStore
				.list({
					...(principal.role === "admin" ? {} : { requestedBy: principal.username }),
					...(parsedAgent ? { agentId: parsedAgent } : {}),
					...(parsedCampaign ? { campaignId: parsedCampaign } : {}),
					...(parsedStatus ? { status: parsedStatus } : {}),
					limit: 100,
				})
				.filter((job) => (!allowedAgents || allowedAgents.has(job.agent_id)) && canReadAgentJob(principal, job))
				.map(toAgentJobView);
			send(response, 200, { jobs });
			return true;
		}
		const manualJobPath =
			/^\/api\/agents\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/jobs\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})(\/evidence)?$/.exec(
				pathname,
			);
		if (manualJobPath && readMethod(request, "GET")) {
			const agentId = manualJobPath[1] ?? "";
			const reqId = manualJobPath[2] ?? "";
			const job = jobStore.get(reqId);
			const output = jobStore.getManualOutput(reqId);
			if ((!job || job.manual_request !== 1) && !output) throw new BusinessHttpError(404, "Manual Agent job not found");
			if ((job && job.agent_id !== agentId) || (output && output.agent_id !== agentId))
				throw new BusinessHttpError(404, "Manual Agent job not found");
			if (job && output && (job.agent_id !== output.agent_id || job.payload_sha256 !== output.payload_sha256))
				throw new BusinessHttpError(500, "Manual Agent output identity mismatch");
			const requester = output?.requested_by ?? job?.requested_by ?? "";
			if (
				principal.role !== "admin" &&
				(principal.username !== requester ||
					!hasAnyPermission(principal, ["agents:manage"]) ||
					!canManageAgent(principal, agentId))
			)
				throw new BusinessHttpError(403, "Manual Agent job belongs to another user or Agent scope");
			if (manualJobPath[3]) {
				if (!output || output.outcome !== "success")
					throw new BusinessHttpError(409, "Manual Agent output is not yet available");
				const evidence = found(jobStore.getManualEvidence(reqId), "Manual Agent output");
				if (!evidence.result_blob) throw new BusinessHttpError(500, "Manual Agent output evidence is missing");
				if (
					evidence.result_bytes > MAX_QUARANTINE_RESULT_BYTES ||
					evidence.result_blob.length > MAX_QUARANTINE_RESULT_BYTES
				)
					throw new BusinessHttpError(500, "Manual Agent output exceeds the durable result limit");
				const data = Buffer.from(evidence.result_blob);
				if (
					data.length !== evidence.result_bytes ||
					createHash("sha256").update(data).digest("hex") !== evidence.result_sha256
				)
					throw new BusinessHttpError(500, "Manual Agent output digest or length mismatch");
				options.agentStore.appendAudit({
					agentId,
					hostname: options.agentStore.getAgent(agentId)?.hostname ?? agentId,
					eventType: "agent_manual_output_exported",
					severity: "high",
					detailJson: JSON.stringify({
						reqId,
						username: principal.username,
						sha256: evidence.result_sha256,
						bytes: evidence.result_bytes,
					}),
					occurredAt: Date.now(),
				});
				binary(response, data, "application/octet-stream", `agent-job-${reqId}.bin`);
				return true;
			}
			options.agentStore.appendAudit({
				agentId,
				hostname: options.agentStore.getAgent(agentId)?.hostname ?? agentId,
				eventType: "agent_manual_job_viewed",
				severity: "info",
				detailJson: JSON.stringify({ reqId, username: principal.username }),
				occurredAt: Date.now(),
			});
			send(response, 200, {
				job: job?.manual_request === 1 ? toAgentJobView(job) : null,
				output: output ?? null,
				evidenceDownloadAvailable: output?.outcome === "success",
			});
			return true;
		}
		if (pathname === "/api/agent-job-quarantine" && readMethod(request, "GET")) {
			requireAdminRole(principal);
			const agentId = url.searchParams.get("agentId");
			const paging = page(url);
			const rows = jobStore.listTombstones({
				...(agentId ? { agentId: key.parse(agentId) } : {}),
				limit: paging.limit,
				offset: paging.offset,
			});
			send(response, 200, {
				jobs: rows,
				note: "隔离证据未写入原专项结果；须管理员核查原业务对象删除原因后人工处置",
			});
			return true;
		}
		const quarantineEvidence = /^\/api\/agent-job-quarantine\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/evidence$/.exec(
			pathname,
		);
		if (quarantineEvidence && readMethod(request, "GET")) {
			requireAdminRole(principal);
			const id = quarantineEvidence[1] ?? "";
			const row = found(jobStore.getTombstoneEvidence(id), "Agent quarantine evidence");
			if (row.capture_state !== "quarantined_success" || !row.result_blob)
				throw new BusinessHttpError(409, "该任务没有可下载的已隔离原始结果");
			if (row.result_bytes > MAX_QUARANTINE_RESULT_BYTES || row.result_blob.length > MAX_QUARANTINE_RESULT_BYTES)
				throw new BusinessHttpError(500, "Agent quarantine evidence exceeds the durable result limit");
			const data = Buffer.from(row.result_blob);
			if (data.length !== row.result_bytes || createHash("sha256").update(data).digest("hex") !== row.result_sha256)
				throw new BusinessHttpError(500, "隔离证据摘要或长度校验失败；请保留数据库并人工排查");
			options.agentStore.appendAudit({
				agentId: row.agent_id,
				hostname: options.agentStore.getAgent(row.agent_id)?.hostname ?? row.agent_id,
				eventType: "agent_job_quarantine_evidence_exported",
				severity: "high",
				detailJson: JSON.stringify({
					reqId: id,
					admin: principal.username,
					sha256: row.result_sha256,
					bytes: data.length,
				}),
				occurredAt: Date.now(),
			});
			binary(response, data, "application/octet-stream", `agent-job-quarantine-${id}.bin`);
			return true;
		}
		const quarantineDetail = idPath(pathname, "/api/agent-job-quarantine");
		if (quarantineDetail && readMethod(request, "GET")) {
			requireAdminRole(principal);
			const row = found(jobStore.getTombstone(quarantineDetail), "Agent quarantine record");
			options.agentStore.appendAudit({
				agentId: row.agent_id,
				hostname: options.agentStore.getAgent(row.agent_id)?.hostname ?? row.agent_id,
				eventType: "agent_job_quarantine_detail_viewed",
				severity: "info",
				detailJson: JSON.stringify({ reqId: row.id, admin: principal.username, captureState: row.capture_state }),
				occurredAt: Date.now(),
			});
			send(response, 200, { job: row, evidenceDownloadAvailable: row.capture_state === "quarantined_success" });
			return true;
		}
		if (pathname === "/api/llm/checkpoints" && readMethod(request, "GET")) {
			requirePerm(principal, "campaigns:manage", "triage:manage", "reports:write", "reports:read", "dashboard:view");
			const rawStatus = url.searchParams.get("status");
			const status = rawStatus
				? z.enum(["running", "paused_llm_offline", "completed", "failed"]).parse(rawStatus)
				: undefined;
			send(response, 200, { checkpoints: listVisibleLlmCheckpoints(principal, status) });
			return true;
		}
		const ckptResume = /^\/api\/llm\/checkpoints\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/resume$/.exec(pathname);
		if (ckptResume && readMethod(request, "POST")) {
			const ckpt = llmCheckpoints.get(ckptResume[1] ?? "");
			if (!ckpt || !canAccessLlmCheckpoint(principal, ckpt)) {
				throw new BusinessHttpError(principal.role === "admin" ? 404 : 403, "断点任务不存在或无权续跑");
			}
			if (ckpt.task_kind === "notice_extract") {
				requirePerm(principal, "campaigns:manage");
				requireNoticeAccess(principal, ckpt.target_id);
				try {
					const resumed = await resumeNoticeExtraction(options.db, llm, ckpt.target_id, {
						syncRules: hasAnyPermission(principal, ["rules:write"]),
						authorizeBeforePersist: () => {
							const current = requireUnchangedAuthorization();
							requirePerm(current, "campaigns:manage");
							requireNoticeAccess(current, ckpt.target_id);
						},
						enablePdftotext: process.env.SENTINEL_PDFTOTEXT === "1",
						...(process.env.SENTINEL_PDFTOTEXT_PATH
							? { pdftotextExecutable: process.env.SENTINEL_PDFTOTEXT_PATH }
							: {}),
					});
					const refreshed = llmCheckpoints.get(ckpt.id);
					send(response, 200, {
						resumed: true,
						taskKind: ckpt.task_kind,
						checkpoint: refreshed ? checkpointViewForPrincipal(principal, refreshed) : null,
						result: { ...resumed, record: sanitizeNotice(resumed.record) },
					});
				} catch (error) {
					if (error instanceof BusinessHttpError) throw error;
					if (error instanceof LlmCheckpointBusyError || error instanceof LlmCheckpointLeaseLostError) {
						throw new BusinessHttpError(409, "该大模型断点正在续跑或租约已失效，请刷新状态后重试");
					}
					if (isLlmTransientDisconnectError(error)) {
						throw new BusinessHttpError(503, "内网大模型仍处于断联状态，通知断点已继续保留");
					}
					throw new BusinessHttpError(400, error instanceof Error ? error.message : "通知断点续跑失败");
				}
				return true;
			}
			if (ckpt.task_kind === "campaign_match") {
				requirePerm(principal, "campaigns:manage");
				const campaign = requireCampaignMutationAccess(principal, ckpt.target_id);
				const notice = campaign.notice_id ? inspection.notices.get(campaign.notice_id) : undefined;
				const extracted =
					notice && notice.parse_status !== "pending_llm"
						? storedNoticeSchema.parse(JSON.parse(notice.extracted_json) as unknown)
						: null;
				const matcher =
					options.llm || loadModelLibrary(options.dataDir).roles.matcher ? createLlmSemanticMatcher(llm) : undefined;
				if (!matcher) throw new BusinessHttpError(503, "尚未配置语义匹配模型，无法续跑");
				const scope = resolveUserScope(principal);
				let lastCheckpoint: LlmTaskCheckpoint | undefined;
				const matches = await matchCampaign({
					campaignId: campaign.id,
					products: extracted?.affectedProducts.map(present) ?? [],
					scopeDescription: extracted?.scopeDescription ?? campaign.scope_summary,
					inventory,
					inspection,
					allowedSystemIds: scope.systemIds,
					allowedComponentIds: scope.componentIds,
					componentScopedSystemIds: scope.componentScopedSystemIds,
					authorizeSystem: (systemId) => assertMatchingSystem(campaign.id, systemId),
					semantic: matcher,
					checkpointDb: options.db,
					checkpointActor: ckpt.created_by || principal.username,
					onCheckpoint: (updated) => {
						lastCheckpoint = updated;
					},
				});
				const safeMatches =
					principal.role === "admin"
						? matches
						: matches
								.map((m) => sanitizeMatchForPrincipal(principal, scope, m))
								.filter((m): m is ImpactMatch => m !== null);
				const refreshed = finalizedResumeCheckpoint(ckpt, lastCheckpoint);
				send(response, refreshed?.status === "paused_llm_offline" ? 202 : 200, {
					resumed: refreshed?.status === "completed",
					taskKind: ckpt.task_kind,
					checkpoint: refreshed ? checkpointViewForPrincipal(principal, refreshed) : null,
					matches: safeMatches,
				});
				return true;
			}
			if (ckpt.task_kind === "campaign_triage") {
				requirePerm(principal, "triage:manage");
				const campaign = requireCampaignMutationAccess(principal, ckpt.target_id);
				const reviewer = options.llm || loadModelLibrary(options.dataDir).roles.triage ? llm : undefined;
				if (!reviewer) throw new BusinessHttpError(503, "尚未配置复核研判模型，无法续跑");
				const scope = resolveUserScope(principal);
				const fullSystemIds =
					principal.role === "admin"
						? null
						: new Set([...(scope.systemIds ?? [])].filter((sid) => !scope.componentScopedSystemIds?.has(sid)));
				let lastCheckpoint: LlmTaskCheckpoint | undefined;
				const merged = await triageCampaign({
					campaignId: campaign.id,
					inspection,
					inventory,
					allowedSystemIds: fullSystemIds,
					allowedComponentIds: scope.componentIds,
					componentScopedSystemIds: scope.componentScopedSystemIds,
					authorizeSystem: (systemId) => {
						const current = requireUnchangedAuthorization();
						requirePerm(current, "triage:manage");
						requireCampaignMutationAccess(current, campaign.id);
						requireFullSystemAccess(current, systemId);
					},
					llm: reviewer,
					checkpointDb: options.db,
					checkpointActor: ckpt.created_by || principal.username,
					onCheckpoint: (updated) => {
						lastCheckpoint = updated;
					},
				});
				const refreshed = finalizedResumeCheckpoint(ckpt, lastCheckpoint);
				send(response, refreshed?.status === "paused_llm_offline" ? 202 : 200, {
					resumed: refreshed?.status === "completed",
					taskKind: ckpt.task_kind,
					checkpoint: refreshed ? checkpointViewForPrincipal(principal, refreshed) : null,
					results: merged,
				});
				return true;
			}
			if (ckpt.task_kind === "campaign_report") {
				requirePerm(principal, "reports:write");
				const campaign = requireCampaignMutationAccess(principal, ckpt.target_id);
				const narrator = options.llm || loadModelLibrary(options.dataDir).roles.reporter ? llm : undefined;
				if (!narrator) throw new BusinessHttpError(503, "尚未配置报告汇总模型，无法续跑");
				const scope = resolveUserScope(principal);
				const payload = parseCheckpointPayload(ckpt.payload_json);
				const existingReportId = typeof payload.reportId === "string" ? payload.reportId : undefined;
				let lastCheckpoint: LlmTaskCheckpoint | undefined;
				const archived = await archiveInspectionSummary({
					campaignId: campaign.id,
					inventory,
					inspection,
					reports,
					agents: options.agentStore,
					createdBy: ckpt.created_by || admin,
					createdByRole: principal.role,
					allowedSystemIds: scope.systemIds,
					allowedComponentIds: scope.componentIds,
					componentScopedSystemIds: scope.componentScopedSystemIds,
					allowedNoticeIds: allowedNoticeIdsForIssues(principal),
					authorizeBeforePersist: (systemIds) => {
						const current = requireUnchangedAuthorization();
						requirePerm(current, "reports:write");
						requireCampaignMutationAccess(current, campaign.id);
						for (const systemId of systemIds) requireSystemAccess(current, systemId);
					},
					llm: narrator,
					checkpointDb: options.db,
					...(existingReportId ? { updateReportId: existingReportId } : {}),
					onCheckpoint: (updated) => {
						lastCheckpoint = updated;
					},
				});
				const refreshed = finalizedResumeCheckpoint(ckpt, lastCheckpoint);
				send(response, refreshed?.status === "paused_llm_offline" ? 202 : 200, {
					resumed: refreshed?.status === "completed",
					taskKind: ckpt.task_kind,
					checkpoint: refreshed ? checkpointViewForPrincipal(principal, refreshed) : null,
					report: archived,
				});
				return true;
			}
			throw new BusinessHttpError(400, "不支持的断点任务类型");
		}
		const noticeId = idPath(pathname, "/api/notices");
		if (noticeId && readMethod(request, "GET")) {
			requirePerm(principal, "campaigns:manage", "triage:manage");
			send(response, 200, sanitizeNotice(requireNoticeAccess(principal, noticeId)));
			return true;
		}
		if (pathname === "/api/campaigns") {
			if (readMethod(request, "GET")) {
				requirePerm(
					principal,
					"campaigns:manage",
					"triage:manage",
					...REMEDIATION_VIEW_PERMS,
					"reports:read",
					"reports:write",
					...INVENTORY_VIEW_PERMS,
				);
				const paging = page(url);
				if (principal.role === "admin") {
					send(response, 200, { campaigns: inspection.campaigns.list(paging) });
				} else {
					const ctx = buildAccessContext(principal);
					const visible = collectAll((offset) => inspection.campaigns.list({ limit: 200, offset })).filter((campaign) =>
						canAccessCampaign(principal, campaign, ctx),
					);
					send(response, 200, { campaigns: visible.slice(paging.offset, paging.offset + paging.limit) });
				}
				return true;
			}
			if (readMethod(request, "POST")) {
				requirePerm(principal, "campaigns:manage");
				const input = campaignSchema.parse(await jsonBody(request));
				if (input.deadlineAt <= Date.now()) throw new BusinessHttpError(400, "Campaign deadline must be in the future");
				const notice = input.noticeId ? requireNoticeAccess(principal, input.noticeId) : null;
				if (notice && notice.parse_status === "pending_llm") {
					throw new BusinessHttpError(409, "该排查通知因大模型断联暂存，尚未完成解析，请先点击续跑解析后再创建专项");
				}
				const extracted = notice ? storedNoticeSchema.parse(JSON.parse(notice.extracted_json) as unknown) : null;
				const entries =
					input.checklistItems ??
					extracted?.checklistItems.map((item) => ({
						title: item.title,
						category: item.category,
						requirement: item.requirement,
						fillGuide: item.fillGuide,
						...(item.mappedRuleId ? { mappedRuleId: item.mappedRuleId } : {}),
						...(item.suggestedProbeKey && ALLOWED_PROBE_KEYS.has(item.suggestedProbeKey as never)
							? { probeKey: item.suggestedProbeKey }
							: {}),
						...(item.suggestedProbeParams ? { probeParams: item.suggestedProbeParams } : {}),
						requiredEvidence: item.requiredEvidence,
					}));
				if (!entries?.length) throw new BusinessHttpError(400, "Campaign checklist required");
				const checklist = z.array(checklistSchema).min(1).max(200).parse(entries);
				for (const item of checklist) {
					const hasParams = Boolean(item.probeParams && Object.keys(item.probeParams).length > 0);
					if (hasParams && !item.probeKey) {
						throw new BusinessHttpError(400, `检查项「${item.title}」提供了核查参数但未指定核查类型`);
					}
					if (item.probeKey && hasParams) {
						if (!validateProbeSpec(item.probeKey, item.probeParams)) {
							throw new BusinessHttpError(400, `检查项「${item.title}」的只读核查参数不合规或触发安全限制`);
						}
					}
				}
				const hasFileContentProbe = checklist.some(
					(item) => item.probeKey === "readonly_command" && item.probeParams?.commandId === "file_grep",
				);
				if (hasFileContentProbe) {
					if (principal.role !== "admin") {
						throw new BusinessHttpError(403, "仅管理员可批准读取终端配置文件内容的只读探针");
					}
					if (input.approveFileContentProbe !== true) {
						throw new BusinessHttpError(400, "必须显式确认批准 file_grep 只读文件内容核查");
					}
				}
				const now = Date.now();
				let campaign: InspectionCampaign;
				let items: ReturnType<typeof inspection.checklistItems.create>[];
				options.db.exec("BEGIN IMMEDIATE");
				try {
					campaign = inspection.campaigns.create({
						id: randomUUID(),
						notice_id: notice?.id ?? null,
						title: input.title,
						risk_type: input.riskType,
						scope_summary: input.scopeSummary,
						deadline_at: input.deadlineAt,
						status: "draft",
						created_by: admin,
						created_at: now,
						updated_at: now,
					});
					items = checklist.map((item, index) =>
						inspection.checklistItems.create({
							id: randomUUID(),
							campaign_id: campaign.id,
							seq: index + 1,
							category: item.category,
							title: item.title,
							requirement: item.requirement,
							fill_guide: item.fillGuide,
							mapped_rule_id: item.mappedRuleId ?? null,
							probe_key: item.probeKey ?? null,
							probe_params_json: JSON.stringify(item.probeParams ?? {}),
							required_evidence: item.requiredEvidence,
						}),
					);
					options.db.exec("COMMIT");
				} catch (error) {
					options.db.exec("ROLLBACK");
					throw error;
				}
				if (!input.autoInspect) {
					send(response, 201, { campaign, checklistItems: items });
					return true;
				}
				// Seamless notice-to-agent auto-inspection loop upon campaign launch:
				// 1. Match existing SBOM inventory within caller's RBAC scope
				const scope = resolveUserScope(principal);
				const matcher =
					options.llm || loadModelLibrary(options.dataDir).roles.matcher ? createLlmSemanticMatcher(llm) : undefined;
				try {
					await matchCampaign({
						campaignId: campaign.id,
						products: extracted?.affectedProducts.map(present) ?? [],
						scopeDescription: extracted?.scopeDescription ?? campaign.scope_summary,
						inventory,
						inspection,
						allowedSystemIds: scope.systemIds,
						allowedComponentIds: scope.componentIds,
						componentScopedSystemIds: scope.componentScopedSystemIds,
						authorizeSystem: (systemId) => assertMatchingSystem(campaign.id, systemId),
						...(matcher ? { semantic: matcher } : {}),
					});
				} catch {
					// Best-effort initial SBOM matching before live agent inspection
				}
				// 2. Dispatch live read-only probes to caller's permitted full-access online Agents
				let autoInspectReport: Awaited<ReturnType<DispatchService["autoInspectCampaign"]>> | null = null;
				let autoInspectSkippedReason: string | undefined;
				if (principal.role === "admin") {
					autoInspectReport = await dispatch.autoInspectCampaign({
						campaignId: campaign.id,
						allowedSystemIds: null,
						assertCanStart: () => {
							assertCampaignCurrent(campaign.id);
						},
						assertCanContinue: (systemId, agentId) => assertAgentCampaignDispatch(campaign.id, systemId, agentId),
						assertCanMatchSystem: (systemId) => {
							const current = assertCampaignCurrent(campaign.id);
							requireFullSystemAccess(current, systemId);
						},
						refreshInventory: true,
						requestedBy: principal.username,
					});
				} else {
					const fullIds = new Set(
						[...(scope.systemIds ?? [])].filter((sysId) => !isComponentRestrictedOnSystem(principal, sysId)),
					);
					if (fullIds.size > 0) {
						autoInspectReport = await dispatch.autoInspectCampaign({
							campaignId: campaign.id,
							allowedSystemIds: fullIds,
							canUseAgent: (agentId) => canManageAgent(principal, agentId),
							assertCanStart: () => {
								assertCampaignCurrent(campaign.id);
							},
							assertCanContinue: (systemId, agentId) => assertAgentCampaignDispatch(campaign.id, systemId, agentId),
							assertCanMatchSystem: (systemId) => {
								const current = assertCampaignCurrent(campaign.id);
								requireFullSystemAccess(current, systemId);
							},
							refreshInventory: true,
							requestedBy: principal.username,
						});
					} else {
						autoInspectSkippedReason = "当前账号仅具备单组件范围权限，已跳过整机终端自动核查";
					}
				}
				const rawMatches = inspection.listImpactMatches(campaign.id, { limit: 200 });
				const safeMatches =
					principal.role === "admin"
						? rawMatches
						: rawMatches
								.map((m) => sanitizeMatchForPrincipal(principal, scope, m))
								.filter((m): m is ImpactMatch => m !== null);
				send(response, 201, {
					campaign,
					checklistItems: inspection.listChecklistItems(campaign.id, { limit: 200 }),
					impactMatches: safeMatches,
					autoInspect: autoInspectReport,
					...(autoInspectSkippedReason ? { autoInspectSkippedReason } : {}),
				});
				return true;
			}
		}
		const campaignId = idPath(pathname, "/api/campaigns");
		if (campaignId && readMethod(request, "GET")) {
			requirePerm(principal, "campaigns:manage", "triage:manage");
			const campaign = requireCampaignAccess(principal, campaignId);
			const scope = resolveUserScope(principal);
			const rawMatches = inspection.listImpactMatches(campaign.id, { limit: 200 });
			const safeMatches =
				principal.role === "admin"
					? rawMatches
					: rawMatches
							.map((m) => sanitizeMatchForPrincipal(principal, scope, m))
							.filter((m): m is ImpactMatch => m !== null);
			send(response, 200, {
				campaign,
				checklistItems: inspection.listChecklistItems(campaign.id, { limit: 200 }),
				impactMatches: safeMatches,
			});
			return true;
		}
		const campaignAction =
			/^\/api\/campaigns\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/(match|matches|auto-inspect|dispatch|dispatches|results|triage|ledger|report)$/.exec(
				pathname,
			);
		if (campaignAction) {
			const campaignActionId = campaignAction[1] ?? "";
			const action = campaignAction[2];
			if (action === "match" && readMethod(request, "POST")) {
				requirePerm(principal, "campaigns:manage");
				const campaign = requireCampaignMutationAccess(principal, campaignActionId);
				const notice = campaign.notice_id ? inspection.notices.get(campaign.notice_id) : undefined;
				const extracted =
					notice && notice.parse_status !== "pending_llm"
						? storedNoticeSchema.parse(JSON.parse(notice.extracted_json) as unknown)
						: null;
				const matcher =
					options.llm || loadModelLibrary(options.dataDir).roles.matcher ? createLlmSemanticMatcher(llm) : undefined;
				const scope = resolveUserScope(principal);
				if (principal.role !== "admin") {
					const existing = collectAll((offset) => inspection.listImpactMatches(campaign.id, { limit: 200, offset }));
					if (
						existing.some(
							(match) =>
								scope.componentScopedSystemIds?.has(match.system_id) && !canDecideEntireMatch(principal, scope, match),
						)
					) {
						throw new BusinessHttpError(403, "仅组件级权限不可覆盖包含其他组件的系统级命中记录");
					}
				}
				let matchCheckpoint: LlmTaskCheckpoint | undefined;
				const matches = await matchCampaign({
					campaignId: campaign.id,
					products: extracted?.affectedProducts.map(present) ?? [],
					scopeDescription: extracted?.scopeDescription ?? campaign.scope_summary,
					inventory,
					inspection,
					allowedSystemIds: scope.systemIds,
					allowedComponentIds: scope.componentIds,
					componentScopedSystemIds: scope.componentScopedSystemIds,
					authorizeSystem: (systemId) => assertMatchingSystem(campaign.id, systemId),
					...(matcher
						? {
								semantic: matcher,
								checkpointDb: options.db,
								checkpointActor: principal.username,
								onCheckpoint: (updated: LlmTaskCheckpoint) => {
									matchCheckpoint = updated;
								},
							}
						: {}),
				});
				const safeMatches =
					principal.role === "admin"
						? matches
						: matches
								.map((m) => sanitizeMatchForPrincipal(principal, scope, m))
								.filter((m): m is ImpactMatch => m !== null);
				send(response, 200, {
					matches: safeMatches,
					...(matchCheckpoint ? { llmCheckpoint: checkpointViewForPrincipal(principal, matchCheckpoint) } : {}),
				});
				return true;
			}
			if (action === "matches" && readMethod(request, "GET")) {
				requirePerm(principal, "campaigns:manage", "triage:manage");
				const campaign = requireCampaignAccess(principal, campaignActionId);
				const paging = page(url);
				const scope = resolveUserScope(principal);
				if (scope.systemIds) {
					const all = collectAll((offset) => inspection.listImpactMatches(campaign.id, { limit: 200, offset }))
						.map((m) => sanitizeMatchForPrincipal(principal, scope, m))
						.filter((m): m is ImpactMatch => m !== null);
					send(response, 200, { matches: all.slice(paging.offset, paging.offset + paging.limit) });
				} else {
					send(response, 200, { matches: inspection.listImpactMatches(campaign.id, paging) });
				}
				return true;
			}
			if (action === "auto-inspect" && readMethod(request, "POST")) {
				requirePerm(principal, "campaigns:manage");
				requireCampaignMutationAccess(principal, campaignActionId);
				const input = z
					.strictObject({
						systemIds: z.array(key).max(200).optional(),
						refreshInventory: z.boolean().optional(),
					})
					.parse(await jsonBody(request));
				// The request may have waited for a slow/incomplete body while an
				// administrator revoked this session, permission, or system grant.
				// Re-resolve authority immediately before dispatching any Agent work.
				const current = options.refreshPrincipal(request);
				if (!current || current.id !== principal.id) {
					throw new BusinessHttpError(403, "当前请求处理期间账号授权已被撤销");
				}
				requirePerm(current, "campaigns:manage");
				const campaign = requireCampaignMutationAccess(current, campaignActionId);
				const scope = resolveUserScope(current);
				let allowedSystemIds: ReadonlySet<string> | null = null;
				if (current.role !== "admin") {
					if (input.systemIds && input.systemIds.length > 0) {
						for (const sysId of input.systemIds) {
							requireFullSystemAccess(current, sysId);
						}
					}
					const fullIds = new Set(
						[...(scope.systemIds ?? [])].filter((sysId) => !isComponentRestrictedOnSystem(current, sysId)),
					);
					if (fullIds.size === 0) {
						throw new BusinessHttpError(403, "当前账号没有具备整机自动核查权限的业务系统");
					}
					allowedSystemIds = fullIds;
				}
				const report = await dispatch.autoInspectCampaign({
					campaignId: campaign.id,
					...(input.systemIds ? { systemIds: input.systemIds } : {}),
					allowedSystemIds,
					...(current.role !== "admin" ? { canUseAgent: (agentId) => canManageAgent(current, agentId) } : {}),
					assertCanStart: () => {
						assertCampaignCurrent(campaign.id);
					},
					assertCanContinue: (systemId, agentId) => assertAgentCampaignDispatch(campaign.id, systemId, agentId),
					assertCanMatchSystem: (systemId) => {
						const current = assertCampaignCurrent(campaign.id);
						requireFullSystemAccess(current, systemId);
					},
					...(input.refreshInventory !== undefined ? { refreshInventory: input.refreshInventory } : {}),
					requestedBy: current.username,
				});
				send(response, 200, report);
				return true;
			}
			if (action === "dispatch" && readMethod(request, "POST")) {
				requirePerm(principal, "campaigns:manage");
				const campaign = requireCampaignMutationAccess(principal, campaignActionId);
				const input = z
					.strictObject({ systemId: key, ownerId: key.optional(), agentId: key.optional() })
					.parse(await jsonBody(request));
				requireFullSystemAccess(principal, input.systemId);
				if (input.agentId && !canManageAgent(principal, input.agentId)) {
					throw new BusinessHttpError(403, "仅管理员或已完整分配该系统终端的账号可指定此检查端派单");
				}
				if (input.ownerId) {
					const owner = inventory.getOwner(input.ownerId);
					if (!owner || owner.systemId !== input.systemId) {
						throw new BusinessHttpError(403, "责任人与目标业务系统不匹配");
					}
				}
				let sent: Awaited<ReturnType<DispatchService["createAndSend"]>>;
				try {
					sent = await dispatch.createAndSend({
						...present({ campaignId: campaign.id, ...input }),
						requestedBy: principal.username,
						...(principal.role !== "admin" ? { canUseAgent: (agentId) => canManageAgent(principal, agentId) } : {}),
						assertCanContinue: (agentId) => {
							const current = requireUnchangedAuthorization();
							requirePerm(current, "campaigns:manage");
							requireCampaignMutationAccess(current, campaign.id);
							requireFullSystemAccess(current, input.systemId);
							if (agentId && (!canManageAgent(current, agentId) || !agentStillBoundToSystem(agentId, input.systemId))) {
								throw new BusinessHttpError(403, "当前账号无权对该系统检查端继续派单");
							}
						},
					});
				} catch (error) {
					if (error instanceof Error && /Campaign|System|Agent|owner|dispatched|deadline/.test(error.message))
						throw new BusinessHttpError(409, error.message);
					throw error;
				}
				send(response, 201, { ...sent, dispatch: sanitizeDispatch(sent.dispatch) });
				return true;
			}
			if (action === "dispatches" && readMethod(request, "GET")) {
				requirePerm(principal, "campaigns:manage", "triage:manage");
				const campaign = requireCampaignAccess(principal, campaignActionId);
				const paging = page(url);
				const scope = resolveUserScope(principal);
				if (scope.systemIds) {
					const all = collectAll((offset) => inspection.listDispatches(campaign.id, { limit: 200, offset }))
						.filter((d) => scope.systemIds?.has(d.system_id) && !scope.componentScopedSystemIds?.has(d.system_id))
						.map(sanitizeDispatch);
					send(response, 200, { dispatches: all.slice(paging.offset, paging.offset + paging.limit) });
				} else {
					send(response, 200, { dispatches: inspection.listDispatches(campaign.id, paging).map(sanitizeDispatch) });
				}
				return true;
			}
			if (action === "results" && readMethod(request, "GET")) {
				requirePerm(principal, "triage:manage", "campaigns:manage", ...REMEDIATION_VIEW_PERMS);
				const campaign = requireCampaignAccess(principal, campaignActionId);
				const paging = page(url);
				const scope = resolveUserScope(principal);
				if (scope.systemIds) {
					const all = collectAll((offset) => inspection.listResults(campaign.id, { limit: 200, offset })).filter(
						(r) => scope.systemIds?.has(r.system_id) && !scope.componentScopedSystemIds?.has(r.system_id),
					);
					send(response, 200, { results: all.slice(paging.offset, paging.offset + paging.limit) });
				} else {
					send(response, 200, { results: inspection.listResults(campaign.id, paging) });
				}
				return true;
			}
			if (action === "triage" && readMethod(request, "POST")) {
				requirePerm(principal, "triage:manage");
				const campaign = requireCampaignMutationAccess(principal, campaignActionId);
				const reviewer = options.llm || loadModelLibrary(options.dataDir).roles.triage ? llm : undefined;
				const scope = resolveUserScope(principal);
				const fullSystemIds =
					principal.role === "admin"
						? null
						: new Set([...(scope.systemIds ?? [])].filter((sid) => !scope.componentScopedSystemIds?.has(sid)));
				if (fullSystemIds?.size === 0) {
					throw new BusinessHttpError(403, "当前账号没有可研判整系统结果的业务系统");
				}
				let triageCheckpoint: LlmTaskCheckpoint | undefined;
				const merged = await triageCampaign({
					campaignId: campaign.id,
					inspection,
					inventory,
					allowedSystemIds: fullSystemIds,
					allowedComponentIds: scope.componentIds,
					componentScopedSystemIds: scope.componentScopedSystemIds,
					authorizeSystem: (systemId) => {
						const current = requireUnchangedAuthorization();
						requirePerm(current, "triage:manage");
						requireCampaignMutationAccess(current, campaign.id);
						requireFullSystemAccess(current, systemId);
					},
					...(reviewer
						? {
								llm: reviewer,
								checkpointDb: options.db,
								checkpointActor: principal.username,
								onCheckpoint: (updated: LlmTaskCheckpoint) => {
									triageCheckpoint = updated;
								},
							}
						: {}),
				});
				send(response, 200, {
					results: merged,
					...(triageCheckpoint ? { llmCheckpoint: checkpointViewForPrincipal(principal, triageCheckpoint) } : {}),
				});
				return true;
			}
			if (action === "ledger" && readMethod(request, "GET")) {
				requirePerm(principal, "triage:manage", "reports:read", "reports:write");
				const campaign = requireCampaignAccess(principal, campaignActionId);
				const scope = resolveUserScope(principal);
				const fullSystemIds =
					principal.role === "admin"
						? null
						: new Set([...(scope.systemIds ?? [])].filter((sid) => !scope.componentScopedSystemIds?.has(sid)));
				if (
					principal.role !== "admin" &&
					(scope.componentScopedSystemIds?.size ?? 0) > 0 &&
					(fullSystemIds?.size ?? 0) === 0
				) {
					throw new BusinessHttpError(403, "仅组件级权限不可导出整机排查台账");
				}
				const includeAgentAudit = principal.role === "admin" || principal.permissions.includes("exit_audit:read");
				const allowedAgentIds = includeAgentAudit ? resolveAllowedAgentIds(principal) : new Set<string>();
				const data = await exportInspectionLedger({
					campaignId: campaign.id,
					inventory,
					inspection,
					agents: options.agentStore,
					allowedSystemIds: fullSystemIds,
					includeAgentAudit,
					allowedAgentIds,
				});
				const current = requireUnchangedAuthorization();
				requireCampaignAccess(current, campaign.id);
				if (allowedAgentIds && [...allowedAgentIds].some((agentId) => !canAccessAgent(current, agentId))) {
					throw new BusinessHttpError(403, "生成台账期间终端所属系统授权已变更");
				}
				binary(
					response,
					data,
					"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
					`inspection-${campaign.id}.xlsx`,
				);
				return true;
			}
			if (action === "report" && readMethod(request, "POST")) {
				requirePerm(principal, "reports:write");
				const campaign = requireCampaignMutationAccess(principal, campaignActionId);
				const narrator = options.llm || loadModelLibrary(options.dataDir).roles.reporter ? llm : undefined;
				const scope = resolveUserScope(principal);
				let reportCheckpoint: LlmTaskCheckpoint | undefined;
				const archived = await archiveInspectionSummary({
					campaignId: campaign.id,
					inventory,
					inspection,
					reports,
					agents: options.agentStore,
					createdBy: principal.username,
					createdByRole: principal.role,
					allowedSystemIds: scope.systemIds,
					allowedComponentIds: scope.componentIds,
					componentScopedSystemIds: scope.componentScopedSystemIds,
					allowedNoticeIds: allowedNoticeIdsForIssues(principal),
					authorizeBeforePersist: (systemIds) => {
						const current = requireUnchangedAuthorization();
						requirePerm(current, "reports:write");
						requireCampaignMutationAccess(current, campaign.id);
						for (const systemId of systemIds) requireSystemAccess(current, systemId);
					},
					...(narrator
						? {
								llm: narrator,
								checkpointDb: options.db,
								onCheckpoint: (updated: LlmTaskCheckpoint) => {
									reportCheckpoint = updated;
								},
							}
						: {}),
				});
				send(response, 201, {
					...archived,
					...(reportCheckpoint ? { llmCheckpoint: checkpointViewForPrincipal(principal, reportCheckpoint) } : {}),
				});
				return true;
			}
		}
		const matchDecision =
			/^\/api\/campaigns\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/matches\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/decision$/.exec(
				pathname,
			);
		if (matchDecision && readMethod(request, "POST")) {
			requirePerm(principal, "campaigns:manage");
			const targetCampaign = requireCampaignMutationAccess(principal, matchDecision[1] ?? "");
			const rawMatch = inspection.impactMatches.get(matchDecision[2] ?? "");
			const match = scopedLookup(
				principal,
				rawMatch && rawMatch.campaign_id === targetCampaign.id ? rawMatch : undefined,
				(m) => m.system_id,
				"Impact match",
			);
			const scope = resolveUserScope(principal);
			if (
				principal.role !== "admin" &&
				(!sanitizeMatchForPrincipal(principal, scope, match) || !canDecideEntireMatch(principal, scope, match))
			) {
				throw new BusinessHttpError(403, "管理员尚未将该命中组件分配给当前账号");
			}
			const input = z
				.strictObject({ decision: z.enum(["pending", "confirmed_in", "confirmed_out"]) })
				.parse(await jsonBody(request));
			if (
				principal.role !== "admin" &&
				scope.componentScopedSystemIds?.has(match.system_id) &&
				input.decision === "confirmed_out"
			) {
				throw new BusinessHttpError(403, "仅组件级权限不可将整套业务系统标记为不涉及");
			}
			const updated = found(
				inspection.impactMatches.update(match.id, { operator_decision: input.decision }),
				"Impact match",
			);
			const safeUpdated =
				principal.role === "admin" ? updated : (sanitizeMatchForPrincipal(principal, scope, updated) ?? updated);
			send(response, 200, safeUpdated);
			return true;
		}
		const finalId = /^\/api\/results\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/finalize$/.exec(pathname)?.[1];
		if (finalId && readMethod(request, "POST")) {
			requirePerm(principal, "triage:manage");
			const targetResult = scopedLookup(
				principal,
				inspection.results.get(finalId),
				(r) => r.system_id,
				"Inspection result",
			);
			requireFullSystemAccess(principal, targetResult.system_id);
			requireCampaignAccess(principal, targetResult.campaign_id);
			const input = z.strictObject({ verdict: z.enum(["hit", "clear", "na", "error"]) }).parse(await jsonBody(request));
			const result = await finalizeTriage({
				inspection,
				resultId: finalId,
				verdict: input.verdict,
				reviewer: admin,
				onFinalHit: (final) => {
					remediation.createFromFinalHit(final);
				},
			});
			send(response, 200, result);
			return true;
		}
		if (pathname === "/api/reports" && readMethod(request, "GET")) {
			requirePerm(principal, "reports:read", "reports:write");
			const paging = page(url);
			if (principal.role === "admin") {
				send(response, 200, { reports: reports.list(paging) });
			} else {
				const ctx = buildAccessContext(principal);
				const visible = collectAll((offset) => reports.list({ limit: 200, offset })).filter((r) =>
					canAccessReport(principal, r, false, ctx),
				);
				send(response, 200, { reports: visible.slice(paging.offset, paging.offset + paging.limit) });
			}
			return true;
		}
		const reportId = idPath(pathname, "/api/reports");
		if (reportId && readMethod(request, "PATCH")) {
			requirePerm(principal, "reports:write");
			const targetReport = reports.get(reportId);
			if (principal.role === "admin") {
				found(targetReport, "Report");
			} else if (!targetReport || !canAccessReport(principal, targetReport, true)) {
				throw new BusinessHttpError(403, "仅管理员或报告创建人可修订该报告");
			}
			const input = z
				.strictObject({
					title: z.string().trim().min(1).max(256).optional(),
					markdown_content: z
						.string()
						.max(1024 * 1024)
						.optional(),
				})
				.refine((value) => value.title !== undefined || value.markdown_content !== undefined)
				.parse(await jsonBody(request, 2 * 1024 * 1024));
			send(
				response,
				200,
				found(
					reports.update(reportId, {
						...(input.title !== undefined ? { title: input.title } : {}),
						...(input.markdown_content !== undefined
							? {
									markdown_content: input.markdown_content,
									html_content: renderSafeMarkdown(input.markdown_content),
								}
							: {}),
					}),
					"Report",
				),
			);
			return true;
		}
		if (reportId && readMethod(request, "GET")) {
			requirePerm(principal, "reports:read", "reports:write");
			const targetReport = reports.get(reportId);
			if (principal.role === "admin") {
				send(response, 200, found(targetReport, "Report"));
			} else if (!targetReport || !canAccessReport(principal, targetReport, false)) {
				throw new BusinessHttpError(403, "无权查看包含未分配业务系统的报告");
			} else {
				send(response, 200, targetReport);
			}
			return true;
		}
		const reportExport = /^\/api\/reports\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/export$/.exec(pathname);
		if (reportExport && (readMethod(request, "GET") || readMethod(request, "POST"))) {
			requirePerm(principal, "reports:read", "reports:write");
			const rawReport = reports.get(reportExport[1] ?? "");
			let report: NonNullable<typeof rawReport>;
			if (principal.role === "admin") {
				report = found(rawReport, "Report");
			} else if (!rawReport || !canAccessReport(principal, rawReport, false)) {
				throw new BusinessHttpError(403, "无权导出包含未分配业务系统的报告");
			} else {
				report = rawReport;
			}
			let format: "docx" | "xlsx" = "docx";
			let exportTitle = report.title;
			let exportMarkdown = report.markdown_content;
			if (readMethod(request, "GET")) {
				format = z.enum(["docx", "xlsx"]).parse(url.searchParams.get("format") ?? "docx");
			} else {
				const input = z
					.strictObject({
						format: z.enum(["docx", "xlsx"]),
						title: z.string().trim().min(1).max(256).optional(),
						markdown_content: z
							.string()
							.max(1024 * 1024)
							.optional(),
					})
					.parse(await jsonBody(request, 2 * 1024 * 1024));
				format = input.format;
				if (input.title !== undefined || input.markdown_content !== undefined) {
					if (!hasAnyPermission(principal, ["reports:write"]) || !canAccessReport(principal, report, true)) {
						throw new BusinessHttpError(403, "仅管理员或报告创建人可自定义导出修订内容");
					}
					if (input.title !== undefined) exportTitle = input.title;
					if (input.markdown_content !== undefined) exportMarkdown = input.markdown_content;
				}
			}
			const exportInput = {
				id: report.id,
				title: exportTitle,
				markdownContent: exportMarkdown,
				createdBy: report.created_by,
				createdAt: report.created_at,
			};
			if (format === "xlsx") {
				const data = await exportReportAsXlsx(exportInput);
				requireUnchangedAuthorization();
				if (!canAccessReport(principal, found(reports.get(report.id), "Report"), false)) {
					throw new BusinessHttpError(403, "无权导出包含未分配业务系统的报告");
				}
				binary(
					response,
					data,
					"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
					`${exportTitle}.xlsx`,
				);
			} else {
				const data = exportReportAsDocx(exportInput);
				binary(
					response,
					data,
					"application/vnd.openxmlformats-officedocument.wordprocessingml.document",
					`${exportTitle}.docx`,
				);
			}
			return true;
		}
		const adminEvidence = /^\/api\/dispatches\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/evidence\/([0-9a-f-]{36})$/.exec(
			pathname,
		);
		if (adminEvidence && readMethod(request, "GET")) {
			requirePerm(
				principal,
				"campaigns:manage",
				"triage:manage",
				"remediation:read",
				"remediation:finalize",
				"remediation:resolve",
				"remediation:manage",
			);
			const dispatchId = adminEvidence[1] ?? "";
			const targetDispatch = scopedLookup(
				principal,
				inspection.dispatches.get(dispatchId),
				(d) => d.system_id,
				"Dispatch",
			);
			requireFullSystemAccess(principal, targetDispatch.system_id);
			requireCampaignAccess(principal, targetDispatch.campaign_id);
			try {
				const evidence = dispatch.readEvidenceForAdmin(dispatchId, adminEvidence[2] ?? "");
				binary(response, evidence.bytes, evidence.file.mediaType);
			} catch {
				throw new BusinessHttpError(404, "Evidence not found");
			}
			return true;
		}
		if (pathname === "/api/remediation") {
			if (readMethod(request, "GET")) {
				requirePerm(principal, ...REMEDIATION_VIEW_PERMS);
				const campaignId = url.searchParams.get("campaignId");
				const parsedCampaign = campaignId ? key.parse(campaignId) : undefined;
				if (parsedCampaign) requireCampaignAccess(principal, parsedCampaign);
				const paging = page(url);
				const ctx = buildAccessContext(principal);
				const scope = ctx.scope;
				if (scope.systemIds) {
					const allowedCamps = visibleCampaignIds(principal, ctx);
					const all = parsedCampaign
						? collectAll((offset) => inspection.listRemediationTasks(parsedCampaign, { limit: 200, offset }))
						: collectAll((offset) => inspection.remediationTasks.list({ limit: 200, offset }));
					const visible = all.filter(
						(task) =>
							scope.systemIds?.has(task.system_id) &&
							!scope.componentScopedSystemIds?.has(task.system_id) &&
							(!allowedCamps || allowedCamps.has(task.campaign_id)),
					);
					send(response, 200, { tasks: visible.slice(paging.offset, paging.offset + paging.limit) });
				} else {
					const tasks = parsedCampaign
						? inspection.listRemediationTasks(parsedCampaign, paging)
						: inspection.remediationTasks.list(paging);
					send(response, 200, { tasks });
				}
				return true;
			}
		}
		if (pathname === "/api/remediation/progress" && readMethod(request, "GET")) {
			requirePerm(principal, ...REMEDIATION_VIEW_PERMS);
			const campaignId = url.searchParams.get("campaignId");
			const parsedCampaign = campaignId ? key.parse(campaignId) : undefined;
			if (parsedCampaign) requireCampaignAccess(principal, parsedCampaign);
			send(response, 200, scopedProgress(principal, parsedCampaign));
			return true;
		}
		if (pathname === "/api/remediation/queue" && readMethod(request, "GET")) {
			requirePerm(principal, ...REMEDIATION_VIEW_PERMS);
			const campaignId = url.searchParams.get("campaignId");
			const parsedCampaign = campaignId ? key.parse(campaignId) : undefined;
			if (parsedCampaign) requireCampaignAccess(principal, parsedCampaign);
			const ctx = buildAccessContext(principal);
			const scope = ctx.scope;
			const allowedCamps = visibleCampaignIds(principal, ctx);
			const queued = remediation.manualInterventionQueue(parsedCampaign);
			send(response, 200, {
				tasks: scope.systemIds
					? queued.filter(
							(task) =>
								scope.systemIds?.has(task.system_id) &&
								!scope.componentScopedSystemIds?.has(task.system_id) &&
								(!allowedCamps || allowedCamps.has(task.campaign_id)),
						)
					: queued,
			});
			return true;
		}
		if (pathname === "/api/remediation/scan" && readMethod(request, "POST")) {
			requirePerm(principal, "remediation:scan", "remediation:manage");
			const ctx = buildAccessContext(principal);
			const scope = ctx.scope;
			const allowedCamps = visibleCampaignIds(principal, ctx);
			const fullRetestSystems =
				principal.role === "admin"
					? null
					: new Set([...(scope.systemIds ?? [])].filter((sid) => !isComponentRestrictedOnSystem(principal, sid)));
			const canUseRemediationAgent =
				principal.role === "admin" ? undefined : (agentId: string) => canManageAgent(principal, agentId);
			send(
				response,
				200,
				await remediation.scan(
					Date.now(),
					fullRetestSystems,
					allowedCamps,
					fullRetestSystems,
					(taskId, agentId) => {
						assertRemediationCurrent(taskId, "remediation:scan", agentId);
					},
					canUseRemediationAgent,
				),
			);
			return true;
		}
		const taskId = idPath(pathname, "/api/remediation");
		if (taskId && readMethod(request, "GET")) {
			requirePerm(principal, ...REMEDIATION_VIEW_PERMS);
			const task = scopedLookup(
				principal,
				inspection.remediationTasks.get(taskId),
				(t) => t.system_id,
				"Remediation task",
			);
			requireFullSystemAccess(principal, task.system_id);
			requireCampaignAccess(principal, task.campaign_id);
			send(response, 200, {
				task,
				logs: inspection.listRemediationLogs(taskId, page(url)),
			});
			return true;
		}
		const taskAction =
			/^\/api\/remediation\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/(submit|dispute|escalate|retest|finalize|resolve)$/.exec(
				pathname,
			);
		if (taskAction && readMethod(request, "POST")) {
			const actionName = taskAction[2] as "submit" | "dispute" | "escalate" | "retest" | "finalize" | "resolve";
			if (actionName === "finalize" || actionName === "resolve") requireAdminRole(principal);
			const actionPermissionMap: Record<typeof actionName, UserPermission> = {
				submit: "remediation:submit",
				dispute: "remediation:dispute",
				escalate: "remediation:escalate",
				retest: "remediation:retest",
				finalize: "remediation:finalize",
				resolve: "remediation:resolve",
			};
			requirePerm(principal, actionPermissionMap[actionName], "remediation:manage");
			const taskId = taskAction[1] ?? "";
			const task = scopedLookup(
				principal,
				inspection.remediationTasks.get(taskId),
				(t) => t.system_id,
				"Remediation task",
			);
			requireFullSystemAccess(principal, task.system_id);
			requireCampaignAccess(principal, task.campaign_id);
			try {
				if (actionName === "submit") {
					const input = z.strictObject({ ownerId: key, note: note.min(1) }).parse(await jsonBody(request));
					const owner = inventory.getOwner(input.ownerId);
					if (!owner || owner.systemId !== task.system_id) {
						throw new BusinessHttpError(403, "责任人与当前整改任务所属系统不匹配");
					}
					send(
						response,
						200,
						await remediation.submitRemediation(
							taskId,
							input.ownerId,
							input.note,
							(currentTaskId, agentId) => {
								assertRemediationCurrent(currentTaskId, "remediation:submit", agentId);
							},
							principal.role === "admin" ? undefined : (agentId) => canManageAgent(principal, agentId),
							principal.username,
						),
					);
					return true;
				}
				if (actionName === "dispute") {
					const input = z
						.strictObject({ ownerId: key, reason: z.string().min(1).max(2048) })
						.parse(await jsonBody(request));
					const owner = inventory.getOwner(input.ownerId);
					if (!owner || owner.systemId !== task.system_id) {
						throw new BusinessHttpError(403, "责任人与当前整改任务所属系统不匹配");
					}
					send(response, 200, remediation.dispute(taskId, input.ownerId, input.reason));
					return true;
				}
				if (actionName === "escalate") {
					const input = z.strictObject({ reason: z.string().min(1).max(2048) }).parse(await jsonBody(request));
					send(response, 200, remediation.escalate(taskId, admin, input.reason));
					return true;
				}
				if (actionName === "retest") {
					send(
						response,
						200,
						await remediation.retest(
							taskId,
							(currentTaskId, agentId) => {
								assertRemediationCurrent(currentTaskId, "remediation:retest", agentId);
							},
							principal.role === "admin" ? undefined : (agentId) => canManageAgent(principal, agentId),
							principal.username,
						),
					);
					return true;
				}
				if (actionName === "finalize") {
					const input = z
						.strictObject({ verdict: z.enum(["verified_closed", "reopen"]), reason: z.string().min(1).max(2048) })
						.parse(await jsonBody(request));
					send(response, 200, remediation.finalizeRetest(taskId, admin, input.verdict, input.reason));
					return true;
				}
				if (actionName === "resolve") {
					const input = z
						.strictObject({ verdict: z.enum(["open", "accepted_risk"]), reason: z.string().min(1).max(2048) })
						.parse(await jsonBody(request));
					send(response, 200, remediation.resolveIntervention(taskId, admin, input.verdict, input.reason));
					return true;
				}
			} catch (error) {
				if (error instanceof BusinessHttpError || error instanceof z.ZodError) throw error;
				throw new BusinessHttpError(409, error instanceof Error ? error.message : "整改状态流转失败");
			}
		}
		return false;
	}
	return {
		handlePublic,
		handleAdmin,
		resolveAllowedAgentIds,
		resolveAllowedSystemIds: (principal: AuthPrincipal) => resolveUserScope(principal).systemIds,
		canAccessAgent,
		canManageAgent,
		canManageAgentToken,
		canAccessSystem,
		canManageSystem,
		authorizeJobReplay,
		applyDurableJobResult,
		reconcilePartialInventoryStages,
		enrichPrincipalScope,
		close: () => remediation.close(),
		inventory,
		inspection,
		reports,
		dispatch,
		remediation,
		llm,
	};
}
