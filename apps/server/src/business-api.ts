/** Independent inspection HTTP API: one SQLite database, no legacy project or executor routes. */
import { randomUUID } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { DatabaseSync } from "node:sqlite";
import { z } from "zod";
import type { createAgentStore } from "./agent-store.js";
import { DispatchService } from "./agents/dispatch-service.js";
import { createNotice, storedNoticeSchema } from "./agents/notice-extractor.js";
import { RemediationService } from "./agents/remediation-cron.js";
import { archiveInspectionSummary, exportInspectionLedger, renderSafeMarkdown } from "./agents/report-exporter.js";
import { importRuleBundle } from "./agents/rules-bundle.js";
import { createLlmSemanticMatcher, importSbomDocument, ingestAgentSbom, matchCampaign } from "./agents/sbom-matcher.js";
import { finalizeTriage, triageCampaign } from "./agents/triage-engine.js";
import type { AgentGateway } from "./endpoint/agent-gateway.js";
import { sendImNotification } from "./im/notify-app.js";
import type { ImRecipient } from "./im/notify-webhook.js";
import { createInspectionStore } from "./inspection-store.js";
import { createInventoryStore } from "./inventory-store.js";
import type { StructuredLlm } from "./llm/llm-client.js";
import { LlmClient } from "./llm/llm-client.js";
import { loadModelLibrary, modelLibraryView, normalizeModelLibrary, saveModelLibrary } from "./llm/model-library.js";
import { createReportStore } from "./report-store.js";

const key = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$/);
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
const ruleSchema = z.strictObject({
	id: key.optional(),
	category: short,
	title: short,
	description: note,
	probeKey: z.enum(["process_cmdlines", "service_version", "config_grep", "port_listen_check"]).nullable(),
	tags: z.array(z.string().min(1).max(80)).max(32),
});
const checklistSchema = z.strictObject({
	title: short,
	category: short,
	requirement: note,
	fillGuide: note,
	mappedRuleId: key.nullable().optional(),
	probeKey: z.enum(["process_cmdlines", "service_version", "config_grep", "port_listen_check"]).nullable().optional(),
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
});
const scopes = z
	.array(z.enum(["os_pkg", "java_jar", "python_pip", "node_npm", "ports_procs"]))
	.min(1)
	.max(5);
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
	});
	response.end(JSON.stringify(value));
}
async function bytes(request: IncomingMessage, max: number): Promise<Buffer> {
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
async function jsonBody(request: IncomingMessage, max = 1024 * 1024): Promise<unknown> {
	if (!request.headers["content-type"]?.startsWith("application/json"))
		throw new BusinessHttpError(415, "Expected application/json");
	try {
		return JSON.parse((await bytes(request, max)).toString("utf8")) as unknown;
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
function binary(response: ServerResponse, data: Buffer, type: string, filename?: string): void {
	response.writeHead(200, {
		"content-type": type,
		"content-length": data.length,
		"cache-control": "no-store",
		"x-content-type-options": "nosniff",
		...(filename ? { "content-disposition": `attachment; filename="${filename}"` } : {}),
	});
	response.end(data);
}

export interface BusinessApiOptions {
	db: DatabaseSync;
	dataDir: string;
	fillBaseUrl: () => string;
	gateway: AgentGateway;
	agentStore: ReturnType<typeof createAgentStore>;
	llm?: StructuredLlm;
}

export function createBusinessApi(options: BusinessApiOptions) {
	const inventory = createInventoryStore(options.db);
	const inspection = createInspectionStore(options.db);
	const reports = createReportStore(options.db);
	const llm = options.llm ?? new LlmClient(options.dataDir);
	const dispatch = new DispatchService({
		db: options.db,
		dataDir: options.dataDir,
		inventory,
		inspection,
		fillBaseUrl: options.fillBaseUrl,
		agent: options.gateway,
	});
	const remediation = new RemediationService(inspection, inventory, {
		gateway: options.gateway,
		notify: async ({ task, kind, recipients }) => {
			let queued = false;
			const errors: string[] = [];
			for (const owner of recipients) {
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
				);
				queued ||= delivery.queued || !!delivery.error;
				if (delivery.error) errors.push(delivery.error);
			}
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
				send(response, 201, dispatch.submitFill(token, await jsonBody(request)));
				return true;
			}
			if (readMethod(request, "POST") && match[2] === "evidence" && !match[3]) {
				const type = (request.headers["content-type"] ?? "").split(";")[0]?.trim() ?? "";
				send(response, 201, dispatch.uploadEvidence(token, await bytes(request, 8 * 1024 * 1024), type));
				return true;
			}
			if (readMethod(request, "GET") && match[2] === "evidence" && match[3]) {
				const evidence = dispatch.readEvidence(token, match[3]);
				binary(response, evidence.bytes, evidence.file.mediaType);
				return true;
			}
			if (readMethod(request, "POST") && match[2] === "dispute" && !match[3]) {
				const input = z.strictObject({ reason: z.string().trim().min(1).max(2048) }).parse(await jsonBody(request));
				send(response, 200, { dispatch: dispatch.raiseDispute(token, input.reason) });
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

	async function handleAdmin(
		request: IncomingMessage,
		response: ServerResponse,
		pathname: string,
		url: URL,
		admin: string,
	): Promise<boolean> {
		if (pathname === "/api/models" && readMethod(request, "GET")) {
			send(response, 200, modelLibraryView(loadModelLibrary(options.dataDir)));
			return true;
		}
		if (pathname === "/api/models" && readMethod(request, "PUT")) {
			saveModelLibrary(options.dataDir, normalizeModelLibrary(await jsonBody(request)));
			send(response, 200, modelLibraryView(loadModelLibrary(options.dataDir)));
			return true;
		}
		if (pathname === "/api/inventory/systems") {
			if (readMethod(request, "GET")) {
				send(response, 200, { systems: inventory.listSystems(page(url)) });
				return true;
			}
			if (readMethod(request, "POST")) {
				send(response, 201, inventory.createSystem(present(systemSchema.parse(await jsonBody(request)))));
				return true;
			}
		}
		const systemId = idPath(pathname, "/api/inventory/systems");
		if (systemId) {
			if (readMethod(request, "GET")) {
				send(response, 200, found(inventory.getSystem(systemId), "System"));
				return true;
			}
			if (readMethod(request, "PATCH")) {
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
				send(response, 200, { deleted: inventory.deleteSystem(systemId) });
				return true;
			}
		}
		const child =
			/^\/api\/inventory\/systems\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/(owners|assets|sbom)(?:\/(collect))?$/.exec(
				pathname,
			);
		if (child) {
			const systemId = child[1] ?? "";
			found(inventory.getSystem(systemId), "System");
			if (child[2] === "owners" && !child[3]) {
				if (readMethod(request, "GET")) {
					send(response, 200, { owners: inventory.listOwners(systemId, page(url)) });
					return true;
				}
				if (readMethod(request, "POST")) {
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
					send(response, 200, { assets: inventory.listAssets(systemId, page(url)) });
					return true;
				}
				if (readMethod(request, "POST")) {
					send(
						response,
						201,
						inventory.createAsset({ systemId, ...present(assetSchema.parse(await jsonBody(request))) }),
					);
					return true;
				}
			}
			if (child[2] === "sbom" && !child[3]) {
				if (readMethod(request, "GET")) {
					send(response, 200, { components: inventory.listComponents(systemId, page(url)) });
					return true;
				}
				if (readMethod(request, "POST")) {
					let components: ReturnType<typeof importSbomDocument>;
					try {
						components = importSbomDocument(inventory, systemId, await jsonBody(request, 32 * 1024 * 1024));
					} catch (error) {
						if (error instanceof BusinessHttpError || error instanceof z.ZodError) throw error;
						throw new BusinessHttpError(400, "Expected valid CycloneDX or SPDX JSON");
					}
					send(response, 201, {
						components,
					});
					return true;
				}
			}
			if (child[2] === "sbom" && child[3] === "collect" && readMethod(request, "POST")) {
				const input = z.strictObject({ agentId: key, scopes: scopes.optional() }).parse(await jsonBody(request));
				const components = await ingestAgentSbom({
					inventory,
					systemId,
					agentId: input.agentId,
					gateway: options.gateway,
					...(input.scopes ? { scopes: input.scopes } : {}),
				});
				send(response, 201, { components });
				return true;
			}
		}
		const ownerId = idPath(pathname, "/api/inventory/owners");
		if (ownerId) {
			if (readMethod(request, "GET")) {
				send(response, 200, found(inventory.getOwner(ownerId), "Owner"));
				return true;
			}
			if (readMethod(request, "PATCH")) {
				send(
					response,
					200,
					found(inventory.updateOwner(ownerId, present(ownerSchema.partial().parse(await jsonBody(request)))), "Owner"),
				);
				return true;
			}
			if (readMethod(request, "DELETE")) {
				send(response, 200, { deleted: inventory.deleteOwner(ownerId) });
				return true;
			}
		}
		const assetId = idPath(pathname, "/api/inventory/assets");
		if (assetId) {
			if (readMethod(request, "GET")) {
				send(response, 200, found(inventory.getAsset(assetId), "Asset"));
				return true;
			}
			if (readMethod(request, "PATCH")) {
				send(
					response,
					200,
					found(inventory.updateAsset(assetId, present(assetSchema.partial().parse(await jsonBody(request)))), "Asset"),
				);
				return true;
			}
			if (readMethod(request, "DELETE")) {
				send(response, 200, { deleted: inventory.deleteAsset(assetId) });
				return true;
			}
		}
		const componentId = idPath(pathname, "/api/inventory/components");
		if (componentId) {
			if (readMethod(request, "GET")) {
				send(response, 200, found(inventory.getComponent(componentId), "Component"));
				return true;
			}
			if (readMethod(request, "DELETE")) {
				send(response, 200, { deleted: inventory.deleteComponent(componentId) });
				return true;
			}
		}
		if (pathname === "/api/rules/import-bundle" && readMethod(request, "POST")) {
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
				send(response, 200, { rules: inspection.rules.list(page(url)) });
				return true;
			}
			if (readMethod(request, "POST")) {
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
				send(response, 200, found(inspection.rules.get(ruleId), "Rule"));
				return true;
			}
			if (readMethod(request, "DELETE")) {
				send(response, 200, { deleted: inspection.rules.delete(ruleId) });
				return true;
			}
		}
		if (pathname === "/api/notices") {
			if (readMethod(request, "GET")) {
				send(response, 200, { notices: inspection.notices.list(page(url)) });
				return true;
			}
			if (readMethod(request, "POST")) {
				const filename = z.string().min(1).max(255).parse(request.headers["x-filename"]);
				const source = await bytes(request, 16 * 1024 * 1024);
				let created: Awaited<ReturnType<typeof createNotice>>;
				try {
					created = await createNotice(
						options.db,
						options.dataDir,
						llm,
						{ filename, data: source },
						{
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
				send(response, 201, created);
				return true;
			}
		}
		const noticeId = idPath(pathname, "/api/notices");
		if (noticeId && readMethod(request, "GET")) {
			send(response, 200, found(inspection.notices.get(noticeId), "Notice"));
			return true;
		}
		if (pathname === "/api/campaigns") {
			if (readMethod(request, "GET")) {
				send(response, 200, { campaigns: inspection.campaigns.list(page(url)) });
				return true;
			}
			if (readMethod(request, "POST")) {
				const input = campaignSchema.parse(await jsonBody(request));
				if (input.deadlineAt <= Date.now()) throw new BusinessHttpError(400, "Campaign deadline must be in the future");
				const notice = input.noticeId ? found(inspection.notices.get(input.noticeId), "Notice") : null;
				const extracted = notice ? storedNoticeSchema.parse(JSON.parse(notice.extracted_json) as unknown) : null;
				const entries =
					input.checklistItems ??
					extracted?.checklistItems.map((item) => ({
						title: item.title,
						category: item.category,
						requirement: item.requirement,
						fillGuide: item.fillGuide,
						...(item.mappedRuleId ? { mappedRuleId: item.mappedRuleId } : {}),
						...(item.suggestedProbeKey &&
						["process_cmdlines", "service_version", "config_grep", "port_listen_check"].includes(item.suggestedProbeKey)
							? { probeKey: item.suggestedProbeKey }
							: {}),
						requiredEvidence: item.requiredEvidence,
					}));
				if (!entries?.length) throw new BusinessHttpError(400, "Campaign checklist required");
				const checklist = z.array(checklistSchema).min(1).max(200).parse(entries);
				const now = Date.now();
				options.db.exec("BEGIN IMMEDIATE");
				try {
					const campaign = inspection.campaigns.create({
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
					const items = checklist.map((item, index) =>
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
					send(response, 201, { campaign, checklistItems: items });
				} catch (error) {
					options.db.exec("ROLLBACK");
					throw error;
				}
				return true;
			}
		}
		const campaignId = idPath(pathname, "/api/campaigns");
		if (campaignId && readMethod(request, "GET")) {
			const campaign = found(inspection.campaigns.get(campaignId), "Campaign");
			send(response, 200, {
				campaign,
				checklistItems: inspection.listChecklistItems(campaign.id, { limit: 200 }),
				impactMatches: inspection.listImpactMatches(campaign.id, { limit: 200 }),
			});
			return true;
		}
		const campaignAction =
			/^\/api\/campaigns\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/(match|matches|dispatch|dispatches|results|triage|ledger|report)$/.exec(
				pathname,
			);
		if (campaignAction) {
			const campaign = found(inspection.campaigns.get(campaignAction[1] ?? ""), "Campaign");
			const action = campaignAction[2];
			if (action === "match" && readMethod(request, "POST")) {
				const notice = campaign.notice_id ? inspection.notices.get(campaign.notice_id) : undefined;
				const extracted = notice ? storedNoticeSchema.parse(JSON.parse(notice.extracted_json) as unknown) : null;
				const matcher =
					options.llm || loadModelLibrary(options.dataDir).roles.matcher ? createLlmSemanticMatcher(llm) : undefined;
				const matches = await matchCampaign({
					campaignId: campaign.id,
					products: extracted?.affectedProducts.map(present) ?? [],
					scopeDescription: extracted?.scopeDescription ?? campaign.scope_summary,
					inventory,
					inspection,
					...(matcher ? { semantic: matcher } : {}),
				});
				send(response, 200, { matches });
				return true;
			}
			if (action === "matches" && readMethod(request, "GET")) {
				send(response, 200, { matches: inspection.listImpactMatches(campaign.id, page(url)) });
				return true;
			}
			if (action === "dispatch" && readMethod(request, "POST")) {
				const input = z
					.strictObject({ systemId: key, ownerId: key.optional(), agentId: key.optional() })
					.parse(await jsonBody(request));
				let sent: Awaited<ReturnType<DispatchService["createAndSend"]>>;
				try {
					sent = await dispatch.createAndSend(present({ campaignId: campaign.id, ...input }));
				} catch (error) {
					if (error instanceof Error && /Campaign|System|Agent|owner|dispatched|deadline/.test(error.message))
						throw new BusinessHttpError(409, error.message);
					throw error;
				}
				send(response, 201, sent);
				return true;
			}
			if (action === "dispatches" && readMethod(request, "GET")) {
				send(response, 200, { dispatches: inspection.listDispatches(campaign.id, page(url)) });
				return true;
			}
			if (action === "results" && readMethod(request, "GET")) {
				send(response, 200, { results: inspection.listResults(campaign.id, page(url)) });
				return true;
			}
			if (action === "triage" && readMethod(request, "POST")) {
				const reviewer = options.llm || loadModelLibrary(options.dataDir).roles.triage ? llm : undefined;
				const merged = await triageCampaign({
					campaignId: campaign.id,
					inspection,
					inventory,
					...(reviewer ? { llm: reviewer } : {}),
				});
				send(response, 200, { results: merged });
				return true;
			}
			if (action === "ledger" && readMethod(request, "GET")) {
				const data = await exportInspectionLedger({
					campaignId: campaign.id,
					inventory,
					inspection,
					agents: options.agentStore,
				});
				binary(
					response,
					data,
					"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
					`inspection-${campaign.id}.xlsx`,
				);
				return true;
			}
			if (action === "report" && readMethod(request, "POST")) {
				const narrator = options.llm || loadModelLibrary(options.dataDir).roles.reporter ? llm : undefined;
				const archived = await archiveInspectionSummary({
					campaignId: campaign.id,
					inventory,
					inspection,
					reports,
					createdBy: admin,
					...(narrator ? { llm: narrator } : {}),
				});
				send(response, 201, archived);
				return true;
			}
		}
		const matchDecision =
			/^\/api\/campaigns\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/matches\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/decision$/.exec(
				pathname,
			);
		if (matchDecision && readMethod(request, "POST")) {
			const match = found(inspection.impactMatches.get(matchDecision[2] ?? ""), "Impact match");
			if (match.campaign_id !== matchDecision[1]) throw new BusinessHttpError(404, "Impact match not found");
			const input = z
				.strictObject({ decision: z.enum(["pending", "confirmed_in", "confirmed_out"]) })
				.parse(await jsonBody(request));
			send(response, 200, inspection.impactMatches.update(match.id, { operator_decision: input.decision }));
			return true;
		}
		const finalId = /^\/api\/results\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/finalize$/.exec(pathname)?.[1];
		if (finalId && readMethod(request, "POST")) {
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
			send(response, 200, { reports: reports.list(page(url)) });
			return true;
		}
		const reportId = idPath(pathname, "/api/reports");
		if (reportId && readMethod(request, "PATCH")) {
			found(reports.get(reportId), "Report");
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
			send(response, 200, found(reports.get(reportId), "Report"));
			return true;
		}
		const adminEvidence = /^\/api\/dispatches\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/evidence\/([0-9a-f-]{36})$/.exec(
			pathname,
		);
		if (adminEvidence && readMethod(request, "GET")) {
			const dispatchId = adminEvidence[1] ?? "";
			found(inspection.dispatches.get(dispatchId), "Dispatch");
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
				const campaignId = url.searchParams.get("campaignId");
				const tasks = campaignId
					? inspection.listRemediationTasks(key.parse(campaignId), page(url))
					: inspection.remediationTasks.list(page(url));
				send(response, 200, { tasks });
				return true;
			}
		}
		if (pathname === "/api/remediation/progress" && readMethod(request, "GET")) {
			const campaignId = url.searchParams.get("campaignId");
			send(response, 200, remediation.progress(Date.now(), campaignId ? key.parse(campaignId) : undefined));
			return true;
		}
		if (pathname === "/api/remediation/queue" && readMethod(request, "GET")) {
			const campaignId = url.searchParams.get("campaignId");
			send(response, 200, {
				tasks: remediation.manualInterventionQueue(campaignId ? key.parse(campaignId) : undefined),
			});
			return true;
		}
		if (pathname === "/api/remediation/scan" && readMethod(request, "POST")) {
			send(response, 200, await remediation.scan());
			return true;
		}
		const taskId = idPath(pathname, "/api/remediation");
		if (taskId && readMethod(request, "GET")) {
			send(response, 200, {
				task: found(inspection.remediationTasks.get(taskId), "Remediation task"),
				logs: inspection.listRemediationLogs(taskId, page(url)),
			});
			return true;
		}
		const taskAction =
			/^\/api\/remediation\/([A-Za-z0-9][A-Za-z0-9_.:-]{0,159})\/(submit|dispute|escalate|retest|finalize|resolve)$/.exec(
				pathname,
			);
		if (taskAction && readMethod(request, "POST")) {
			const taskId = taskAction[1] ?? "";
			found(inspection.remediationTasks.get(taskId), "Remediation task");
			if (taskAction[2] === "submit") {
				const input = z.strictObject({ ownerId: key, note: note.min(1) }).parse(await jsonBody(request));
				send(response, 200, await remediation.submitRemediation(taskId, input.ownerId, input.note));
				return true;
			}
			if (taskAction[2] === "dispute") {
				const input = z
					.strictObject({ ownerId: key, reason: z.string().min(1).max(2048) })
					.parse(await jsonBody(request));
				send(response, 200, remediation.dispute(taskId, input.ownerId, input.reason));
				return true;
			}
			if (taskAction[2] === "escalate") {
				const input = z.strictObject({ reason: z.string().min(1).max(2048) }).parse(await jsonBody(request));
				send(response, 200, remediation.escalate(taskId, admin, input.reason));
				return true;
			}
			if (taskAction[2] === "retest") {
				send(response, 200, await remediation.retest(taskId));
				return true;
			}
			if (taskAction[2] === "finalize") {
				const input = z
					.strictObject({ verdict: z.enum(["verified_closed", "reopen"]), reason: z.string().min(1).max(2048) })
					.parse(await jsonBody(request));
				send(response, 200, remediation.finalizeRetest(taskId, admin, input.verdict, input.reason));
				return true;
			}
			if (taskAction[2] === "resolve") {
				const input = z
					.strictObject({ verdict: z.enum(["open", "accepted_risk"]), reason: z.string().min(1).max(2048) })
					.parse(await jsonBody(request));
				send(response, 200, remediation.resolveIntervention(taskId, admin, input.verdict, input.reason));
				return true;
			}
		}
		return false;
	}
	return {
		handlePublic,
		handleAdmin,
		close: () => remediation.close(),
		inventory,
		inspection,
		reports,
		dispatch,
		remediation,
		llm,
	};
}
