/** Scoped four-sheet ledger, built-in inspection-summary report archive, and Word/Excel report exporters. */
import { randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import ExcelJS from "exceljs";
import { z } from "zod";
import type { createAgentStore } from "../agent-store.js";
import { extractAuditOfflineInfo } from "../endpoint/audit-service.js";
import type { createInspectionStore, InspectionResult, RemediationTask } from "../inspection-store.js";
import type { createInventoryStore, SystemAsset } from "../inventory-store.js";
import { collectAllPages } from "../lib/pagination.js";
import { safeSpreadsheetCell, stripAllControls } from "../lib/text-sanitize.js";
import {
	computeScopeHash,
	createLlmCheckpointStore,
	type LlmTaskCheckpoint,
	parseCheckpointPayload,
} from "../llm/checkpoint-store.js";
import { isLlmTransientDisconnectError, type StructuredLlm } from "../llm/llm-client.js";
import type { createReportStore, InspectionReport } from "../report-store.js";
import { remediationStatusLabel as sharedRemediationStatusLabel, styleWorksheetHeader } from "./export-shared.js";
import { collectInventoryAssetIssues } from "./inventory-exporter.js";
import { buildZipArchive, xmlEscape } from "./zip-utils.js";

type InspectionStore = ReturnType<typeof createInspectionStore>;
type InventoryStore = ReturnType<typeof createInventoryStore>;
type AgentStore = ReturnType<typeof createAgentStore>;
type ReportStore = ReturnType<typeof createReportStore>;
export const BUILTIN_INSPECTION_SUMMARY_ID = "builtin-inspection-summary";

const allRows = collectAllPages;
const stripControls = stripAllControls;
const safeText = safeSpreadsheetCell;
function markdownCell(value: string, max = 2048): string {
	return stripControls(value)
		.slice(0, max)
		.replace(/&/g, "&amp;")
		.replace(/</g, "&lt;")
		.replace(/>/g, "&gt;")
		.replace(/\|/g, "\\|");
}
function htmlText(value: string): string {
	// markdownCell already encoded untrusted ampersands; preserve only its own safe entities.
	return value
		.replace(/&(?!amp;|lt;|gt;)/g, "&amp;")
		.replace(/</g, "&lt;")
		.replace(/>/g, "&gt;")
		.replace(/"/g, "&quot;");
}
const configure = styleWorksheetHeader;
function finalResults(store: InspectionStore, campaignId: string): InspectionResult[] {
	return allRows((offset) => store.listResults(campaignId, { limit: 200, offset })).filter(
		(row) => row.source_type === "merged",
	);
}
function tasks(store: InspectionStore, campaignId: string): RemediationTask[] {
	return allRows((offset) => store.listRemediationTasks(campaignId, { limit: 200, offset }));
}
export interface InspectionLedgerOptions {
	campaignId: string;
	inspection: InspectionStore;
	inventory: InventoryStore;
	agents?: AgentStore;
	allowedSystemIds?: ReadonlySet<string> | null;
	/** The fourth sheet remains present but contains no events without the separate audit permission. */
	includeAgentAudit?: boolean;
	/** A host shared with another business system is never within a partial operator's Agent scope. */
	allowedAgentIds?: ReadonlySet<string> | null;
}

function osBaseName(osType: string): string {
	const clean = osType.trim().toLowerCase();
	if (clean === "kylinos") return "银河麒麟 OS";
	if (clean === "linux") return "Linux";
	if (clean === "windows") return "Windows";
	return osType.trim() || "未知系统";
}

function formatHostOs(
	asset: SystemAsset | undefined,
	agent: { osType?: string; osDistro?: string; osArch?: string } | null | undefined,
): string {
	const rawOs = agent?.osType || asset?.osType || "";
	const distro = agent?.osDistro?.trim() || "";
	const arch = agent?.osArch || asset?.osArch || "";
	if (!rawOs && !distro && !arch) return "未采集操作系统";
	const base = rawOs ? osBaseName(rawOs) : "";
	const main =
		distro && !distro.toLowerCase().includes(base.toLowerCase())
			? `${base ? `${base} · ` : ""}${distro}`
			: distro || base;
	return arch ? `${main} (${arch})` : main;
}

function classifyAffectedApp(componentName: string, ecosystem: string): string {
	const lower = componentName.toLowerCase();
	const eco = ecosystem.toLowerCase();
	if (eco === "os_kernel" || lower === "linux-kernel") return "操作系统内核";
	if (eco === "os_distro") return "操作系统版本";
	if (eco === "windows_kb" || /^kb\d{6,8}$/i.test(lower)) return "Windows 系统补丁";
	if (lower.includes("tomcat") || lower.includes("catalina")) return "中间件 Apache Tomcat";
	if (lower.includes("nginx") || lower.includes("openresty")) return "Web 中间件 Nginx / OpenResty";
	if (lower.includes("apache") || lower.includes("httpd")) return "Web 中间件 Apache HTTPd";
	if (lower === "iis" || lower.includes("internet information")) return "Web 服务器 Microsoft IIS";
	if (/(weblogic|websphere|jboss|wildfly|jetty|undertow|tongweb|apusic|bes|inforcube)/i.test(lower))
		return "应用服务器中间件";
	if (/(weaver|e-cology|e-office|e-bridge|yonyou|seeyon|landray|ruoyi|geoserver|jumpserver|zentao)/i.test(lower))
		return "业务应用 / OA 系统";
	if (/(fastjson|jackson|log4j|spring|struts|shiro|druid|mybatis|xstream|commons|netty|hibernate)/i.test(lower))
		return "Java 框架与组件";
	if (/(openssh|sshd|openssl|glibc|sudo|polkit|libssl|zlib|xz)/i.test(lower) || eco === "security_lib")
		return "系统核心服务/安全基础库";
	if (
		/(redis|memcached|mysql|mariadb|postgres|mongodb|elasticsearch|kafka|rabbitmq|rocketmq|activemq|nacos|zookeeper|etcd|minio|clickhouse)/i.test(
			lower,
		) ||
		eco === "database"
	)
		return "数据库与消息/缓存中间件";
	if (/(docker|containerd|kubelet|kubernetes|haproxy|caddy|traefik|envoy|grafana|prometheus)/i.test(lower))
		return "云原生/代理与运维组件";
	if (eco === "runtime") return "语言运行时/容器引擎";
	if (eco === "maven" || eco === "java") return "Java 组件";
	if (eco === "npm" || eco === "node") return "Node.js / 前端框架组件";
	if (eco === "pypi" || eco === "python") return "Python 框架与组件";
	if (eco === "golang" || eco === "go") return "Go 框架与依赖";
	if (eco === "composer" || eco === "php") return "PHP 框架与 Web 应用";
	if (eco === "nuget" || eco === "dotnet") return ".NET 组件";
	if (eco === "gem" || eco === "ruby") return "Ruby 组件";
	if (eco === "rpm" || eco === "deb" || eco === "os" || eco === "windows_app") return "操作系统/系统软件包";
	return "业务应用组件";
}

const remediationStatusLabel = (status: string): string => sharedRemediationStatusLabel(status, status);

/** Export only this campaign's confirmed systems, results, tasks, and linked-agent audit events. */
export async function exportInspectionLedger(options: InspectionLedgerOptions): Promise<Buffer> {
	const campaign = options.inspection.campaigns.get(options.campaignId);
	if (!campaign) throw new Error("Inspection campaign not found");
	const workbook = new ExcelJS.Workbook();
	workbook.creator = "LingJing Inspect";
	workbook.subject = "内网安全排查台账";
	workbook.created = new Date();
	const overview = workbook.addWorksheet("概览统计");
	const details = workbook.addWorksheet("系统及整改明细");
	const review = workbook.addWorksheet("误报漏报复核");
	const audit = workbook.addWorksheet("终端异常退出审计");
	configure(overview, ["指标", "值"], [34, 64]);
	configure(
		details,
		["业务系统", "系统编号", "部门", "影响依据", "置信度", "终审命中数", "整改事项", "整改状态", "整改截止"],
		[30, 24, 24, 48, 14, 16, 42, 22, 26],
	);
	configure(
		review,
		["业务系统", "检查项", "疑点类型", "AI 理由", "AI 置信度", "管理员结论", "复核人", "结果 ID"],
		[30, 34, 22, 60, 16, 22, 24, 40],
	);
	configure(
		audit,
		["终端 ID", "主机", "事件", "离线原因 / 终止应用", "级别", "发生时间", "审计 ID"],
		[40, 30, 26, 44, 16, 28, 40],
	);
	const systems = new Map(
		allRows((offset) => options.inventory.listSystems({ limit: 200, offset })).map((system) => [system.id, system]),
	);
	const allowed = options.allowedSystemIds ?? null;
	const confirmed = allRows((offset) =>
		options.inspection.listImpactMatches(campaign.id, { limit: 200, offset }),
	).filter((entry) => entry.operator_decision === "confirmed_in" && (!allowed || allowed.has(entry.system_id)));
	const results = finalResults(options.inspection, campaign.id).filter((row) => !allowed || allowed.has(row.system_id));
	const remediation = tasks(options.inspection, campaign.id).filter((task) => !allowed || allowed.has(task.system_id));
	const suspected = results.filter(
		(row) => row.ai_triage_flag === "suspected_fp" || row.ai_triage_flag === "suspected_fn",
	);
	for (const [key, value] of [
		["专项标题", campaign.title],
		["专项 ID", campaign.id],
		["范围", campaign.scope_summary],
		["截止时间", campaign.deadline_at ? new Date(campaign.deadline_at).toISOString() : "未设置"],
		["确认影响系统数", String(new Set(confirmed.map((entry) => entry.system_id)).size)],
		["汇总结果条目", String(results.length)],
		["人工终审命中", String(results.filter((row) => row.human_verdict === "hit").length)],
		["疑似误报", String(suspected.filter((row) => row.ai_triage_flag === "suspected_fp").length)],
		["疑似漏报", String(suspected.filter((row) => row.ai_triage_flag === "suspected_fn").length)],
		["整改工单", String(remediation.length)],
	] as const)
		overview.addRow([safeText(key), safeText(value)]);
	const taskBySystem = new Map<string, RemediationTask[]>();
	for (const task of remediation) taskBySystem.set(task.system_id, [...(taskBySystem.get(task.system_id) ?? []), task]);
	for (const match of confirmed) {
		const system = systems.get(match.system_id);
		if (!system) continue;
		const hits = results.filter((row) => row.system_id === system.id && row.human_verdict === "hit").length;
		const linked = taskBySystem.get(system.id) ?? [];
		for (const task of linked.length ? linked : [null]) {
			const row = details.addRow([
				safeText(system.name),
				safeText(system.code),
				safeText(system.department),
				safeText(match.reason),
				match.confidence,
				hits,
				task ? safeText(task.title) : "",
				task ? safeText(task.status) : "",
				task ? new Date(task.due_at).toISOString() : "",
			]);
			if (task?.status === "overdue") row.fill = { type: "pattern", pattern: "solid", fgColor: { argb: "FFFFDDDD" } };
		}
	}
	for (const row of suspected) {
		const item = options.inspection.checklistItems.get(row.checklist_item_id);
		review.addRow([
			safeText(systems.get(row.system_id)?.name ?? row.system_id),
			safeText(item?.title ?? row.checklist_item_id),
			row.ai_triage_flag,
			safeText(row.ai_triage_reason),
			row.ai_triage_confidence,
			row.human_verdict ?? "待人工复核",
			safeText(row.human_reviewer ?? ""),
			row.id,
		]);
	}
	if (options.agents && options.includeAgentAudit !== false) {
		const dispatches = allRows((offset) =>
			options.inspection.listDispatches(campaign.id, { limit: 200, offset }),
		).filter((entry) => !allowed || allowed.has(entry.system_id));
		const agentIds = new Set(
			dispatches.map((entry) => entry.agent_id).filter((value): value is string => typeof value === "string"),
		);
		for (const agentId of agentIds) {
			if (options.allowedAgentIds && !options.allowedAgentIds.has(agentId)) continue;
			for (const event of allRows((offset) => options.agents?.listAudit(agentId, { limit: 200, offset }) ?? [])) {
				if (
					event.occurredAt < campaign.created_at ||
					!["abnormal_exit_attempt", "guard_detected_kill", "abnormal_offline", "tamper_detected"].includes(
						event.eventType,
					)
				)
					continue;
				const offlineInfo = extractAuditOfflineInfo(event);
				audit.addRow([
					safeText(event.agentId),
					safeText(event.hostname),
					safeText(event.eventType),
					safeText(offlineInfo.offlineReason),
					event.severity,
					new Date(event.occurredAt).toISOString(),
					event.id,
				]);
			}
		}
	}
	return Buffer.from(await workbook.xlsx.writeBuffer());
}

export interface ReportContext {
	campaignId: string;
	title: string;
	scope: string;
	confirmedSystems: number;
	results: number;
	confirmedHits: number;
	suspectedFp: number;
	suspectedFn: number;
	remediationTasks: number;
}
export type ReportNarrator = (context: ReportContext) => Promise<{ summary: string; limitations: string }>;
const narrativeSchema = z.strictObject({
	summary: z.string().min(1).max(4000),
	limitations: z.string().min(1).max(4000),
});
export function llmReportNarrator(llm: StructuredLlm): ReportNarrator {
	return (context) =>
		llm.complete(
			"reporter",
			narrativeSchema,
			"你是内网排查报告助手。只输出 JSON 对象 summary/limitations。不得夸大覆盖率、把组件命中写成已确认漏洞或引用不存在的证据。",
			JSON.stringify(context),
			{ maxTokens: 1600 },
		);
}
export function renderSafeMarkdown(markdown: string): string {
	const parts: string[] = ['<article class="inspection-report">'];
	let tableOpen = false;
	for (const line of markdown.split(/\r?\n/)) {
		if (line.startsWith("| ")) {
			if (/^\|\s*:?---/.test(line)) continue;
			if (!tableOpen) {
				parts.push("<table>");
				tableOpen = true;
			}
			const cells = line
				.slice(1, -1)
				.split(/(?<!\\)\|/)
				.map((cell) => cell.trim().replace(/\\\|/g, "|"));
			parts.push(`<tr>${cells.map((cell) => `<td>${htmlText(cell)}</td>`).join("")}</tr>`);
			continue;
		}
		if (tableOpen) {
			parts.push("</table>");
			tableOpen = false;
		}
		if (line.startsWith("# ")) parts.push(`<h1>${htmlText(line.slice(2))}</h1>`);
		else if (line.startsWith("## ")) parts.push(`<h2>${htmlText(line.slice(3))}</h2>`);
		else if (line.startsWith("- ")) parts.push(`<p>${htmlText(line.slice(2))}</p>`);
		else if (line.trim()) parts.push(`<p>${htmlText(line)}</p>`);
	}
	if (tableOpen) parts.push("</table>");
	return `${parts.join("\n")}\n</article>`;
}

/** Only the builtin inspection-summary structure is retained from the legacy report stack. */
export async function archiveInspectionSummary(options: {
	campaignId: string;
	inspection: InspectionStore;
	inventory: InventoryStore;
	reports: ReportStore;
	agents?: AgentStore;
	createdBy: string;
	createdByRole?: "admin" | "user";
	allowedSystemIds?: ReadonlySet<string> | null;
	allowedComponentIds?: ReadonlySet<string> | null;
	componentScopedSystemIds?: ReadonlySet<string> | null;
	allowedNoticeIds?: ReadonlySet<string> | null;
	llm?: StructuredLlm;
	reporter?: ReportNarrator;
	authorizeBeforePersist?: (systemIds: readonly string[]) => void;
	/** Optional SQLite handle so LLM outage during narrative generation records a resumable checkpoint. */
	checkpointDb?: DatabaseSync;
	onCheckpoint?: (checkpoint: LlmTaskCheckpoint) => void;
	/** Optional existing draft report ID to enrich in-place when resuming after LLM recovery. */
	updateReportId?: string;
}): Promise<InspectionReport> {
	const campaign = options.inspection.campaigns.get(options.campaignId);
	if (!campaign) throw new Error("Inspection campaign not found");
	const reviewer = options.createdBy.trim();
	if (!reviewer || reviewer.length > 256) throw new Error("Invalid report author");
	const allowed = options.allowedSystemIds ?? null;
	const componentScoped = options.componentScopedSystemIds ?? null;
	const allowedComponents = options.allowedComponentIds ?? null;
	const visibleMatch = (entry: { system_id: string; matched_components: string }): boolean => {
		if (!componentScoped?.has(entry.system_id)) return true;
		if (!allowedComponents || allowedComponents.size === 0) return false;
		try {
			const refs: unknown = JSON.parse(entry.matched_components);
			return (
				Array.isArray(refs) &&
				refs.some(
					(ref: unknown) =>
						ref !== null &&
						typeof ref === "object" &&
						"id" in ref &&
						typeof ref.id === "string" &&
						allowedComponents.has(ref.id),
				)
			);
		} catch {
			return false;
		}
	};
	const matches = allRows((offset) => options.inspection.listImpactMatches(campaign.id, { limit: 200, offset })).filter(
		(entry) =>
			entry.operator_decision === "confirmed_in" && (!allowed || allowed.has(entry.system_id)) && visibleMatch(entry),
	);
	const results = finalResults(options.inspection, campaign.id).filter(
		(row) => (!allowed || allowed.has(row.system_id)) && !componentScoped?.has(row.system_id),
	);
	const remediation = tasks(options.inspection, campaign.id).filter(
		(task) => (!allowed || allowed.has(task.system_id)) && !componentScoped?.has(task.system_id),
	);
	const dispatches = allRows((offset) => options.inspection.listDispatches(campaign.id, { limit: 200, offset })).filter(
		(entry) => (!allowed || allowed.has(entry.system_id)) && !componentScoped?.has(entry.system_id),
	);
	const issueReport = collectInventoryAssetIssues({
		inventory: options.inventory,
		inspection: options.inspection,
		campaignId: campaign.id,
		allowedSystemIds: allowed,
		allowedComponentIds: options.allowedComponentIds ?? null,
		componentScopedSystemIds: options.componentScopedSystemIds ?? null,
		allowedNoticeIds: options.allowedNoticeIds ?? null,
	});
	const issueSummaryBySystem = new Map(issueReport.systems.map((entry) => [entry.system.id, entry]));
	const matchBySystem = new Map(matches.map((entry) => [entry.system_id, entry]));
	const affectedSystemIds = [
		...new Set([
			...matches.map((entry) => entry.system_id),
			...results.map((entry) => entry.system_id),
			...remediation.map((entry) => entry.system_id),
			...issueReport.systems.filter((entry) => entry.hasIssues).map((entry) => entry.system.id),
		]),
	];
	const detailRows = affectedSystemIds.map((systemId) => {
		const system = options.inventory.getSystem(systemId);
		const systemLabel = system ? `${system.name}（${system.code} / ${system.department || "未分配部门"}）` : systemId;
		const restricted = componentScoped?.has(systemId) ?? false;
		const assets = restricted
			? []
			: allRows((offset) => options.inventory.listAssets(systemId, { limit: 200, offset }));
		const systemDispatches = dispatches.filter((d) => d.system_id === systemId);
		const ipEntries: string[] = [];
		const osEntries: string[] = [];
		for (const asset of assets) {
			const agent = asset.agentId ? options.agents?.getAgent(asset.agentId) : null;
			const ipText = asset.hostIp.trim() || "未登记IP";
			const hostText = asset.hostname.trim() || agent?.hostname || "";
			ipEntries.push(hostText ? `${ipText} (${hostText})` : ipText);
			osEntries.push(formatHostOs(asset, agent));
		}
		if (assets.length === 0) {
			for (const dispatch of systemDispatches) {
				if (!dispatch.agent_id) continue;
				const agent = options.agents?.getAgent(dispatch.agent_id);
				if (agent) {
					ipEntries.push(`未登记IP (${agent.hostname})`);
					osEntries.push(formatHostOs(undefined, agent));
				}
			}
		}
		const ipColumn = restricted
			? "仅组件级权限，主机信息不展示"
			: [...new Set(ipEntries)].join("；") || "待补充主机 IP";
		const osColumn = restricted
			? "仅组件级权限，操作系统信息不展示"
			: [...new Set(osEntries)].join("；") || "待补充操作系统类型";

		const summary = issueSummaryBySystem.get(systemId);
		const findings = summary?.findings ?? [];
		const affectedAppsList =
			findings.length > 0
				? findings.map((f) => {
						const appKind = classifyAffectedApp(f.componentName, f.ecosystem);
						const ruleText = f.versionRule ? `，触发规则：${f.versionRule}` : "";
						const sourceText =
							f.noticeFilename && f.noticeFilename !== "未关联通知原文" ? `，来源：${f.noticeFilename}` : "";
						const pathText = f.installPath ? `，路径：${f.installPath}` : "";
						return `${appKind}｜组件：${f.componentName}｜问题版本：${f.componentVersion}${ruleText}${pathText}${sourceText}`;
					})
				: !restricted && system?.techStack.length
					? [`关联技术栈：${system.techStack.join("、")}（尚未采集精确组件版本号）`]
					: ["尚未匹配到具体组件版本号（需结合人工核查证据确认）"];
		const affectedAppsColumn = [...new Set(affectedAppsList)].join("；");

		const match = matchBySystem.get(systemId);
		const basisColumn =
			[
				match ? `${restricted ? "已分配组件命中" : match.reason}（置信度 ${match.confidence.toFixed(2)}）` : "",
				findings[0]?.basis ?? "",
			]
				.filter(Boolean)
				.join("；") || "已纳入本次排查专项";
		return `| ${markdownCell(systemLabel)} | ${markdownCell(ipColumn)} | ${markdownCell(osColumn)} | ${markdownCell(affectedAppsColumn)} | ${markdownCell(basisColumn)} |`;
	});

	const counts = { hit: 0, clear: 0, na: 0, error: 0, unreviewed: 0 };
	for (const row of results) {
		if (!row.human_verdict) {
			counts.unreviewed++;
			continue;
		}
		if (row.human_verdict === "hit") counts.hit++;
		else if (row.human_verdict === "clear") counts.clear++;
		else if (row.human_verdict === "na") counts.na++;
		else counts.error++;
	}
	const context: ReportContext = {
		campaignId: campaign.id,
		title: campaign.title,
		scope: campaign.scope_summary,
		confirmedSystems: new Set(matches.map((entry) => entry.system_id)).size,
		results: results.length,
		confirmedHits: counts.hit,
		suspectedFp: results.filter((row) => row.ai_triage_flag === "suspected_fp").length,
		suspectedFn: results.filter((row) => row.ai_triage_flag === "suspected_fn").length,
		remediationTasks: remediation.length,
	};
	const narrator = options.reporter ?? (options.llm ? llmReportNarrator(options.llm) : undefined);
	const checkpointStore = narrator && options.checkpointDb ? createLlmCheckpointStore(options.checkpointDb) : null;
	let reportCheckpointId: string | null = null;
	if (checkpointStore) {
		const scopeHash = computeScopeHash({
			actor: reviewer,
			systems: [...affectedSystemIds].sort(),
			// A resumed narrative must be based on the exact report inputs, not
			// merely the same campaign and reviewer after evidence changed.
			context,
			results,
			matches,
			remediation,
			detailRows,
		});
		const prior = checkpointStore.find("campaign_report", campaign.id, scopeHash);
		if (prior?.status === "completed") {
			const reportId = parseCheckpointPayload(prior.payload_json).reportId;
			const report = typeof reportId === "string" ? options.reports.get(reportId) : undefined;
			if (report && report.campaign_id === campaign.id && report.created_by === reviewer) {
				options.authorizeBeforePersist?.(affectedSystemIds);
				options.onCheckpoint?.(prior);
				return report;
			}
		}
		const resumed = checkpointStore.beginOrResume({
			taskKind: "campaign_report",
			targetId: campaign.id,
			scopeHash,
			totalUnits: 1,
			payload: {
				campaignTitle: campaign.title,
				...(options.updateReportId ? { reportId: options.updateReportId } : {}),
			},
			createdBy: reviewer,
		});
		reportCheckpointId = resumed.checkpoint.id;
	}
	try {
		let narrative: { summary: string; limitations: string } | null = null;
		let narrativeOutageError: unknown = null;
		let narrativeFailureError: unknown = null;
		if (narrator) {
			try {
				narrative = narrativeSchema.parse(await narrator(context));
			} catch (error) {
				narrative = null;
				if (isLlmTransientDisconnectError(error)) {
					narrativeOutageError = error;
				} else {
					narrativeFailureError = error;
				}
			}
		}
		options.authorizeBeforePersist?.(affectedSystemIds);
		const markdown = [
			`# ${markdownCell(campaign.title)} 排查报告初稿`,
			"",
			"## 范围与依据",
			`- 专项 ID：${markdownCell(campaign.id)}`,
			`- 范围：${markdownCell(campaign.scope_summary)}`,
			`- 截止：${campaign.deadline_at ? new Date(campaign.deadline_at).toISOString() : "未设置"}`,
			...(narrative ? [`- AI 摘要（待人工复核）：${markdownCell(narrative.summary)}`] : []),
			"",
			"## 受影响主机环境与应用组件明细",
			"| 业务系统 | IP 地址与主机名 | 操作系统类型 | 受影响的应用（中间件 / 组件及问题版本） | 触发规则与判定依据 |",
			"| --- | --- | --- | --- | --- |",
			...(detailRows.length > 0 ? detailRows : ["| 暂无已确认受影响系统 | — | — | — | — |"]),
			"",
			"## 资产与 SBOM 对照",
			"| 系统 | 影响依据 | 置信度 |",
			"| --- | --- | --- |",
			...matches.map(
				(match) =>
					`| ${markdownCell(options.inventory.getSystem(match.system_id)?.name ?? match.system_id)} | ${markdownCell(componentScoped?.has(match.system_id) ? "已分配组件命中" : match.reason)} | ${match.confidence.toFixed(2)} |`,
			),
			"",
			"## 检查结论",
			`- 已汇总条目：${results.length}；已人工终审：${results.length - counts.unreviewed}；未终审：${counts.unreviewed}`,
			`- 确认命中：${counts.hit}；符合：${counts.clear}；不适用：${counts.na}；错误：${counts.error}`,
			`- 疑似误报：${context.suspectedFp}；疑似漏报：${context.suspectedFn}（均需人工复核）`,
			"",
			"## 整改与复核",
			"| 业务系统 | 整改事项 | 当前状态 | 整改期限 |",
			"| --- | --- | --- | --- |",
			...remediation.map(
				(task) =>
					`| ${markdownCell(options.inventory.getSystem(task.system_id)?.name ?? task.system_id)} | ${markdownCell(task.title)} | ${markdownCell(remediationStatusLabel(task.status))} | ${new Date(task.due_at).toISOString()} |`,
			),
			"",
			"## 证据与文件清单",
			"- 原始证据及附件保存在本专项结果记录中；本报告不复制凭据、密钥或未脱敏材料。",
			"",
			"## 未覆盖项及原因",
			`- ${counts.unreviewed} 条未终审；缺少机检或自查证据的条目须人工复核；组件命中不等于漏洞已确认。`,
			...(narrative ? [`- AI 补充限制（待人工复核）：${markdownCell(narrative.limitations)}`] : []),
		].join("\n");
		// Archive row and checkpoint cursor are a single commit. A manager crash
		// cannot leave a report whose interrupted LLM work appears completed.
		if (options.checkpointDb) options.checkpointDb.exec("SAVEPOINT llm_report_commit");
		let reportCommitOpen = Boolean(options.checkpointDb);
		let updatedCheckpoint: LlmTaskCheckpoint | undefined;
		try {
			let savedReport: InspectionReport;
			if (options.updateReportId && narrative) {
				const existingDraft = options.reports.get(options.updateReportId);
				if (existingDraft && existingDraft.campaign_id === campaign.id && existingDraft.created_by === reviewer) {
					const updated = options.reports.update(existingDraft.id, {
						markdown_content: markdown,
						html_content: renderSafeMarkdown(markdown),
					});
					savedReport = updated ?? existingDraft;
				} else {
					savedReport = options.reports.create({
						id: randomUUID(),
						campaign_id: campaign.id,
						title: `${campaign.title.slice(0, 100)} 排查报告初稿`,
						markdown_content: markdown,
						html_content: renderSafeMarkdown(markdown),
						created_by: reviewer,
						created_by_role: options.createdByRole ?? "admin",
						scope_systems_json: JSON.stringify(affectedSystemIds),
						created_at: Date.now(),
					});
				}
			} else {
				const prior = allRows((offset) => options.reports.listByCampaign(campaign.id, { limit: 200, offset })).find(
					(row) => row.created_by === reviewer && row.markdown_content === markdown,
				);
				savedReport =
					prior ??
					options.reports.create({
						id: randomUUID(),
						campaign_id: campaign.id,
						title: `${campaign.title.slice(0, 100)} 排查报告初稿`,
						markdown_content: markdown,
						html_content: renderSafeMarkdown(markdown),
						created_by: reviewer,
						created_by_role: options.createdByRole ?? "admin",
						scope_systems_json: JSON.stringify(affectedSystemIds),
						created_at: Date.now(),
					});
			}
			if (checkpointStore && reportCheckpointId) {
				if (narrativeOutageError) {
					const paused = checkpointStore.markPausedOffline(reportCheckpointId, narrativeOutageError, new Set(), 1, {
						reportId: savedReport.id,
					});
					if (paused) updatedCheckpoint = paused;
				} else if (narrativeFailureError) {
					const failed = checkpointStore.markFailed(reportCheckpointId, narrativeFailureError);
					if (failed) updatedCheckpoint = failed;
				} else {
					const done = checkpointStore.markCompleted(reportCheckpointId, new Set([savedReport.id]), 1, {
						reportId: savedReport.id,
					});
					if (done) updatedCheckpoint = done;
				}
			}
			if (reportCommitOpen) {
				options.checkpointDb?.exec("RELEASE SAVEPOINT llm_report_commit");
				reportCommitOpen = false;
			}
			if (updatedCheckpoint) options.onCheckpoint?.(updatedCheckpoint);
			return savedReport;
		} catch (error) {
			if (reportCommitOpen) {
				options.checkpointDb?.exec("ROLLBACK TO SAVEPOINT llm_report_commit");
				options.checkpointDb?.exec("RELEASE SAVEPOINT llm_report_commit");
			}
			throw error;
		}
	} catch (error) {
		if (checkpointStore && reportCheckpointId) checkpointStore.abandon(reportCheckpointId, error);
		throw error;
	}
}

interface ParsedReportBlock {
	kind: "h1" | "h2" | "h3" | "bullet" | "paragraph" | "table";
	section: string;
	text?: string;
	headers?: string[];
	rows?: string[][];
}

function decodeMarkdownEntities(value: string): string {
	return value.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
}

function splitMarkdownRow(line: string): string[] {
	return line
		.trim()
		.replace(/^\|/, "")
		.replace(/\|$/, "")
		.split(/(?<!\\)\|/)
		.map((cell) => decodeMarkdownEntities(cell.trim().replace(/\\\|/g, "|")));
}

function parseReportMarkdownBlocks(markdown: string): ParsedReportBlock[] {
	const lines = markdown.split(/\r?\n/);
	const blocks: ParsedReportBlock[] = [];
	let currentSection = "报告正文";
	let i = 0;
	while (i < lines.length) {
		const raw = (lines[i] ?? "").trim();
		if (!raw) {
			i++;
			continue;
		}
		if (raw.startsWith("|")) {
			const tableLines: string[] = [];
			while (i < lines.length && (lines[i] ?? "").trim().startsWith("|")) {
				tableLines.push((lines[i] ?? "").trim());
				i++;
			}
			const parsedRows = tableLines.filter((line) => !/^\|\s*:?-{2,}/.test(line)).map(splitMarkdownRow);
			if (parsedRows.length > 0) {
				const [headers = [], ...rows] = parsedRows;
				blocks.push({ kind: "table", section: currentSection, headers, rows });
			}
			continue;
		}
		if (raw.startsWith("### ")) {
			const text = decodeMarkdownEntities(raw.slice(4).trim());
			blocks.push({ kind: "h3", section: currentSection, text });
			i++;
			continue;
		}
		if (raw.startsWith("## ")) {
			const text = decodeMarkdownEntities(raw.slice(3).trim());
			currentSection = text || currentSection;
			blocks.push({ kind: "h2", section: currentSection, text });
			i++;
			continue;
		}
		if (raw.startsWith("# ")) {
			const text = decodeMarkdownEntities(raw.slice(2).trim());
			blocks.push({ kind: "h1", section: currentSection, text });
			i++;
			continue;
		}
		if (raw.startsWith("- ")) {
			const text = decodeMarkdownEntities(raw.slice(2).trim());
			blocks.push({ kind: "bullet", section: currentSection, text });
			i++;
			continue;
		}
		blocks.push({ kind: "paragraph", section: currentSection, text: decodeMarkdownEntities(raw) });
		i++;
	}
	return blocks;
}

function docxRun(text: string, options: { bold?: boolean; color?: string; sizeHalfPt?: number } = {}): string {
	const rPrParts = [
		'<w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:eastAsia="微软雅黑"/>',
		...(options.bold ? ["<w:b/>", "<w:bCs/>"] : []),
		...(options.color ? [`<w:color w:val="${options.color}"/>`] : []),
		...(options.sizeHalfPt ? [`<w:sz w:val="${options.sizeHalfPt}"/><w:szCs w:val="${options.sizeHalfPt}"/>`] : []),
	];
	return `<w:r><w:rPr>${rPrParts.join("")}</w:rPr><w:t xml:space="preserve">${xmlEscape(text)}</w:t></w:r>`;
}

function docxParagraph(
	text: string,
	options: {
		style?: string;
		bold?: boolean;
		color?: string;
		sizeHalfPt?: number;
		spaceBefore?: number;
		spaceAfter?: number;
		indentLeft?: number;
		bottomBorder?: string;
	} = {},
): string {
	const pPr: string[] = [];
	if (options.style) pPr.push(`<w:pStyle w:val="${options.style}"/>`);
	if (options.bottomBorder) {
		pPr.push(`<w:pBdr><w:bottom w:val="single" w:sz="8" w:space="4" w:color="${options.bottomBorder}"/></w:pBdr>`);
	}
	if (options.spaceBefore !== undefined || options.spaceAfter !== undefined) {
		pPr.push(
			`<w:spacing w:before="${options.spaceBefore ?? 0}" w:after="${options.spaceAfter ?? 100}" w:line="300" w:lineRule="auto"/>`,
		);
	}
	if (options.indentLeft) pPr.push(`<w:ind w:left="${options.indentLeft}"/>`);
	return `<w:p>${pPr.length ? `<w:pPr>${pPr.join("")}</w:pPr>` : ""}${docxRun(text, options)}</w:p>`;
}

function docxTable(headers: string[], rows: string[][]): string {
	const colCount = Math.max(headers.length, ...rows.map((r) => r.length), 1);
	const totalWidth = 14838; // A4 landscape usable width (16838 - 2*1000 dxa)
	const weights = Array.from({ length: colCount }, (_, idx) => {
		const header = headers[idx] ?? "";
		const maxLen = Math.max(header.length, ...rows.map((r) => (r[idx] ?? "").length), 6);
		return Math.min(Math.max(maxLen, 10), 60);
	});
	const weightSum = weights.reduce((a, b) => a + b, 0) || colCount;
	const colWidths = weights.map((w) => Math.max(1200, Math.floor((w / weightSum) * totalWidth)));
	const gridXml = colWidths.map((w) => `<w:gridCol w:w="${w}"/>`).join("");
	const borders =
		'<w:tblBorders><w:top w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/><w:left w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/><w:bottom w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/><w:right w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/><w:insideH w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/><w:insideV w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/></w:tblBorders>';
	const cellMargins =
		'<w:tblCellMar><w:top w:w="90" w:type="dxa"/><w:left w:w="120" w:type="dxa"/><w:bottom w:w="90" w:type="dxa"/><w:right w:w="120" w:type="dxa"/></w:tblCellMar>';

	const renderRow = (cells: string[], isHeader: boolean, zebra: boolean): string => {
		const trPr = isHeader ? "<w:trPr><w:tblHeader/><w:cantSplit/></w:trPr>" : "<w:trPr><w:cantSplit/></w:trPr>";
		const fill = isHeader ? "1E3A5F" : zebra ? "F8FAFC" : "FFFFFF";
		const tdXml = Array.from({ length: colCount }, (_, idx) => {
			const cellText = cells[idx] ?? "";
			const width = colWidths[idx] ?? 2400;
			const p = docxParagraph(cellText, {
				bold: isHeader,
				color: isHeader ? "FFFFFF" : "1E293B",
				sizeHalfPt: isHeader ? 19 : 18,
				spaceBefore: 0,
				spaceAfter: 0,
			});
			return `<w:tc><w:tcPr><w:tcW w:w="${width}" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="${fill}"/></w:tcPr>${p}</w:tc>`;
		}).join("");
		return `<w:tr>${trPr}${tdXml}</w:tr>`;
	};

	const allRowsXml = [
		renderRow(headers, true, false),
		...rows.map((row, idx) => renderRow(row, false, idx % 2 === 1)),
	].join("");

	return `<w:tbl><w:tblPr><w:tblW w:w="${totalWidth}" w:type="dxa"/><w:tblLayout w:type="fixed"/>${borders}${cellMargins}</w:tblPr><w:tblGrid>${gridXml}</w:tblGrid>${allRowsXml}</w:tbl>`;
}

export interface ReportExportInput {
	id: string;
	title: string;
	markdownContent: string;
	createdBy: string;
	createdAt: number;
}

/** Export an inspection report (or live edited draft) as a standard Word (.docx) document. */
export function exportReportAsDocx(report: ReportExportInput): Buffer {
	const blocks = parseReportMarkdownBlocks(report.markdownContent);
	const bodyParts: string[] = [];
	const hasTopHeading = blocks.some((b) => b.kind === "h1");
	if (!hasTopHeading) {
		bodyParts.push(
			docxParagraph(report.title, {
				style: "Heading1",
				bold: true,
				color: "0F172A",
				sizeHalfPt: 34,
				spaceBefore: 0,
				spaceAfter: 120,
				bottomBorder: "1E3A5F",
			}),
		);
	}
	const exportTime = new Date().toISOString().replace("T", " ").slice(0, 19);
	const metaLine = `归档编号：${report.id}    创建人：${report.createdBy}    导出时间：${exportTime}`;

	let insertedMeta = false;
	for (const block of blocks) {
		if (block.kind === "h1") {
			bodyParts.push(
				docxParagraph(block.text ?? report.title, {
					style: "Heading1",
					bold: true,
					color: "0F172A",
					sizeHalfPt: 34,
					spaceBefore: 0,
					spaceAfter: 100,
					bottomBorder: "1E3A5F",
				}),
			);
			if (!insertedMeta) {
				bodyParts.push(docxParagraph(metaLine, { color: "64748B", sizeHalfPt: 18, spaceBefore: 0, spaceAfter: 180 }));
				insertedMeta = true;
			}
			continue;
		}
		if (!insertedMeta) {
			bodyParts.push(docxParagraph(metaLine, { color: "64748B", sizeHalfPt: 18, spaceBefore: 0, spaceAfter: 180 }));
			insertedMeta = true;
		}
		if (block.kind === "h2") {
			bodyParts.push(
				docxParagraph(block.text ?? "", {
					style: "Heading2",
					bold: true,
					color: "1E3A5F",
					sizeHalfPt: 26,
					spaceBefore: 220,
					spaceAfter: 100,
				}),
			);
		} else if (block.kind === "h3") {
			bodyParts.push(
				docxParagraph(block.text ?? "", {
					style: "Heading3",
					bold: true,
					color: "334155",
					sizeHalfPt: 22,
					spaceBefore: 160,
					spaceAfter: 80,
				}),
			);
		} else if (block.kind === "bullet") {
			bodyParts.push(
				docxParagraph(`•  ${block.text ?? ""}`, {
					color: "1E293B",
					sizeHalfPt: 20,
					spaceBefore: 30,
					spaceAfter: 60,
					indentLeft: 280,
				}),
			);
		} else if (block.kind === "table") {
			bodyParts.push(docxTable(block.headers ?? [], block.rows ?? []));
			bodyParts.push(docxParagraph("", { spaceBefore: 0, spaceAfter: 100 }));
		} else {
			bodyParts.push(
				docxParagraph(block.text ?? "", {
					color: "1E293B",
					sizeHalfPt: 20,
					spaceBefore: 40,
					spaceAfter: 80,
				}),
			);
		}
	}

	const documentXml =
		'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
		'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">' +
		`<w:body>${bodyParts.join("")}` +
		'<w:sectPr><w:pgSz w:w="16838" w:h="11906" w:orient="landscape"/><w:pgMar w:top="1000" w:right="1000" w:bottom="1000" w:left="1000" w:header="500" w:footer="500" w:gutter="0"/></w:sectPr>' +
		"</w:body></w:document>";

	const stylesXml =
		'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
		'<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">' +
		'<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:eastAsia="微软雅黑"/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr></w:rPrDefault></w:docDefaults>' +
		'<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>' +
		'<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:pPr><w:keepNext/></w:pPr><w:rPr><w:b/><w:sz w:val="34"/></w:rPr></w:style>' +
		'<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:pPr><w:keepNext/></w:pPr><w:rPr><w:b/><w:sz w:val="26"/></w:rPr></w:style>' +
		'<w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:basedOn w:val="Normal"/><w:pPr><w:keepNext/></w:pPr><w:rPr><w:b/><w:sz w:val="22"/></w:rPr></w:style>' +
		"</w:styles>";

	const contentTypesXml =
		'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
		'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
		'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
		'<Default Extension="xml" ContentType="application/xml"/>' +
		'<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>' +
		'<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>' +
		"</Types>";

	const rootRelsXml =
		'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
		'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
		'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>' +
		"</Relationships>";

	const docRelsXml =
		'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
		'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
		'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>' +
		"</Relationships>";

	return buildZipArchive([
		{ name: "[Content_Types].xml", data: Buffer.from(contentTypesXml, "utf8") },
		{ name: "_rels/.rels", data: Buffer.from(rootRelsXml, "utf8") },
		{ name: "word/_rels/document.xml.rels", data: Buffer.from(docRelsXml, "utf8") },
		{ name: "word/styles.xml", data: Buffer.from(stylesXml, "utf8") },
		{ name: "word/document.xml", data: Buffer.from(documentXml, "utf8") },
	]);
}

function uniqueSheetName(base: string, used: Set<string>): string {
	const clean =
		base
			.replace(/[\\/*?:[\]]/g, " ")
			.replace(/\s+/g, " ")
			.trim()
			.slice(0, 28) || "明细表";
	let candidate = clean;
	let index = 2;
	while (used.has(candidate)) {
		candidate = `${clean.slice(0, 25)}_${index++}`;
	}
	used.add(candidate);
	return candidate;
}

/** Export an inspection report (or live edited draft) as a multi-sheet Excel (.xlsx) workbook. */
export async function exportReportAsXlsx(report: ReportExportInput): Promise<Buffer> {
	const blocks = parseReportMarkdownBlocks(report.markdownContent);
	const workbook = new ExcelJS.Workbook();
	workbook.creator = "LingJing Inspect";
	workbook.subject = report.title;
	workbook.created = new Date();

	const usedNames = new Set<string>(["报告概览与正文"]);
	const overview = workbook.addWorksheet("报告概览与正文");
	configure(overview, ["章节 / 字段", "详细内容"], [28, 92]);

	const metaRows: Array<[string, string]> = [
		["报告标题", report.title],
		["归档编号", report.id],
		["创建人", report.createdBy],
		["归档时间", new Date(report.createdAt).toISOString().replace("T", " ").slice(0, 19)],
		["导出时间", new Date().toISOString().replace("T", " ").slice(0, 19)],
	];
	for (const [label, value] of metaRows) {
		const row = overview.addRow([safeText(label), safeText(value)]);
		row.alignment = { wrapText: true, vertical: "top" };
	}

	let tableCounter = 0;
	for (const block of blocks) {
		if (block.kind === "bullet" || block.kind === "paragraph") {
			const row = overview.addRow([safeText(block.section), safeText(block.text ?? "")]);
			row.alignment = { wrapText: true, vertical: "top" };
			continue;
		}
		if (block.kind === "table") {
			tableCounter++;
			const headers = (block.headers ?? []).length > 0 ? (block.headers ?? []) : ["列 1"];
			const rows = block.rows ?? [];
			const sheetName = uniqueSheetName(block.section || `明细表${tableCounter}`, usedNames);
			const sheet = workbook.addWorksheet(sheetName);
			const widths = headers.map((header, colIdx) => {
				const longest = Math.max(header.length, ...rows.map((r) => (r[colIdx] ?? "").length), 8);
				return Math.min(Math.max(Math.round(longest * 1.15), 18), 58);
			});
			configure(
				sheet,
				headers.map((h) => safeText(h, 256)),
				widths,
			);
			for (let rIdx = 0; rIdx < rows.length; rIdx++) {
				const rawRow = rows[rIdx] ?? [];
				const row = sheet.addRow(headers.map((_, colIdx) => safeText(rawRow[colIdx] ?? "")));
				row.alignment = { wrapText: true, vertical: "top" };
				if (rIdx % 2 === 1) {
					row.fill = { type: "pattern", pattern: "solid", fgColor: { argb: "FFF8FAFC" } };
				}
			}
		}
	}

	return Buffer.from(await workbook.xlsx.writeBuffer());
}
