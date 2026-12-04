/** Scoped four-sheet ledger and built-in inspection-summary report archive. */
import { randomUUID } from "node:crypto";
import ExcelJS from "exceljs";
import { z } from "zod";
import type { createAgentStore } from "../agent-store.js";
import type { createInspectionStore, InspectionResult, RemediationTask } from "../inspection-store.js";
import type { createInventoryStore } from "../inventory-store.js";
import type { StructuredLlm } from "../llm/llm-client.js";
import type { createReportStore, InspectionReport } from "../report-store.js";

type InspectionStore = ReturnType<typeof createInspectionStore>;
type InventoryStore = ReturnType<typeof createInventoryStore>;
type AgentStore = ReturnType<typeof createAgentStore>;
type ReportStore = ReturnType<typeof createReportStore>;
export const BUILTIN_INSPECTION_SUMMARY_ID = "builtin-inspection-summary";

function allRows<T>(read: (offset: number) => T[], size = 200): T[] {
	const rows: T[] = [];
	for (let offset = 0; ; offset += size) {
		const page = read(offset);
		rows.push(...page);
		if (page.length < size) return rows;
	}
}
function stripControls(value: string): string {
	return [...value]
		.map((character) => (character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127 ? " " : character))
		.join("");
}
function safeText(value: string, max = 2048): string {
	const bounded = stripControls(value).slice(0, max);
	return /^\s*[=+\-@]/.test(bounded) ? `'${bounded}` : bounded;
}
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
function configure(sheet: ExcelJS.Worksheet, headers: string[], widths: number[]): void {
	sheet.columns = headers.map((header, index) => ({ header, key: `c${index}`, width: widths[index] ?? 20 }));
	sheet.views = [{ state: "frozen", ySplit: 1 }];
	sheet.autoFilter = { from: { row: 1, column: 1 }, to: { row: 1, column: headers.length } };
	const heading = sheet.getRow(1);
	heading.font = { bold: true, color: { argb: "FFFFFFFF" } };
	heading.fill = { type: "pattern", pattern: "solid", fgColor: { argb: "FF254A70" } };
}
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
}

/** Export only this campaign's confirmed systems, results, tasks, and linked-agent audit events. */
export async function exportInspectionLedger(options: InspectionLedgerOptions): Promise<Buffer> {
	const campaign = options.inspection.campaigns.get(options.campaignId);
	if (!campaign) throw new Error("Inspection campaign not found");
	const workbook = new ExcelJS.Workbook();
	workbook.creator = "SentinelInspect";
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
	configure(audit, ["终端 ID", "主机", "事件", "级别", "发生时间", "审计 ID"], [40, 30, 30, 16, 28, 40]);
	const systems = new Map(
		allRows((offset) => options.inventory.listSystems({ limit: 200, offset })).map((system) => [system.id, system]),
	);
	const confirmed = allRows((offset) =>
		options.inspection.listImpactMatches(campaign.id, { limit: 200, offset }),
	).filter((entry) => entry.operator_decision === "confirmed_in");
	const results = finalResults(options.inspection, campaign.id);
	const remediation = tasks(options.inspection, campaign.id);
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
	if (options.agents) {
		const dispatches = allRows((offset) => options.inspection.listDispatches(campaign.id, { limit: 200, offset }));
		const agentIds = new Set(
			dispatches.map((entry) => entry.agent_id).filter((value): value is string => typeof value === "string"),
		);
		for (const agentId of agentIds) {
			for (const event of allRows((offset) => options.agents?.listAudit(agentId, { limit: 200, offset }) ?? [])) {
				if (
					event.occurredAt < campaign.created_at ||
					!["abnormal_exit_attempt", "guard_detected_kill", "abnormal_offline", "tamper_detected"].includes(
						event.eventType,
					)
				)
					continue;
				audit.addRow([
					safeText(event.agentId),
					safeText(event.hostname),
					safeText(event.eventType),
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
	createdBy: string;
	llm?: StructuredLlm;
	reporter?: ReportNarrator;
}): Promise<InspectionReport> {
	const campaign = options.inspection.campaigns.get(options.campaignId);
	if (!campaign) throw new Error("Inspection campaign not found");
	const reviewer = options.createdBy.trim();
	if (!reviewer || reviewer.length > 256) throw new Error("Invalid report author");
	const matches = allRows((offset) => options.inspection.listImpactMatches(campaign.id, { limit: 200, offset })).filter(
		(entry) => entry.operator_decision === "confirmed_in",
	);
	const results = finalResults(options.inspection, campaign.id);
	const remediation = tasks(options.inspection, campaign.id);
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
	let narrative: { summary: string; limitations: string } | null = null;
	if (narrator) {
		try {
			narrative = narrativeSchema.parse(await narrator(context));
		} catch {
			narrative = null;
		}
	}
	const markdown = [
		`# ${markdownCell(campaign.title)} 排查报告初稿`,
		"",
		"## 范围与依据",
		`- 专项 ID：${markdownCell(campaign.id)}`,
		`- 范围：${markdownCell(campaign.scope_summary)}`,
		`- 截止：${campaign.deadline_at ? new Date(campaign.deadline_at).toISOString() : "未设置"}`,
		...(narrative ? [`- AI 摘要（待人工复核）：${markdownCell(narrative.summary)}`] : []),
		"",
		"## 资产与 SBOM 对照",
		"| 系统 | 影响依据 | 置信度 |",
		"| --- | --- | --- |",
		...matches.map(
			(match) =>
				`| ${markdownCell(options.inventory.getSystem(match.system_id)?.name ?? match.system_id)} | ${markdownCell(match.reason)} | ${match.confidence.toFixed(2)} |`,
		),
		"",
		"## 检查结论",
		`- 已汇总条目：${results.length}；已人工终审：${results.length - counts.unreviewed}；未终审：${counts.unreviewed}`,
		`- 确认命中：${counts.hit}；符合：${counts.clear}；不适用：${counts.na}；错误：${counts.error}`,
		`- 疑似误报：${context.suspectedFp}；疑似漏报：${context.suspectedFn}（均需人工复核）`,
		"",
		"## 整改与复核",
		"| 事项 | 状态 | 期限 |",
		"| --- | --- | --- |",
		...remediation.map(
			(task) =>
				`| ${markdownCell(task.title)} | ${markdownCell(task.status)} | ${new Date(task.due_at).toISOString()} |`,
		),
		"",
		"## 证据与文件清单",
		"- 原始证据及附件保存在本专项结果记录中；本报告不复制凭据、密钥或未脱敏材料。",
		"",
		"## 未覆盖项及原因",
		`- ${counts.unreviewed} 条未终审；缺少机检或自查证据的条目须人工复核；组件命中不等于漏洞已确认。`,
		...(narrative ? [`- AI 补充限制（待人工复核）：${markdownCell(narrative.limitations)}`] : []),
	].join("\n");
	const prior = allRows((offset) => options.reports.listByCampaign(campaign.id, { limit: 200, offset })).find(
		(row) => row.markdown_content === markdown,
	);
	if (prior) return prior;
	const created: InspectionReport = {
		id: randomUUID(),
		campaign_id: campaign.id,
		title: `${campaign.title.slice(0, 100)} 排查报告初稿`,
		markdown_content: markdown,
		html_content: renderSafeMarkdown(markdown),
		created_by: reviewer,
		created_at: Date.now(),
	};
	return options.reports.create(created);
}
