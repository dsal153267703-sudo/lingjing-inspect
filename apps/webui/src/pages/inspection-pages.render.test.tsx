import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { CampaignsPage, noticeChecklistDraft, validateChecklistDrafts } from "./CampaignsPage.js";
import { InventoryPage } from "./InventoryPage.js";
import { RemediationPage, remediationNeedsHuman } from "./RemediationPage.js";
import { isTriageAttention, TriagePage } from "./TriagePage.js";

describe("排查工作台页面", () => {
	it("将通知拆解项转换为固定白名单只读探针，不复制未知命令", () => {
		const items = noticeChecklistDraft({
			title: "版本排查",
			riskTypes: ["漏洞"],
			scopeDescription: "内网系统",
			deadlineAt: null,
			checklistItems: [
				{
					title: "核对组件版本",
					category: "主机",
					requirement: "仅查询",
					fillGuide: "填写证据",
					requiredEvidence: "text",
					suggestedProbeKey: "service_version",
					mappedRuleId: "rule-01",
				},
				{
					title: "拒绝未知探针",
					category: "主机",
					requirement: "仅查询",
					fillGuide: "填写证据",
					requiredEvidence: "text",
					suggestedProbeKey: "shell_exec",
				},
			],
		});
		expect(items[0]).toMatchObject({ probeKey: "service_version", mappedRuleId: "rule-01" });
		expect(items[1]).not.toHaveProperty("probeKey");
		expect(() => validateChecklistDrafts(items)).toThrow("白名单服务");
		if (items[0]) items[0].probeParams = { service: "nginx" };
		expect(() => validateChecklistDrafts(items)).not.toThrow();
	});
	it("拒绝越界端口和不完整的只读配置探针参数", () => {
		const base = {
			title: "只读核验",
			category: "主机",
			requirement: "读取",
			fillGuide: "填报",
			requiredEvidence: "text",
		} as const;
		expect(() =>
			validateChecklistDrafts([{ ...base, probeKey: "port_listen_check", probeParams: { port: 70000 } }]),
		).toThrow("1–65535");
		expect(() =>
			validateChecklistDrafts([{ ...base, probeKey: "config_grep", probeParams: { config: "os-release" } }]),
		).toThrow("匹配词");
		expect(() =>
			validateChecklistDrafts([
				{ ...base, probeKey: "config_grep", probeParams: { config: "os-release", pattern: "VERSION" } },
			]),
		).not.toThrow();
	});
	it("疑似误报漏报及待核验整改明确需要人工复核", () => {
		expect(isTriageAttention({ ai_triage_flag: "suspected_fp" })).toBe(true);
		expect(isTriageAttention({ ai_triage_flag: "suspected_fn" })).toBe(true);
		expect(isTriageAttention({ ai_triage_flag: "verified" })).toBe(false);
		expect(remediationNeedsHuman({ status: "pending_verify" })).toBe(true);
		expect(remediationNeedsHuman({ status: "disputed" })).toBe(true);
		expect(remediationNeedsHuman({ status: "verified_closed" })).toBe(false);
	});
	it.each([
		["专项发起", CampaignsPage, "排查发起向导"],
		["资产台账", InventoryPage, "业务系统与 SBOM 资产台账"],
		["结果甄别", TriagePage, "排查结果汇总与 AI 甄别"],
		["整改跟踪", RemediationPage, "整改跟踪与人工介入"],
	])("%s 服务端静态渲染不依赖浏览器、项目切换器或外网资源", (_name, Page, title) => {
		const html = renderToStaticMarkup(<Page />);
		expect(html).toContain(title);
		// Ant Design inline SVG has the standard xmlns="http://www.w3.org/2000/svg";
		// that namespace is not a network fetch. Assert only fetch-bearing resource URLs.
		expect(html).not.toMatch(/<(?:script|link|img)\b[^>]*(?:src|href)=["']https?:\/\//i);
		expect(html).not.toMatch(/ProjectSwitcher|ProjectGate|渗透测试/);
	});
});
