import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { DashboardPage } from "../src/pages/DashboardPage.js";
import { ReportsPage } from "../src/pages/ReportsPage.js";
import { RulesPage } from "../src/pages/RulesPage.js";
import { SettingsPage } from "../src/pages/SettingsPage.js";

describe("独立排查工作台页面", () => {
	it("renders notice, affected-system, remediation and abnormal-endpoint cards", () => {
		const html = renderToStaticMarkup(<DashboardPage />);
		expect(html).toContain("待处理排查通知");
		expect(html).toContain("受影响系统");
		expect(html).toContain("部门按期整改率");
		expect(html).toContain("异常离线终端");
		expect(html).not.toContain("/api/projects");
	});

	it("renders the offline rule library and bounded import action", () => {
		const html = renderToStaticMarkup(<RulesPage />);
		expect(html).toContain("合规检查规则库");
		expect(html).toContain("导入离线规则包");
		expect(html).toContain("新增规则");
		expect(html).not.toContain("/api/security-checks");
	});

	it("renders archived reports with an editable Markdown workflow", () => {
		const html = renderToStaticMarkup(<ReportsPage />);
		expect(html).toContain("排查报告中心");
		expect(html).toContain("生成并归档");
		expect(html).toContain("报告预览与人工微调");
		expect(html).not.toContain("dangerouslySetInnerHTML");
	});

	it("renders the four model roles, IM and security tabs without external assets", () => {
		const html = renderToStaticMarkup(<SettingsPage />);
		expect(html).toContain("内网模型与四角色");
		expect(html).toContain("IM 通知");
		expect(html).toContain("安全与离线");
		expect(html).not.toContain('<script src="http');
		expect(html).not.toContain("fonts.googleapis");
	});
});
