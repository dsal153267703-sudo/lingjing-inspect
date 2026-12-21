import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { criticalityMeta, SYSTEM_CRITICALITY_OPTIONS } from "../src/lib/labels.js";
import {
	buildActiveOfflineAlertSignature,
	criticalAlertStorageKey,
	DashboardPage,
} from "../src/pages/DashboardPage.js";
import { InventoryPage } from "../src/pages/InventoryPage.js";
import { RemediationPage } from "../src/pages/RemediationPage.js";
import { ReportsPage } from "../src/pages/ReportsPage.js";
import { RulesPage } from "../src/pages/RulesPage.js";
import { SettingsPage } from "../src/pages/SettingsPage.js";
import { allowedPagesForUser } from "../src/shell/navigation.js";

describe("独立排查工作台页面", () => {
	it("renders notice, affected-system, remediation and abnormal-endpoint cards as interactive drill-down triggers", () => {
		const html = renderToStaticMarkup(<DashboardPage />);
		expect(html).toContain("待处理排查通知");
		expect(html).toContain("受影响系统");
		expect(html).toContain("部门按期整改率");
		expect(html).toContain("异常离线终端");
		expect(html).toContain('data-kpi-card="notices"');
		expect(html).toContain('data-kpi-card="systems"');
		expect(html).toContain('data-kpi-card="remediation"');
		expect(html).toContain('data-kpi-card="agents"');
		expect(html).toContain("查看明细");
		expect(html).not.toContain("/api/projects");
	});

	it("only pops up offline critical alert when active abnormal agents exist and re-triggers on new incidents", () => {
		// All agents healthy -> no popup even if historical critical audit rows exist
		expect(
			buildActiveOfflineAlertSignature(
				[{ id: "agent-1", protectionState: "protected" }],
				[{ id: "aud-1", agentId: "agent-1", severity: "critical" }],
			),
		).toBe("");

		// Active abnormal agent -> produces stable signature for dismiss tracking
		const sig1 = buildActiveOfflineAlertSignature(
			[
				{ id: "agent-1", protectionState: "protected" },
				{ id: "agent-2", protectionState: "abnormal_offline" },
			],
			[{ id: "aud-10", agentId: "agent-2", severity: "critical" }],
		);
		expect(sig1).toBe("agent-2|aud-10");

		// New critical event on same agent -> signature changes so popup automatically reappears
		const sig2 = buildActiveOfflineAlertSignature(
			[
				{ id: "agent-1", protectionState: "protected" },
				{ id: "agent-2", protectionState: "abnormal_offline" },
			],
			[
				{ id: "aud-11", agentId: "agent-2", severity: "critical" },
				{ id: "aud-10", agentId: "agent-2", severity: "critical" },
			],
		);
		expect(sig2).toBe("agent-2|aud-11");
		expect(sig2).not.toBe(sig1);

		// Auto-restarted agent that is back online but still has an unacknowledged abnormal mark -> still pops up alert
		const sigRecovered = buildActiveOfflineAlertSignature(
			[{ id: "agent-3", protectionState: "protected", abnormalMarked: true }],
			[{ id: "aud-12", agentId: "agent-3", severity: "critical" }],
		);
		expect(sigRecovered).toBe("agent-3|aud-12");

		// Per-user session dismissal key isolation
		expect(criticalAlertStorageKey("alice")).not.toBe(criticalAlertStorageKey("bob"));
	});

	it("renders the rule library with AI Word/PDF sync and upload dropzone", () => {
		const html = renderToStaticMarkup(<RulesPage />);
		expect(html).toContain("合规检查规则库");
		expect(html).toContain("导入离线规则包");
		expect(html).toContain("按 Word/PDF 识别结果同步规则");
		expect(html).toContain("新增规则");
		expect(html).not.toContain("/api/security-checks");
	});

	it("renders archived reports with concise Chinese editing and Word/Excel export workflow", () => {
		const html = renderToStaticMarkup(<ReportsPage />);
		expect(html).toContain("排查报告中心");
		expect(html).toContain("Word 文档（.docx）或 Excel 表格（.xlsx）");
		expect(html).toContain("生成并归档");
		expect(html).toContain("报告预览与人工修订");
		expect(html).not.toContain("dangerouslySetInnerHTML");
	});

	it("renders concise Chinese model, IM, and user RBAC tabs while hiding the built-in security/offline tab", () => {
		const html = renderToStaticMarkup(
			<SettingsPage
				currentUser={{
					id: "primary-admin",
					username: "admin",
					displayName: "主管理员",
					role: "admin",
					isPrimaryAdmin: true,
					permissions: ["settings:models", "settings:im"],
				}}
			/>,
		);
		expect(html).toContain("模型配置");
		expect(html).toContain("用户与权限");
		expect(html).toContain("消息通知");
		expect(html).not.toContain("安全与离线");
		expect(html).not.toContain('<script src="http');
		expect(html).not.toContain("fonts.googleapis");
	});

	it("gates sidebar menus, delete actions, and granular remediation controls by user permissions", () => {
		const limitedUser = {
			id: "user-1",
			username: "ops_user",
			displayName: "普通用户",
			role: "user" as const,
			isPrimaryAdmin: false,
			permissions: ["inventory:read", "inventory:write", "remediation:read", "settings:models"],
		};
		expect(allowedPagesForUser(limitedUser)).toEqual(["inventory", "remediation", "settings"]);

		const invHtml = renderToStaticMarkup(<InventoryPage currentUser={limitedUser} />);
		expect(invHtml).toContain("当前账号暂未分配可见资产与组件");
		expect(invHtml).not.toContain("分配用户");

		const remHtml = renderToStaticMarkup(<RemediationPage currentUser={limitedUser} />);
		expect(remHtml).not.toContain("检查临期与逾期");
	});

	it("exposes three-tier system criticality (core / important / normal) labels and write-gated controls", () => {
		expect(SYSTEM_CRITICALITY_OPTIONS.map((opt) => opt.label)).toEqual(["核心系统", "重要系统", "非核心系统"]);
		expect(criticalityMeta("core").label).toBe("核心系统");
		expect(criticalityMeta("important").label).toBe("重要系统");
		expect(criticalityMeta("normal").label).toBe("非核心系统");

		const writerHtml = renderToStaticMarkup(
			<InventoryPage
				currentUser={{
					id: "user-w",
					username: "writer",
					displayName: "资产维护员",
					role: "user",
					isPrimaryAdmin: false,
					permissions: ["inventory:read", "inventory:write"],
				}}
			/>,
		);
		expect(writerHtml).toContain("新增业务系统");
		expect(writerHtml).toContain("级别（核心 / 重要 / 非核心）");
		expect(writerHtml).not.toContain('aria-label="标记 ');

		const readerHtml = renderToStaticMarkup(
			<InventoryPage
				currentUser={{
					id: "user-r",
					username: "reader",
					displayName: "资产只读员",
					role: "user",
					isPrimaryAdmin: false,
					permissions: ["inventory:read"],
				}}
			/>,
		);
		expect(readerHtml).not.toContain("新增业务系统");
		expect(readerHtml).toContain("级别（核心 / 重要 / 非核心）");

		const dashHtml = renderToStaticMarkup(
			<DashboardPage
				currentUser={{
					id: "primary-admin",
					username: "admin",
					displayName: "主管理员",
					role: "admin",
					isPrimaryAdmin: true,
					permissions: ["dashboard:view", "inventory:read", "inventory:write"],
				}}
			/>,
		);
		expect(dashHtml).not.toContain('aria-label="切换 ');
	});
});
