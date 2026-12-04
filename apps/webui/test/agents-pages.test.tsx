import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { CheckAgent } from "../src/pages/AgentsPage.js";
import { AgentsPage, agentStatus, installationParameters } from "../src/pages/AgentsPage.js";
import type { AgentAuditEvent } from "../src/pages/ExitAuditPage.js";
import { auditEventLabel, auditSummary, ExitAuditPage, secondsUntil } from "../src/pages/ExitAuditPage.js";

const agent: CheckAgent = {
	id: "node-1",
	hostname: "node-1.internal",
	displayName: "财务系统服务器",
	osType: "kylinos",
	osDistro: "Kylin V10",
	osArch: "amd64",
	ipAddrs: ["10.0.0.5"],
	agentVersion: "1.0.0",
	guardEnabled: true,
	protectionState: "protected",
	online: true,
	stale: false,
	lastHeartbeatAt: 1_700_000_000_000,
	createdAt: 1_700_000_000_000,
};
const audit: AgentAuditEvent = {
	id: "audit-1",
	agentId: agent.id,
	hostname: agent.hostname,
	eventType: "guard_detected_kill",
	severity: "critical",
	detailJson: JSON.stringify({ phase: "guard", mode: "forced", code: "12345678", token: "hidden-secret" }),
	notified: true,
	occurredAt: 1_700_000_000_000,
	recordedAt: 1_700_000_000_010,
};

describe("检查终端与退出审计页面", () => {
	it("renders the managed endpoint list and read-only actions without legacy routes", () => {
		const html = renderToStaticMarkup(<AgentsPage initialAgents={[agent]} />);
		expect(html).toContain("检查终端");
		expect(html).toContain("财务系统服务器");
		expect(html).toContain("在线受控");
		expect(html).toContain("触发采集");
		expect(html).not.toContain("/api/projects");
		expect(html).not.toContain("docker");
	});

	it("distinguishes protected, stale and abnormal endpoints", () => {
		expect(agentStatus(agent).label).toBe("在线受控");
		expect(agentStatus({ ...agent, stale: true }).label).toBe("心跳超时");
		expect(agentStatus({ ...agent, online: false, protectionState: "abnormal_offline" }).label).toBe("异常失联");
	});

	it("builds one-time Go enrollment JSON only for a pinned WSS gateway", () => {
		const enrollment = {
			agent,
			token: "fixture-token",
			deviceSecret: "fixture-base64-secret",
			certPin: "a".repeat(64),
		};
		const config = JSON.parse(installationParameters(enrollment, "wss://manager.internal:8443/ws/agent")) as Record<
			string,
			unknown
		>;
		expect(config.managerUrl).toBe("wss://manager.internal:8443/ws/agent");
		expect(config.agentId).toBe(agent.id);
		expect(config.token).toBe("fixture-token");
		expect(config.guardIpc).toBe("/run/sentinel-agent/guard/guard.sock");
		expect(() => installationParameters({ ...enrollment, certPin: null }, "wss://manager.internal/ws/agent")).toThrow(
			"TLS",
		);
		expect(() => installationParameters(enrollment, "http://manager.internal/ws/agent")).toThrow("wss");
	});

	it("renders critical kill audit without exposing sensitive detail fields", () => {
		const html = renderToStaticMarkup(<ExitAuditPage initialAgents={[agent]} initialAudits={[audit]} />);
		expect(html).toContain("看门狗检测强杀");
		expect(html).toContain("离线应急挑战响应算号器");
		expect(html).toContain("导出 NDJSON");
		expect(html).not.toContain("hidden-secret");
		expect(html).not.toContain("12345678");
		expect(auditSummary(audit)).toContain("phase: guard");
		expect(auditEventLabel("offline_exit_reported")).toBe("离线退出补报");
	});

	it("limits 8-digit grant countdown to the valid interval", () => {
		expect(secondsUntil(300_000, 0)).toBe(300);
		expect(secondsUntil(300_000, 299_001)).toBe(1);
		expect(secondsUntil(300_000, 300_000)).toBe(0);
		expect(secondsUntil(300_000, 310_000)).toBe(0);
	});
});
