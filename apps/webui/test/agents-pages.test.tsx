import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { CheckAgent } from "../src/pages/AgentsPage.js";
import { AgentsPage, agentStatus, installationParameters, resultText } from "../src/pages/AgentsPage.js";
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
	guardProvisioned: true,
	guardVerified: true,
	protectionState: "protected",
	online: true,
	stale: false,
	lastHeartbeatAt: 1_700_000_000_000,
	createdAt: 1_700_000_000_000,
};
const killedAgent: CheckAgent = {
	...agent,
	id: "node-2",
	hostname: "win-app-02.internal",
	displayName: "核心审批主机",
	osType: "windows",
	online: false,
	protectionState: "abnormal_offline",
	killerApp: "任务管理器 (Taskmgr.exe)",
	offlineReason: "被「任务管理器 (Taskmgr.exe)」(PID 4208) 终止",
};
const audit: AgentAuditEvent = {
	id: "audit-1",
	agentId: killedAgent.id,
	hostname: killedAgent.hostname,
	eventType: "guard_detected_kill",
	severity: "critical",
	detailJson: JSON.stringify({
		phase: "guard",
		reportSource: "guard_http_v2",
		guardKeyVersion: 2,
		mode: "forced",
		killerApp: "任务管理器 (Taskmgr.exe)",
		killerPid: 4208,
		offlineReason: "被「任务管理器 (Taskmgr.exe)」(PID 4208) 终止",
		code: "12345678",
		token: "hidden-secret",
	}),
	notified: true,
	occurredAt: 1_700_000_000_000,
	recordedAt: 1_700_000_000_010,
};

describe("灵镜探针与退出审计页面", () => {
	it("手动终端任务排队时不把 API 接收误显示为扫描完成", () => {
		expect(resultText({ ok: false, queued: true, status: "queued", reqId: "job-qa-1" })).toContain(
			"尚未证明终端扫描完成",
		);
		expect(
			resultText({ ok: true, status: "completed", reqId: "job-qa-1", resultBytes: 22, resultSha256: "a".repeat(64) }),
		).toContain("终端结果已持久化");
		expect(resultText({ ok: false, status: "failed", error: "disk full", reqId: "job-qa-1" })).toContain("disk full");
	});
	it("renders the managed endpoint list with offline reason and killer app without watchdog wording", () => {
		const html = renderToStaticMarkup(<AgentsPage initialAgents={[agent, killedAgent]} />);
		expect(html).toContain("灵镜探针");
		expect(html).toContain("财务系统服务器");
		expect(html).toContain("在线受控");
		expect(html).toContain("离线原因");
		expect(html).toContain("任务管理器 (Taskmgr.exe)");
		expect(html).toContain("详情与核查");
		expect(html).not.toContain("看门狗");
		expect(html).not.toContain("/api/projects");
		expect(html).not.toContain("docker");
	});

	it("distinguishes protected, stale, auto-restarted abnormal, never-connected and abnormal endpoints", () => {
		expect(agentStatus(agent).label).toBe("在线受控");
		expect(agentStatus({ ...agent, guardProvisioned: false }).label).toContain("Guard 未置入密钥");
		expect(agentStatus({ ...agent, guardProvisioned: undefined, guardVerified: undefined }).label).toContain(
			"Guard 状态未知",
		);
		expect(agentStatus({ ...agent, guardProvisioned: true, guardVerified: false }).label).toContain("Guard 未验证");
		expect(agentStatus({ ...agent, guardProvisioned: true, guardVerified: true }).label).toBe("在线受控");
		expect(agentStatus({ ...agent, guardProvisioned: true, guardStale: true }).label).toContain("Guard 独立心跳失联");
		expect(agentStatus({ ...agent, stale: true }).label).toBe("心跳超时");
		expect(agentStatus({ ...agent, online: false, protectionState: "abnormal_offline" }).label).toBe("异常离线");
		expect(agentStatus({ ...agent, online: true, protectionState: "protected", abnormalMarked: true }).label).toBe(
			"在线（曾异常重启）",
		);
		expect(agentStatus({ ...agent, online: false, protectionState: "protected", lastHeartbeatAt: 0 }).label).toBe(
			"待首次上线",
		);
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
		expect(JSON.stringify(config)).not.toContain("guardSecret");
		expect(() => installationParameters({ ...enrollment, certPin: null }, "wss://manager.internal/ws/agent")).toThrow(
			"TLS",
		);
		expect(() => installationParameters(enrollment, "http://manager.internal/ws/agent")).toThrow("wss");
	});

	it("renders critical kill audit with killer application without exposing sensitive detail fields", () => {
		const html = renderToStaticMarkup(<ExitAuditPage initialAgents={[agent, killedAgent]} initialAudits={[audit]} />);
		expect(html).toContain("进程被强行终止");
		expect(html).toContain("任务管理器 (Taskmgr.exe)");
		expect(html).toContain("离线应急退出算号");
		expect(html).toContain("导出审计日志");
		expect(html).not.toContain("看门狗");
		expect(html).not.toContain("hidden-secret");
		expect(html).not.toContain("12345678");
		expect(auditSummary(audit)).toContain("任务管理器 (Taskmgr.exe)");
		expect(auditEventLabel("offline_exit_reported")).toBe("离线退出补报");
		expect(auditEventLabel("agent_guard_claim")).toContain("未独立验证");
		expect(auditEventLabel("guard_heartbeat_stale")).toContain("独立心跳失联");
		expect(auditEventLabel("agent_job_result_quarantined")).toBe("任务结果已隔离，待管理员核查");
		expect(auditSummary({ ...audit, eventType: "legacy_guard_claim" })).toContain("不能据此确认强退");
		expect(auditSummary({ ...audit, eventType: "legacy_guard_claim" })).not.toContain("任务管理器");
		expect(auditEventLabel("guard_detected_kill", JSON.stringify({ reportSource: "guard_http" }))).toContain(
			"未独立验证",
		);
		expect(
			auditSummary({ ...audit, detailJson: JSON.stringify({ reportSource: "guard_http", killerApp: "Taskmgr.exe" }) }),
		).toContain("未经独立 Guard v2");
		expect(
			auditSummary({ ...audit, detailJson: JSON.stringify({ reportSource: "guard_http", killerApp: "Taskmgr.exe" }) }),
		).not.toContain("Taskmgr.exe");
		expect(
			auditEventLabel("guard_detected_kill", JSON.stringify({ reportSource: "guard_http_v2", guardKeyVersion: 2 })),
		).toBe("进程被强行终止");
		expect(auditEventLabel("exit_authorized", JSON.stringify({ phase: "offline_code_issued" }))).toContain(
			"未确认退出",
		);
		expect(
			auditSummary({
				...audit,
				eventType: "exit_authorized",
				detailJson: JSON.stringify({ phase: "offline_code_issued" }),
			}),
		).toContain("尚未收到 Guard 独立退出证明");
	});

	it("labels an Agent-only shutdown claim as unverified, not a confirmed normal shutdown", () => {
		const claim: AgentAuditEvent = {
			...audit,
			id: "agent-shutdown-claim",
			eventType: "host_shutdown",
			severity: "info",
			detailJson: JSON.stringify({
				source: "agent",
				reportSource: "agent_ws",
				offlineReason: "宿主机正常关机或重启",
			}),
		};
		const legacyClaim: AgentAuditEvent = {
			...claim,
			id: "legacy-guard-shutdown-report",
			detailJson: JSON.stringify({ source: "guard", reportSource: "guard_http" }),
		};
		const confirmed: AgentAuditEvent = {
			...claim,
			id: "guard-v2-shutdown-report",
			detailJson: JSON.stringify({ source: "guard", reportSource: "guard_http_v2", guardKeyVersion: 2 }),
		};
		expect(auditEventLabel("host_shutdown")).toBe("宿主机关机申报");
		expect(auditSummary(claim)).toContain("待守护进程佐证");
		expect(auditSummary(claim)).not.toContain("正常关机");
		expect(auditSummary(legacyClaim)).toContain("待守护进程佐证");
		expect(auditSummary(confirmed)).toContain("正常关机");
		const html = renderToStaticMarkup(<ExitAuditPage initialAgents={[agent]} initialAudits={[claim]} />);
		expect(html).toContain("旧版或终端自行申报（未独立验证）");
		expect(html).toContain("待守护进程佐证");
		expect(html).not.toContain("宿主机正常关机");
	});

	it("hides exit-code approval and abnormal-marker writeoff from delegated ordinary users", () => {
		const delegated = {
			id: "ordinary-a",
			username: "ordinary-a",
			displayName: "普通终端操作员",
			role: "user" as const,
			isPrimaryAdmin: false,
			permissions: ["agents:read", "agents:manage", "exit_audit:read", "exit_audit:approve"],
		};
		const admin = { ...delegated, id: "admin", username: "admin", role: "admin" as const };
		const abnormalAgent = { ...agent, abnormalMarked: true };
		const ordinaryExit = renderToStaticMarkup(<ExitAuditPage currentUser={delegated} initialAgents={[agent]} />);
		expect(ordinaryExit).not.toContain("在线退出审批");
		expect(ordinaryExit).not.toContain("离线应急退出算号");
		expect(renderToStaticMarkup(<ExitAuditPage currentUser={admin} initialAgents={[agent]} />)).toContain(
			"在线退出审批",
		);
		const ordinaryAgents = renderToStaticMarkup(<AgentsPage currentUser={delegated} initialAgents={[abnormalAgent]} />);
		expect(ordinaryAgents).not.toContain("核销标记");
		expect(renderToStaticMarkup(<AgentsPage currentUser={admin} initialAgents={[abnormalAgent]} />)).toContain(
			"核销标记",
		);
	});

	it("limits 8-digit grant countdown to the valid interval", () => {
		expect(secondsUntil(300_000, 0)).toBe(300);
		expect(secondsUntil(300_000, 299_001)).toBe(1);
		expect(secondsUntil(300_000, 300_000)).toBe(0);
		expect(secondsUntil(300_000, 310_000)).toBe(0);
	});

	it("hides Guard v2 internal WAL metadata and permits admin ack after authorized exit", () => {
		const guardEvent: AgentAuditEvent = {
			id: "guard-v2-clean-audit",
			agentId: "host-01",
			hostname: "kylin-node-01",
			eventType: "guard_detected_kill",
			severity: "critical",
			detailJson: JSON.stringify({
				source: "guard",
				reportSource: "guard_http_v2",
				guardKeyVersion: 2,
				guardWalSequence: 7,
				guardWalPrevious: "a".repeat(64),
				guardWalSignature: "b".repeat(64),
				guardSessionHash: "c".repeat(64),
				bootId: "boot-internal-99",
				permitNonce: "nonce-hidden-1",
				killerApp: "kill",
			}),
			notified: true,
			occurredAt: 1_760_000_000_000,
			recordedAt: 1_760_000_000_100,
		};
		const summary = auditSummary(guardEvent);
		expect(summary).toContain("kill");
		expect(summary).not.toContain("guardWalSequence");
		expect(summary).not.toContain("guardSessionHash");
		expect(summary).not.toContain("boot-internal-99");
		expect(summary).not.toContain("nonce-hidden-1");
		expect(auditEventLabel("guard_key_provisioned")).toBe("Guard 独立密钥已初始化");
		expect(auditEventLabel("initial_enrollment_replaced")).toBe("首次安装凭据已重置");

		const exitedAbnormal: CheckAgent = {
			...agent,
			online: false,
			protectionState: "exit_authorized",
			abnormalMarked: true,
		};
		const adminUser = {
			id: "admin",
			username: "admin",
			displayName: "管理员",
			role: "admin" as const,
			isPrimaryAdmin: true,
			permissions: ["agents:read", "agents:manage"],
		};
		expect(renderToStaticMarkup(<AgentsPage currentUser={adminUser} initialAgents={[exitedAbnormal]} />)).toContain(
			"核销标记",
		);
	});
});
