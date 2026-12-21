import { AlertFilled } from "@ant-design/icons";
import { Alert, Button, Card, Input, Modal, Select, Space, Statistic, Tag, Timeline, Typography } from "antd";
import { useEffect, useState } from "react";
import { DownloadActionCard } from "../components/FileTransferUI.js";
import { agentIdPattern, agentPath, apiBinary, apiJson, apiPages, downloadBlob, postJson } from "../lib/api.js";
import {
	auditEventLabel as formatAuditEventLabel,
	type ParsedAuditDetail,
	parseSafeAuditDetail,
	severityMeta,
} from "../lib/labels.js";
import type { ConsoleUserSession } from "../shell/navigation.js";
import type { CheckAgent } from "./AgentsPage.js";
import { agentStatus } from "./AgentsPage.js";

export interface AgentAuditEvent {
	id: string;
	agentId: string;
	hostname: string;
	eventType: string;
	severity: "critical" | "high" | "medium" | "info";
	detailJson: string;
	notified: boolean;
	occurredAt: number;
	recordedAt: number;
}
interface OnlineGrant {
	authorization: { id: string; expiresAt: number; status: string };
	code: string;
	notice: { t: "exit_grant_notice"; authId: string; expiresAt: number };
}
interface OfflineGrant {
	agentId: string;
	challenge: string;
	code: string;
	window: number;
	expiresAt: number;
}
type VisibleGrant = { mode: "online" | "offline"; agentId: string; reference: string; code: string; expiresAt: number };

function timelineDotColor(severity: AgentAuditEvent["severity"]): string {
	switch (severity) {
		case "critical":
			return "red";
		case "high":
			return "orange";
		case "medium":
			return "gold";
		default:
			return "blue";
	}
}

export function secondsUntil(expiresAt: number, now: number): number {
	return Math.max(0, Math.ceil((expiresAt - now) / 1000));
}

export function auditEventLabel(eventType: string, detailJson?: string): string {
	return formatAuditEventLabel(eventType, detailJson);
}

function redactDigits(text: string): string {
	return text.replace(/\b\d{8}\b/g, "[已隐藏]");
}

function formatAuditSummary(parsed: ParsedAuditDetail): string {
	const parts: string[] = [];
	if (parsed.offlineReason) {
		parts.push(`离线原因：${redactDigits(parsed.offlineReason).slice(0, 140)}`);
	}
	if (parsed.killerApp && !parsed.offlineReason?.includes(parsed.killerApp)) {
		parts.push(`终止应用：${redactDigits(parsed.killerApp).slice(0, 100)}`);
	}
	for (const item of parsed.items.slice(0, 4)) {
		parts.push(`${item.label}：${redactDigits(item.value).slice(0, 80)}`);
	}
	return parts.join("；") || "无附加说明";
}

/** Only safe, non-sensitive audit details (offline reason, killer app, and benign metadata) are rendered. */
export function auditSummary(event: AgentAuditEvent): string {
	return formatAuditSummary(parseSafeAuditDetail(event.detailJson, event.eventType));
}

export function ExitAuditPage({
	initialAgents = [],
	initialAudits = [],
	currentUser,
	liveAlertSeq = 0,
}: {
	initialAgents?: CheckAgent[];
	initialAudits?: AgentAuditEvent[];
	currentUser?: ConsoleUserSession | undefined;
	liveAlertSeq?: number;
}) {
	const canApprove = !currentUser || currentUser.role === "admin";
	const [agents, setAgents] = useState(initialAgents);
	const [audits, setAudits] = useState(initialAudits);
	const [selectedAgentId, setSelectedAgentId] = useState("");
	const [pendingAgent, setPendingAgent] = useState<CheckAgent | null>(null);
	const [approveReason, setApproveReason] = useState("");
	const [offlineAgentId, setOfflineAgentId] = useState("");
	const [challenge, setChallenge] = useState("");
	const [offlineReason, setOfflineReason] = useState("");
	const [grant, setGrant] = useState<VisibleGrant | null>(null);
	const [now, setNow] = useState(Date.now());
	const [busy, setBusy] = useState(false);
	const [exporting, setExporting] = useState(false);
	const [error, setError] = useState("");
	const [revision, setRevision] = useState(0);

	useEffect(() => {
		void revision;
		let active = true;
		const refresh = () => {
			const query = selectedAgentId ? `&agentId=${encodeURIComponent(selectedAgentId)}` : "";
			void Promise.all([
				apiPages<CheckAgent>("/api/agents", "agents"),
				apiJson<{ audits: AgentAuditEvent[] }>(`/api/agents/audits?limit=100${query}`),
			]).then(
				([agentRows, auditPage]) => {
					if (active) {
						setAgents(agentRows);
						setAudits(auditPage.audits);
						setError("");
					}
				},
				(reason: unknown) => {
					if (active) setError(reason instanceof Error ? reason.message : "退出审计加载失败");
				},
			);
		};
		refresh();
		const timer = window.setInterval(refresh, 10_000);
		return () => {
			active = false;
			window.clearInterval(timer);
		};
	}, [revision, selectedAgentId]);

	useEffect(() => {
		if (liveAlertSeq > 0) {
			setRevision((value) => value + 1);
		}
	}, [liveAlertSeq]);

	useEffect(() => {
		if (!grant) return;
		const timer = window.setInterval(() => setNow(Date.now()), 1000);
		return () => window.clearInterval(timer);
	}, [grant]);
	useEffect(() => {
		if (grant && secondsUntil(grant.expiresAt, now) === 0) setGrant(null);
	}, [grant, now]);

	const run = async (operation: () => Promise<void>) => {
		if (busy) return;
		setBusy(true);
		setError("");
		try {
			await operation();
		} catch (reason) {
			setError(reason instanceof Error ? reason.message : "操作失败");
		} finally {
			setBusy(false);
		}
	};
	const approve = () =>
		void run(async () => {
			if (!pendingAgent || !pendingAgent.online) throw new Error("仅在线终端可申请受控退出");
			if (!approveReason.trim()) throw new Error("请填写在线退出审批原因");
			const result = await postJson<OnlineGrant>(`${agentPath(pendingAgent.id)}/exit-approve`, {
				reason: approveReason.trim(),
			});
			if (!/^\d{8}$/.test(result.code) || result.notice.authId !== result.authorization.id)
				throw new Error("授权响应格式无效");
			setGrant({
				mode: "online",
				agentId: pendingAgent.id,
				reference: result.authorization.id,
				code: result.code,
				expiresAt: result.authorization.expiresAt,
			});
			setNow(Date.now());
			setPendingAgent(null);
			setApproveReason("");
			setRevision((value) => value + 1);
		});
	const calculateOffline = () =>
		void run(async () => {
			if (!agentIdPattern.test(offlineAgentId)) throw new Error("请选择有效终端");
			if (!/^[A-Z0-9]{6}$/.test(challenge)) throw new Error("请输入终端显示的 6 位大写字母数字挑战码");
			if (!offlineReason.trim()) throw new Error("请填写离线应急退出原因");
			const result = await postJson<OfflineGrant>(`${agentPath(offlineAgentId)}/offline-code`, {
				reason: offlineReason.trim(),
				challenge,
			});
			if (!/^\d{8}$/.test(result.code) || result.agentId !== offlineAgentId || result.challenge !== challenge)
				throw new Error("离线算号响应格式无效");
			setGrant({
				mode: "offline",
				agentId: result.agentId,
				reference: result.challenge,
				code: result.code,
				expiresAt: result.expiresAt,
			});
			setNow(Date.now());
			setChallenge("");
			setOfflineReason("");
			setRevision((value) => value + 1);
		});
	const exportAudits = () =>
		void run(async () => {
			setExporting(true);
			try {
				const query = selectedAgentId ? `?agentId=${encodeURIComponent(selectedAgentId)}` : "";
				const blob = await apiBinary(`/api/agents/audits/export${query}`);
				downloadBlob(blob, selectedAgentId ? `agent-audits-${selectedAgentId}.ndjson` : "agent-audits.ndjson");
			} finally {
				setExporting(false);
			}
		});

	return (
		<main aria-label="终端退出审计">
			<Space orientation="vertical" size="large" style={{ width: "100%" }}>
				<div>
					<Typography.Title level={2} style={{ marginBottom: 4 }}>
						终端退出审计
					</Typography.Title>
					<Typography.Text type="secondary">
						记录终端异常离线原因与终止应用名称；在线退出动态码有效期 300 秒，离线退出需使用现场挑战码校验。
					</Typography.Text>
				</div>
				{error && <Alert type="error" showIcon title={error} />}

				{canApprove && (
					<>
						<Card title="在线退出审批">
							<Space wrap>
								{agents.map((agent) => (
									<Button key={agent.id} disabled={busy || !agent.online} onClick={() => setPendingAgent(agent)}>
										{agent.hostname} <Tag color={agentStatus(agent).color}>{agentStatus(agent).label}</Tag>
									</Button>
								))}
							</Space>
							{agents.length === 0 && <Typography.Text type="secondary">暂无已登记终端。</Typography.Text>}
						</Card>
						<Card title="离线应急退出算号">
							<Space orientation="vertical" style={{ width: "100%" }}>
								<Select
									aria-label="离线终端"
									placeholder="选择终端"
									value={offlineAgentId || null}
									style={{ width: 280 }}
									options={agents.map((agent) => ({ value: agent.id, label: `${agent.hostname} (${agent.id})` }))}
									onChange={setOfflineAgentId}
								/>
								<Input
									aria-label="6 位挑战码"
									placeholder="输入终端显示的 6 位挑战码"
									maxLength={6}
									style={{ maxWidth: 280 }}
									value={challenge}
									onChange={(event) => setChallenge(event.target.value.toUpperCase())}
								/>
								<Input.TextArea
									aria-label="离线退出原因"
									placeholder="填写应急退出说明（将永久记入审计日志）"
									value={offlineReason}
									onChange={(event) => setOfflineReason(event.target.value)}
								/>
								<Button type="primary" disabled={busy} onClick={calculateOffline}>
									计算 8 位离线退出码
								</Button>
							</Space>
						</Card>
					</>
				)}

				<DownloadActionCard
					kind="doc"
					title="导出终端离线与退出审计日志"
					description="导出所选或全部终端的完整离线溯源记录（包含终止应用、离线原因与时间戳），便于留档核查。"
					badges={["逐行日志 (.ndjson)", selectedAgentId ? `仅当前筛选终端` : "全部终端"]}
					buttonLabel="导出审计日志"
					loading={exporting}
					disabled={busy}
					onDownload={exportAudits}
				/>

				<Card
					title="异常离线与退出时间线"
					extra={
						<Space>
							<Select
								aria-label="筛选终端"
								style={{ width: 200 }}
								value={selectedAgentId || "all"}
								options={[
									{ value: "all", label: "全部终端" },
									...agents.map((agent) => ({ value: agent.id, label: agent.hostname })),
								]}
								onChange={(value) => setSelectedAgentId(value === "all" ? "" : value)}
							/>
							<Button onClick={() => setRevision((value) => value + 1)}>刷新</Button>
						</Space>
					}
				>
					<Timeline
						items={audits.map((event) => {
							const parsed = parseSafeAuditDetail(event.detailJson, event.eventType);
							const sev = severityMeta(event.severity);
							return {
								color: timelineDotColor(event.severity),
								content: (
									<Space orientation="vertical" size={4}>
										<Space wrap>
											<Tag color={sev.color}>{sev.label}</Tag>
											<strong>{auditEventLabel(event.eventType, event.detailJson)}</strong>
											{parsed.killerApp && (
												<span className="offline-killer-badge">
													<AlertFilled /> 终止应用：{parsed.killerApp}
												</span>
											)}
											<Typography.Text type="secondary">
												{event.hostname} · {new Date(event.occurredAt).toLocaleString("zh-CN")}
											</Typography.Text>
										</Space>
										<Typography.Text type="secondary">{formatAuditSummary(parsed)}</Typography.Text>
									</Space>
								),
							};
						})}
					/>
					{audits.length === 0 && <Typography.Text type="secondary">暂无审计记录。</Typography.Text>}
				</Card>
			</Space>

			<Modal
				title={pendingAgent ? `同意 ${pendingAgent.hostname} 受控退出` : "在线退出审批"}
				open={pendingAgent !== null}
				onCancel={() => {
					setPendingAgent(null);
					setApproveReason("");
				}}
				onOk={approve}
				okText="签发 8 位动态码"
				confirmLoading={busy}
				destroyOnHidden
			>
				<Alert type="warning" showIcon title="退出码仅展示给审批管理员，终端仅接收授权状态与有效期。" />
				<Input.TextArea
					aria-label="在线退出原因"
					value={approveReason}
					onChange={(event) => setApproveReason(event.target.value)}
					placeholder="请输入审批原因"
					style={{ marginTop: 16 }}
				/>
			</Modal>

			<Modal
				title={grant?.mode === "offline" ? "离线应急退出码" : "在线退出动态码"}
				open={grant !== null}
				onCancel={() => setGrant(null)}
				footer={<Button onClick={() => setGrant(null)}>已记录，关闭并清除</Button>}
				destroyOnHidden
			>
				{grant && (
					<Space orientation="vertical" style={{ width: "100%" }}>
						<Alert type="warning" showIcon title="动态码仅展示本次，请通过安全方式告知现场维护人员，勿截图传播。" />
						<Typography.Text>
							{grant.mode === "online" ? `授权编号：${grant.reference}` : `挑战码：${grant.reference}`} · 终端：
							{grant.agentId}
						</Typography.Text>
						<Typography.Title level={2} copyable={{ text: grant.code }} style={{ letterSpacing: "0.2em" }}>
							{grant.code}
						</Typography.Title>
						<Statistic title="剩余有效时间（秒）" value={secondsUntil(grant.expiresAt, now)} />
					</Space>
				)}
			</Modal>
		</main>
	);
}
