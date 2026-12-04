import { Alert, Button, Card, Input, Modal, Select, Space, Statistic, Tag, Timeline, Typography } from "antd";
import { useEffect, useState } from "react";
import { apiBinary, apiJson, apiPages, postJson } from "../lib/api.js";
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

const severityColor: Record<AgentAuditEvent["severity"], string> = {
	critical: "red",
	high: "orange",
	medium: "gold",
	info: "blue",
};
const eventLabels: Record<string, string> = {
	abnormal_exit_attempt: "异常退出尝试",
	guard_detected_kill: "看门狗检测强杀",
	abnormal_offline: "异常失联",
	exit_code_wrong: "退出码错误",
	exit_authorized: "已授权退出",
	offline_exit_reported: "离线退出补报",
	host_shutdown: "主机关机或重启",
	tamper_detected: "审计链篡改",
};
const agentIdPattern = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$/;

export function secondsUntil(expiresAt: number, now: number): number {
	return Math.max(0, Math.ceil((expiresAt - now) / 1000));
}

export function auditEventLabel(eventType: string): string {
	return eventLabels[eventType] ?? eventType;
}

/** Only a small allow-list of non-sensitive audit metadata is rendered. */
export function auditSummary(event: AgentAuditEvent): string {
	let detail: unknown;
	try {
		detail = JSON.parse(event.detailJson) as unknown;
	} catch {
		return "详情格式无效";
	}
	if (!detail || typeof detail !== "object" || Array.isArray(detail)) return "无附加说明";
	const safe = detail as Record<string, unknown>;
	const keys = ["phase", "mode", "signal", "attempts", "source"];
	const parts = keys.flatMap((key) => {
		const value = safe[key];
		if (typeof value !== "string" && typeof value !== "number") return [];
		return [
			`${key}: ${String(value)
				.replace(/\b\d{8}\b/g, "[已隐藏]")
				.slice(0, 80)}`,
		];
	});
	return parts.join("；") || "无附加说明";
}

function agentPath(agentId: string): string {
	if (!agentIdPattern.test(agentId)) throw new Error("终端 ID 格式无效");
	return `/api/agents/${agentId}`;
}

function saveBlob(blob: Blob, filename: string): void {
	const url = URL.createObjectURL(blob);
	const anchor = document.createElement("a");
	anchor.href = url;
	anchor.download = filename;
	anchor.click();
	window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
}

export function ExitAuditPage({
	initialAgents = [],
	initialAudits = [],
}: {
	initialAgents?: CheckAgent[];
	initialAudits?: AgentAuditEvent[];
}) {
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
			if (!/^[A-Z0-9]{6}$/.test(challenge)) throw new Error("请输入检查端显示的 6 位大写字母数字挑战码");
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
			const query = selectedAgentId ? `?agentId=${encodeURIComponent(selectedAgentId)}` : "";
			const blob = await apiBinary(`/api/agents/audits/export${query}`);
			saveBlob(blob, selectedAgentId ? `agent-audits-${selectedAgentId}.ndjson` : "agent-audits.ndjson");
		});

	return (
		<main aria-label="终端退出审计">
			<Space direction="vertical" size="large" style={{ width: "100%" }}>
				<Typography.Title level={2}>终端退出审计</Typography.Title>
				<Typography.Text type="secondary">
					在线退出码仅在本次管理员响应中显示 300 秒；离线应急须由现场终端先生成挑战码。
				</Typography.Text>
				{error && <Alert type="error" showIcon message={error} />}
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
				<Card title="离线应急挑战响应算号器">
					<Space direction="vertical" style={{ width: "100%" }}>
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
							placeholder="检查端显示的 6 位挑战码"
							maxLength={6}
							value={challenge}
							onChange={(event) => setChallenge(event.target.value.toUpperCase())}
						/>
						<Input.TextArea
							aria-label="离线退出原因"
							placeholder="应急原因（将写入不可修改的预审计）"
							value={offlineReason}
							onChange={(event) => setOfflineReason(event.target.value)}
						/>
						<Button type="primary" disabled={busy} onClick={calculateOffline}>
							计算 8 位离线退出码
						</Button>
					</Space>
				</Card>
				<Card
					title="异常退出与失联时间线"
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
							<Button disabled={busy} onClick={exportAudits}>
								导出 NDJSON
							</Button>
						</Space>
					}
				>
					<Timeline
						items={audits.map((event) => ({
							color: severityColor[event.severity],
							children: (
								<Space direction="vertical" size={0}>
									<Space>
										<Tag color={severityColor[event.severity]}>{event.severity}</Tag>
										<strong>{auditEventLabel(event.eventType)}</strong>
										<Typography.Text type="secondary">
											{event.hostname} · {new Date(event.occurredAt).toLocaleString()}
										</Typography.Text>
									</Space>
									<Typography.Text type="secondary">{auditSummary(event)}</Typography.Text>
								</Space>
							),
						}))}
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
				<Alert type="warning" showIcon message="审批码仅给管理员，不会下发给终端；终端只收到授权 ID 与截止时间。" />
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
					<Space direction="vertical" style={{ width: "100%" }}>
						<Alert
							type="warning"
							showIcon
							message="密码仅显示本次；请通过受控渠道交付现场人员，不要截图传播或写入普通日志。"
						/>
						<Typography.Text>
							{grant.mode === "online" ? `授权 ID：${grant.reference}` : `挑战码：${grant.reference}`} · 终端：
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
