import { Alert, Button, Card, Col, Progress, Row, Space, Statistic, Table, Tag, Typography } from "antd";
import { useCallback, useEffect, useState } from "react";
import { apiJson } from "../lib/api.js";

interface Notice {
	id: string;
	title: string;
	parse_status: string;
	created_at: number;
}

interface Campaign {
	id: string;
	title: string;
	status: string;
	deadline_at: number | null;
}

interface Agent {
	id: string;
	online: boolean;
	protectionState: string;
}

interface AgentAudit {
	id: string;
	agentId: string;
	eventType: string;
	severity: string;
	occurredAt: number;
}

interface ImpactMatch {
	system_id: string;
	operator_decision: string;
}

interface RemediationProgress {
	total: number;
	closed: number;
	onTime: number;
	overdue: number;
	onTimeRate: number;
	overdueRate: number;
	byDepartment: Record<string, { total: number; closed: number; onTime: number; overdue: number }>;
}

interface DashboardData {
	notices: Notice[];
	campaigns: Campaign[];
	agents: Agent[];
	audits: AgentAudit[];
	progress: RemediationProgress;
	affectedSystems: number;
}

const emptyProgress: RemediationProgress = {
	total: 0,
	closed: 0,
	onTime: 0,
	overdue: 0,
	onTimeRate: 0,
	overdueRate: 0,
	byDepartment: {},
};

async function allRows<T>(path: string, key: string): Promise<T[]> {
	const result: T[] = [];
	for (let offset = 0; ; offset += 200) {
		const page = await apiJson<Record<string, T[]>>(`${path}?limit=200&offset=${offset}`);
		const rows = page[key] ?? [];
		result.push(...rows);
		if (rows.length < 200) return result;
	}
}

function timeLabel(value: number | null): string {
	if (!value) return "未设定";
	return new Date(value < 10_000_000_000 ? value * 1000 : value).toLocaleString("zh-CN");
}

export function DashboardPage({ onNavigate }: { onNavigate?: (page: string) => void }) {
	const [data, setData] = useState<DashboardData>({
		notices: [],
		campaigns: [],
		agents: [],
		audits: [],
		progress: emptyProgress,
		affectedSystems: 0,
	});
	const [loading, setLoading] = useState(true);
	const [error, setError] = useState("");

	const refresh = useCallback(async () => {
		setLoading(true);
		try {
			const [notices, campaigns, agents, audits, progress] = await Promise.all([
				allRows<Notice>("/api/notices", "notices"),
				allRows<Campaign>("/api/campaigns", "campaigns"),
				allRows<Agent>("/api/agents", "agents"),
				apiJson<{ audits: AgentAudit[] }>("/api/agents/audits?limit=100"),
				apiJson<RemediationProgress>("/api/remediation/progress"),
			]);
			const affected = new Set<string>();
			await Promise.all(
				campaigns.map(async (campaign) => {
					const matches = await allRows<ImpactMatch>(
						`/api/campaigns/${encodeURIComponent(campaign.id)}/matches`,
						"matches",
					);
					for (const match of matches) if (match.operator_decision === "confirmed_in") affected.add(match.system_id);
				}),
			);
			setData({
				notices,
				campaigns,
				agents,
				audits: audits.audits,
				progress,
				affectedSystems: affected.size,
			});
			setError("");
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "总览加载失败");
		} finally {
			setLoading(false);
		}
	}, []);

	useEffect(() => {
		void refresh();
	}, [refresh]);

	const pending = data.notices.filter((notice) => notice.parse_status !== "confirmed").length;
	const abnormalAgents = data.agents.filter((agent) => agent.protectionState === "abnormal_offline").length;
	const criticalAudits = data.audits.filter((audit) => audit.severity === "critical");
	const departments = Object.entries(data.progress.byDepartment).map(([name, value]) => ({
		name,
		...value,
		rate: value.total ? Math.round((value.onTime / value.total) * 100) : 0,
	}));

	return (
		<Space orientation="vertical" size="large" style={{ width: "100%" }}>
			<Space wrap style={{ width: "100%", justifyContent: "space-between" }}>
				<div>
					<Typography.Title level={2} style={{ marginBottom: 0 }}>
						排查工作台
					</Typography.Title>
					<Typography.Text type="secondary">通知、专项、整改与检查终端的统一概览</Typography.Text>
				</div>
				<Button onClick={() => void refresh()} loading={loading}>
					刷新
				</Button>
			</Space>
			{error && <Alert type="error" showIcon message="总览数据未能更新" description={error} />}
			{criticalAudits.length > 0 && (
				<Alert
					type="error"
					showIcon
					message={`最近 ${criticalAudits.length} 条严重终端审计告警`}
					description={`最近事件：${criticalAudits[0]?.eventType ?? "未知"}；请立即复核异常退出审计。`}
					action={
						<Button size="small" onClick={() => onNavigate?.("exit-audit")}>
							查看审计
						</Button>
					}
				/>
			)}
			<Row gutter={[16, 16]}>
				<Col xs={24} sm={12} xl={6}>
					<Card>
						<Statistic title="待处理排查通知" value={pending} suffix="份" />
					</Card>
				</Col>
				<Col xs={24} sm={12} xl={6}>
					<Card>
						<Statistic title="受影响系统" value={data.affectedSystems} suffix="套" />
					</Card>
				</Col>
				<Col xs={24} sm={12} xl={6}>
					<Card>
						<Statistic title="部门按期整改率" value={Math.round(data.progress.onTimeRate * 100)} suffix="%" />
					</Card>
				</Col>
				<Col xs={24} sm={12} xl={6}>
					<Card>
						<Statistic
							title="异常离线终端"
							value={abnormalAgents}
							suffix="台"
							{...(abnormalAgents ? { valueStyle: { color: "#cf1322" } } : {})}
						/>
					</Card>
				</Col>
			</Row>
			<Row gutter={[16, 16]}>
				<Col xs={24} xl={14}>
					<Card
						title="最近排查专项"
						extra={
							<Button type="link" onClick={() => onNavigate?.("campaigns")}>
								进入排查向导
							</Button>
						}
					>
						<Table
							rowKey="id"
							size="small"
							pagination={{ pageSize: 5 }}
							dataSource={data.campaigns}
							columns={[
								{ title: "专项", dataIndex: "title", ellipsis: true },
								{ title: "状态", dataIndex: "status", render: (value: string) => <Tag>{value}</Tag> },
								{ title: "截止时间", dataIndex: "deadline_at", render: (value: number | null) => timeLabel(value) },
							]}
						/>
					</Card>
				</Col>
				<Col xs={24} xl={10}>
					<Card
						title="部门整改进度"
						extra={
							<Button type="link" onClick={() => onNavigate?.("remediation")}>
								查看整改
							</Button>
						}
					>
						{departments.length === 0 ? (
							<Typography.Text type="secondary">暂无整改任务</Typography.Text>
						) : (
							departments.map((department) => (
								<div key={department.name} style={{ marginBottom: 14 }}>
									<Space style={{ justifyContent: "space-between", width: "100%" }}>
										<span>{department.name}</span>
										<span>
											{department.onTime}/{department.total} 按期
										</span>
									</Space>
									<Progress
										percent={department.rate}
										size="small"
										status={department.overdue ? "exception" : "normal"}
									/>
								</div>
							))
						)}
					</Card>
				</Col>
			</Row>
		</Space>
	);
}
