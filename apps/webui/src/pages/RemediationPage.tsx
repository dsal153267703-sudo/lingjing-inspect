import { Alert, Button, Card, Empty, Flex, Input, Modal, Select, Space, Statistic, Table, Tag, Typography } from "antd";
import { useCallback, useEffect, useMemo, useState } from "react";
import { apiJson, postJson } from "../lib/api.js";
import { remediationActionLabel, remediationStatusMeta } from "../lib/labels.js";
import { type ConsoleUserSession, hasRemediationPermission } from "../shell/navigation.js";

interface Campaign {
	id: string;
	title: string;
}
interface System {
	id: string;
	name: string;
	department: string;
}
interface RemediationTask {
	id: string;
	campaign_id: string;
	result_id: string;
	system_id: string;
	owner_id: string | null;
	title: string;
	severity: string;
	status: string;
	dispute_reason: string | null;
	remediation_note: string | null;
	due_at: number;
	remind_count: number;
	last_reminded_at: number | null;
	closed_at: number | null;
}
interface RemediationLog {
	id: number;
	task_id: string;
	actor: string;
	action: string;
	detail: string;
	created_at: number;
}
interface Progress {
	total: number;
	closed: number;
	onTime: number;
	overdue: number;
	onTimeRate: number;
	overdueRate: number;
	byDepartment: Record<string, { total: number; closed: number; onTime: number; overdue: number }>;
}
type Action = "submit" | "dispute" | "escalate" | "finalize" | "resolve";
const emptyProgress: Progress = {
	total: 0,
	closed: 0,
	onTime: 0,
	overdue: 0,
	onTimeRate: 0,
	overdueRate: 0,
	byDepartment: {},
};
const actionable = new Set(["open", "in_progress", "overdue"]);
const manual = new Set(["disputed", "escalated"]);
function dateTime(value: number | null): string {
	return value ? new Date(value).toLocaleString() : "—";
}
export function remediationNeedsHuman(task: Pick<RemediationTask, "status">): boolean {
	return manual.has(task.status) || task.status === "pending_verify";
}

export function RemediationPage({ currentUser }: { currentUser?: ConsoleUserSession | undefined } = {}) {
	const canViewLogs = hasRemediationPermission(currentUser, "remediation:read");
	const canSubmit = hasRemediationPermission(currentUser, "remediation:submit");
	const canDispute = hasRemediationPermission(currentUser, "remediation:dispute");
	const canEscalate = hasRemediationPermission(currentUser, "remediation:escalate");
	const canRetest = hasRemediationPermission(currentUser, "remediation:retest");
	const canFinalize = !currentUser || currentUser.role === "admin";
	const canResolve = !currentUser || currentUser.role === "admin";
	const canScan = hasRemediationPermission(currentUser, "remediation:scan");
	const [campaigns, setCampaigns] = useState<Campaign[]>([]);
	const [systems, setSystems] = useState<System[]>([]);
	const [campaignId, setCampaignId] = useState("");
	const [tasks, setTasks] = useState<RemediationTask[]>([]);
	const [queue, setQueue] = useState<RemediationTask[]>([]);
	const [progress, setProgress] = useState<Progress>(emptyProgress);
	const [search, setSearch] = useState("");
	const [department, setDepartment] = useState<string | undefined>();
	const [editing, setEditing] = useState<{ task: RemediationTask; action: Action } | null>(null);
	const [reason, setReason] = useState("");
	const [verdict, setVerdict] = useState("verified_closed");
	const [logTask, setLogTask] = useState<RemediationTask | null>(null);
	const [logs, setLogs] = useState<RemediationLog[]>([]);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [info, setInfo] = useState("");

	const refresh = useCallback(async (selected: string): Promise<void> => {
		const filter = selected ? `campaignId=${encodeURIComponent(selected)}&` : "";
		const [campaignReply, systemReply, taskReply, queueReply, progressReply] = await Promise.all([
			apiJson<{ campaigns: Campaign[] }>("/api/campaigns?limit=200"),
			apiJson<{ systems: System[] }>("/api/inventory/systems?limit=200"),
			apiJson<{ tasks: RemediationTask[] }>(`/api/remediation?${filter}limit=200`),
			apiJson<{ tasks: RemediationTask[] }>(`/api/remediation/queue?${filter}limit=200`),
			apiJson<Progress>(`/api/remediation/progress?${filter}`),
		]);
		setCampaigns(campaignReply.campaigns);
		setSystems(systemReply.systems);
		setTasks(taskReply.tasks);
		setQueue(queueReply.tasks);
		setProgress(progressReply);
		setCampaignId(selected);
	}, []);
	useEffect(() => {
		void refresh("").catch((cause: unknown) => setError(cause instanceof Error ? cause.message : "整改数据加载失败"));
	}, [refresh]);
	const systemById = useMemo(() => new Map(systems.map((system) => [system.id, system])), [systems]);
	const visible = tasks.filter((task) => {
		const system = systemById.get(task.system_id);
		const text = `${task.title} ${system?.name ?? ""} ${task.id}`.toLowerCase();
		return text.includes(search.trim().toLowerCase()) && (!department || system?.department === department);
	});
	const departments = [...new Set(systems.map((system) => system.department).filter(Boolean))];
	const dueSoon = visible.filter(
		(task) => actionable.has(task.status) && task.due_at > Date.now() && task.due_at - Date.now() <= 86_400_000,
	).length;

	async function act(operation: () => Promise<void>): Promise<void> {
		setBusy(true);
		setError("");
		setInfo("");
		try {
			await operation();
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "整改操作失败");
		} finally {
			setBusy(false);
		}
	}
	function openAction(task: RemediationTask, action: Action): void {
		setEditing({ task, action });
		setReason("");
		setVerdict(action === "resolve" ? "open" : "verified_closed");
	}
	async function applyAction(): Promise<void> {
		if (!editing) return;
		const { task, action } = editing;
		const clean = reason.trim();
		if (!clean) {
			setError("请填写处理依据或说明");
			return;
		}
		await act(async () => {
			const base = `/api/remediation/${encodeURIComponent(task.id)}`;
			if (action === "submit" || action === "dispute") {
				if (!task.owner_id) throw new Error("工单未绑定责任人，无法代为提交或申诉");
				await postJson(
					`${base}/${action}`,
					action === "submit" ? { ownerId: task.owner_id, note: clean } : { ownerId: task.owner_id, reason: clean },
				);
			} else if (action === "escalate") await postJson(`${base}/escalate`, { reason: clean });
			else if (action === "finalize") await postJson(`${base}/finalize`, { verdict, reason: clean });
			else await postJson(`${base}/resolve`, { verdict, reason: clean });
			setEditing(null);
			await refresh(campaignId);
			setInfo(action === "submit" ? "整改已提交，自动只读复测仅提供证据，仍需人工核验闭环" : "处理结论已写入工单日志");
		});
	}
	async function retest(task: RemediationTask): Promise<void> {
		await act(async () => {
			await postJson(`/api/remediation/${encodeURIComponent(task.id)}/retest`, {});
			await refresh(campaignId);
			setInfo("已触发只读复测；请查看证据日志后人工终审，系统不会自动判定清除");
		});
	}
	async function scan(): Promise<void> {
		await act(async () => {
			const result = await postJson<{ dueSoon: number; overdue: number; queued: number }>("/api/remediation/scan", {});
			await refresh(campaignId);
			setInfo(`期限扫描完成：临期 ${result.dueSoon}，逾期 ${result.overdue}，待补发 ${result.queued}`);
		});
	}
	async function viewLogs(task: RemediationTask): Promise<void> {
		setLogTask(task);
		setLogs([]);
		try {
			const result = await apiJson<{ logs: RemediationLog[] }>(`/api/remediation/${encodeURIComponent(task.id)}`);
			setLogs(result.logs);
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "读取催办和复测日志失败");
		}
	}
	return (
		<Space orientation="vertical" size="large" style={{ width: "100%" }}>
			<Typography.Title level={2}>整改跟踪与人工介入</Typography.Title>
			<Typography.Text type="secondary">
				逾期与临期催办、争议人工处置和检查端只读复测；自动复测不等于自动闭环。
			</Typography.Text>
			{error ? <Alert type="error" showIcon title={error} /> : null}
			{info ? <Alert type="success" showIcon title={info} /> : null}
			<Space wrap>
				<Select
					aria-label="筛选专项"
					allowClear
					style={{ minWidth: 240 }}
					placeholder="全部专项"
					value={campaignId || undefined}
					options={campaigns.map((item) => ({ label: item.title, value: item.id }))}
					onChange={(value: string | undefined) =>
						void refresh(value ?? "").catch((cause: unknown) =>
							setError(cause instanceof Error ? cause.message : "整改数据加载失败"),
						)
					}
				/>
				<Input.Search
					aria-label="搜索整改工单"
					placeholder="系统、工单或事项"
					value={search}
					onChange={(event) => setSearch(event.target.value)}
					style={{ width: 240 }}
				/>
				<Select
					aria-label="筛选部门"
					allowClear
					placeholder="全部部门"
					style={{ width: 160 }}
					value={department}
					options={departments.map((value) => ({ label: value, value }))}
					onChange={setDepartment}
				/>
				<Button
					loading={busy}
					onClick={() =>
						void refresh(campaignId).catch((cause: unknown) =>
							setError(cause instanceof Error ? cause.message : "整改数据加载失败"),
						)
					}
				>
					刷新
				</Button>
				{canScan ? (
					<Button loading={busy} onClick={() => void scan()}>
						检查临期与逾期
					</Button>
				) : null}
			</Space>
			<Flex gap={12} wrap>
				<Card>
					<Statistic title="工单总数" value={progress.total} />
				</Card>
				<Card>
					<Statistic title="人工核验闭环" value={progress.closed} />
				</Card>
				<Card>
					<Statistic title="按期整改率" value={Math.round(progress.onTimeRate * 100)} suffix="%" />
				</Card>
				<Card>
					<Statistic title="滞后率" value={Math.round(progress.overdueRate * 100)} suffix="%" />
				</Card>
				<Card>
					<Statistic title="24 小时临期" value={dueSoon} />
				</Card>
			</Flex>
			<Card title="部门整改进度">
				<Space wrap>
					{Object.entries(progress.byDepartment).map(([name, group]) => (
						<Tag key={name}>
							{name}：闭环 {group.closed}/{group.total}，逾期 {group.overdue}
						</Tag>
					))}
					{Object.keys(progress.byDepartment).length === 0 ? <Empty description="暂无部门统计" /> : null}
				</Space>
			</Card>
			<Card title="争议与复杂问题人工介入队列" extra={<Tag color="orange">{queue.length}</Tag>}>
				<Space orientation="vertical" style={{ width: "100%" }}>
					{queue.map((task) => (
						<Alert
							key={task.id}
							type="warning"
							showIcon
							title={`${systemById.get(task.system_id)?.name ?? task.system_id} · ${task.title}`}
							description={
								<Space wrap>
									<span>{task.dispute_reason ?? "尚无书面说明"}</span>
									{canResolve ? (
										<Button size="small" onClick={() => openAction(task, "resolve")}>
											人工处置
										</Button>
									) : null}
								</Space>
							}
						/>
					))}
					{!queue.length ? <Empty description="当前无人工介入项" /> : null}
				</Space>
			</Card>
			<Card title="工单与催办台账">
				<Table
					rowKey="id"
					size="small"
					pagination={{ pageSize: 10 }}
					dataSource={visible}
					columns={[
						{
							title: "系统／部门",
							render: (_: unknown, task: RemediationTask) =>
								`${systemById.get(task.system_id)?.name ?? task.system_id} / ${systemById.get(task.system_id)?.department ?? "未登记"}`,
						},
						{ title: "整改事项", dataIndex: "title" },
						{
							title: "状态",
							render: (_: unknown, task: RemediationTask) => {
								const meta = remediationStatusMeta(task.status);
								return <Tag color={meta.color}>{meta.label}</Tag>;
							},
						},
						{ title: "截止", dataIndex: "due_at", render: dateTime },
						{ title: "催办", dataIndex: "remind_count" },
						{
							title: "操作",
							render: (_: unknown, task: RemediationTask) => {
								const isActionable = actionable.has(task.status);
								const isPendingVerify = task.status === "pending_verify";
								const isManual = manual.has(task.status);
								const hasAny =
									canViewLogs ||
									(isActionable && (canSubmit || canDispute || canEscalate)) ||
									(isPendingVerify && (canRetest || canFinalize)) ||
									(isManual && canResolve);
								if (!hasAny) return <Typography.Text type="secondary">—</Typography.Text>;
								return (
									<Space wrap>
										{canViewLogs ? (
											<Button size="small" onClick={() => void viewLogs(task)}>
												日志
											</Button>
										) : null}
										{isActionable ? (
											<>
												{canSubmit ? (
													<Button size="small" disabled={!task.owner_id} onClick={() => openAction(task, "submit")}>
														登记已整改
													</Button>
												) : null}
												{canDispute ? (
													<Button size="small" disabled={!task.owner_id} onClick={() => openAction(task, "dispute")}>
														提交争议
													</Button>
												) : null}
												{canEscalate ? (
													<Button size="small" onClick={() => openAction(task, "escalate")}>
														升级人工介入
													</Button>
												) : null}
											</>
										) : null}
										{isPendingVerify ? (
											<>
												{canRetest ? (
													<Button size="small" onClick={() => void retest(task)}>
														只读复测
													</Button>
												) : null}
												{canFinalize ? (
													<Button size="small" type="primary" onClick={() => openAction(task, "finalize")}>
														人工终审
													</Button>
												) : null}
											</>
										) : null}
										{isManual && canResolve ? (
											<Button size="small" onClick={() => openAction(task, "resolve")}>
												处置
											</Button>
										) : null}
									</Space>
								);
							},
						},
					]}
				/>
			</Card>
			<Modal
				title={`${editing?.task.title ?? ""} · ${editing ? remediationStatusMeta(editing.task.status).label : ""}`}
				open={editing !== null}
				onCancel={() => setEditing(null)}
				onOk={() => void applyAction()}
				confirmLoading={busy}
				okText="记录处理"
			>
				<Space orientation="vertical" style={{ width: "100%" }}>
					{editing?.action === "finalize" ? (
						<Select
							aria-label="人工终审结论"
							value={verdict}
							onChange={setVerdict}
							options={[
								{ label: "核验后闭环", value: "verified_closed" },
								{ label: "证据不足，重新开启", value: "reopen" },
							]}
						/>
					) : null}
					{editing?.action === "resolve" ? (
						<Select
							aria-label="人工介入处置结论"
							value={verdict}
							onChange={setVerdict}
							options={[
								{ label: "恢复整改", value: "open" },
								{ label: "审批接受风险", value: "accepted_risk" },
							]}
						/>
					) : null}
					<Input.TextArea
						aria-label="处理依据"
						rows={4}
						maxLength={editing?.action === "submit" ? 8192 : 2048}
						value={reason}
						onChange={(event) => setReason(event.target.value)}
						placeholder="填写已脱敏的事实、证据与处置依据"
					/>
					{editing?.action === "submit" || editing?.action === "finalize" ? (
						<Typography.Text type="secondary">只读复测输出仅作证据；管理员须核验后手动关闭工单。</Typography.Text>
					) : null}
				</Space>
			</Modal>
			<Modal
				title={`催办与复测日志 · ${logTask?.title ?? ""}`}
				open={logTask !== null}
				onCancel={() => setLogTask(null)}
				footer={<Button onClick={() => setLogTask(null)}>关闭</Button>}
			>
				<Space orientation="vertical" style={{ width: "100%" }}>
					{logs.map((log) => (
						<Card
							key={log.id}
							size="small"
							title={`${remediationActionLabel(log.action)} · ${dateTime(log.created_at)}`}
						>
							<Typography.Paragraph style={{ whiteSpace: "pre-wrap" }}>{log.detail}</Typography.Paragraph>
							<Typography.Text type="secondary">记录人：{log.actor}</Typography.Text>
						</Card>
					))}
					{!logs.length ? <Empty description="暂无日志" /> : null}
				</Space>
			</Modal>
		</Space>
	);
}
