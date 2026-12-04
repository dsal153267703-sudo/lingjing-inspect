import {
	Alert,
	Button,
	Card,
	Checkbox,
	Divider,
	Input,
	Select,
	Space,
	Spin,
	Steps,
	Table,
	Tag,
	Typography,
} from "antd";
import dayjs from "dayjs";
import { useCallback, useEffect, useState } from "react";
import { apiJson, postJson } from "../lib/api.js";

type Evidence = "text" | "screenshot" | "command_output" | "file";
type ProbeKey = "process_cmdlines" | "service_version" | "config_grep" | "port_listen_check";
interface ProbeParams {
	service?: string;
	config?: string;
	pattern?: string;
	port?: number;
}
interface ChecklistDraft {
	title: string;
	category: string;
	requirement: string;
	fillGuide: string;
	requiredEvidence: Evidence;
	mappedRuleId?: string | undefined;
	probeKey?: ProbeKey | undefined;
	probeParams?: ProbeParams | undefined;
}
interface ExtractedNotice {
	title: string;
	riskTypes: string[];
	scopeDescription: string;
	deadlineAt: string | null;
	checklistItems: Array<ChecklistDraft & { suggestedProbeKey?: string }>;
}
interface NoticeCreated {
	record: { id: string };
	extracted: ExtractedNotice;
}
interface Campaign {
	id: string;
	title: string;
	deadline_at: number | null;
	status: string;
}
interface ImpactMatch {
	id: string;
	system_id: string;
	match_mode: string;
	confidence: number;
	reason: string;
	operator_decision: "pending" | "confirmed_in" | "confirmed_out";
}
interface CampaignDetail {
	campaign: Campaign;
	checklistItems: Array<{ id: string; title: string }>;
	impactMatches: ImpactMatch[];
}
interface BusinessSystem {
	id: string;
	name: string;
	code: string;
}
interface DispatchResult {
	fillUrl: string;
	queued: boolean;
	dispatch: { system_id: string };
}
interface CampaignDispatch {
	id: string;
	system_id: string;
	im_status: string;
	agent_job_status: string;
	fill_status: string;
}
const probeKeys = new Set<ProbeKey>(["process_cmdlines", "service_version", "config_grep", "port_listen_check"]);
const evidenceOptions = [
	{ label: "文字说明", value: "text" },
	{ label: "截图", value: "screenshot" },
	{ label: "只读输出", value: "command_output" },
	{ label: "附件", value: "file" },
];
const probeOptions = [
	{ label: "不下发机检（仅人工自查）", value: "none" },
	{ label: "进程命令行只读列表", value: "process_cmdlines" },
	{ label: "服务版本读取", value: "service_version" },
	{ label: "配置文件只读匹配", value: "config_grep" },
	{ label: "监听端口只读核对", value: "port_listen_check" },
];

export function noticeChecklistDraft(extracted: ExtractedNotice): ChecklistDraft[] {
	return extracted.checklistItems.map((item) => ({
		title: item.title,
		category: item.category,
		requirement: item.requirement,
		fillGuide: item.fillGuide,
		requiredEvidence: item.requiredEvidence,
		...(item.mappedRuleId ? { mappedRuleId: item.mappedRuleId } : {}),
		...(item.suggestedProbeKey && probeKeys.has(item.suggestedProbeKey as ProbeKey)
			? { probeKey: item.suggestedProbeKey as ProbeKey }
			: {}),
	}));
}

export function validateChecklistDrafts(items: ChecklistDraft[]): void {
	if (!items.length || items.length > 200) throw new Error("检查项数量须为 1–200");
	for (const item of items) {
		if (!item.title.trim() || !item.category.trim() || !item.requirement.trim() || !item.fillGuide.trim())
			throw new Error("检查项标题、分类、要求与填报指引均不能为空");
		if (
			item.probeKey === "service_version" &&
			!["os", "nginx", "openssh", "apache2"].includes(item.probeParams?.service ?? "")
		)
			throw new Error("服务版本探针须由管理员指定白名单服务");
		if (
			item.probeKey === "config_grep" &&
			(!["os-release", "proc-version", "os-version"].includes(item.probeParams?.config ?? "") ||
				!item.probeParams?.pattern?.trim())
		)
			throw new Error("配置只读匹配探针须指定允许的配置和匹配词");
		if (
			item.probeKey === "port_listen_check" &&
			item.probeParams?.port !== undefined &&
			(!Number.isInteger(item.probeParams.port) || item.probeParams.port < 1 || item.probeParams.port > 65535)
		)
			throw new Error("监听端口必须为 1–65535");
	}
}

export function CampaignsPage() {
	const [campaigns, setCampaigns] = useState<Campaign[]>([]);
	const [systems, setSystems] = useState<BusinessSystem[]>([]);
	const [selected, setSelected] = useState<string>("");
	const [detail, setDetail] = useState<CampaignDetail | null>(null);
	const [notice, setNotice] = useState<NoticeCreated | null>(null);
	const [items, setItems] = useState<ChecklistDraft[]>([]);
	const [title, setTitle] = useState("");
	const [riskType, setRiskType] = useState("");
	const [scope, setScope] = useState("");
	const [deadline, setDeadline] = useState("");
	const [checked, setChecked] = useState<string[]>([]);
	const [dispatches, setDispatches] = useState<CampaignDispatch[]>([]);
	const [links, setLinks] = useState<DispatchResult[]>([]);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");

	const refresh = useCallback(async (): Promise<void> => {
		const [campaignReply, systemReply] = await Promise.all([
			apiJson<{ campaigns: Campaign[] }>("/api/campaigns"),
			apiJson<{ systems: BusinessSystem[] }>("/api/inventory/systems?limit=200"),
		]);
		setCampaigns(campaignReply.campaigns);
		setSystems(systemReply.systems);
	}, []);
	async function loadDetail(id: string): Promise<void> {
		if (id !== selected) setLinks([]);
		setSelected(id);
		const base = `/api/campaigns/${encodeURIComponent(id)}`;
		const [campaignDetail, dispatchReply] = await Promise.all([
			apiJson<CampaignDetail>(base),
			apiJson<{ dispatches: CampaignDispatch[] }>(`${base}/dispatches?limit=200`),
		]);
		setDetail(campaignDetail);
		setDispatches(dispatchReply.dispatches);
		setChecked([]);
	}
	useEffect(() => {
		void refresh().catch((cause: unknown) => setError(cause instanceof Error ? cause.message : "无法加载排查专项"));
	}, [refresh]);
	async function upload(file: File): Promise<void> {
		setBusy(true);
		setError("");
		try {
			if (!/\.(?:docx|pdf)$/i.test(file.name)) throw new Error("仅支持 .docx 或 .pdf 排查通知");
			const created = await apiJson<NoticeCreated>("/api/notices", {
				method: "POST",
				headers: { "X-Filename": file.name, "Content-Type": file.type || "application/octet-stream" },
				body: file,
			});
			setNotice(created);
			setItems(noticeChecklistDraft(created.extracted));
			setTitle(created.extracted.title);
			setRiskType(created.extracted.riskTypes[0] ?? "专项排查");
			setScope(created.extracted.scopeDescription);
			setDeadline(created.extracted.deadlineAt ? dayjs(created.extracted.deadlineAt).format("YYYY-MM-DDTHH:mm") : "");
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "通知拆解失败");
		} finally {
			setBusy(false);
		}
	}
	function editItem(index: number, patch: Partial<ChecklistDraft>): void {
		setItems((previous) => previous.map((item, position) => (position === index ? { ...item, ...patch } : item)));
	}
	async function createCampaign(): Promise<void> {
		setBusy(true);
		setError("");
		try {
			const deadlineAt = new Date(deadline).getTime();
			if (!Number.isFinite(deadlineAt) || deadlineAt <= Date.now()) throw new Error("请填写未来的排查截止时间");
			validateChecklistDrafts(items);
			const created = await postJson<{ campaign: Campaign }>("/api/campaigns", {
				noticeId: notice?.record.id ?? null,
				title,
				riskType,
				scopeSummary: scope,
				deadlineAt,
				checklistItems: items,
			});
			await refresh();
			await loadDetail(created.campaign.id);
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "创建专项失败");
		} finally {
			setBusy(false);
		}
	}
	async function match(): Promise<void> {
		if (!selected) return;
		setBusy(true);
		setError("");
		try {
			await postJson(`/api/campaigns/${encodeURIComponent(selected)}/match`, {});
			await loadDetail(selected);
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "影响研判失败");
		} finally {
			setBusy(false);
		}
	}
	async function decide(matchId: string, decision: ImpactMatch["operator_decision"]): Promise<void> {
		if (!selected) return;
		setBusy(true);
		try {
			await postJson(`/api/campaigns/${encodeURIComponent(selected)}/matches/${encodeURIComponent(matchId)}/decision`, {
				decision,
			});
			await loadDetail(selected);
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "影响确认失败");
		} finally {
			setBusy(false);
		}
	}
	async function sendDispatches(): Promise<void> {
		if (!selected) return;
		setBusy(true);
		setError("");
		const delivered: DispatchResult[] = [];
		try {
			for (const systemId of checked)
				delivered.push(
					await postJson<DispatchResult>(`/api/campaigns/${encodeURIComponent(selected)}/dispatch`, { systemId }),
				);
			setLinks(delivered);
			await loadDetail(selected);
		} catch (cause) {
			setLinks(delivered);
			setError(cause instanceof Error ? cause.message : "派单中断，请核对已派出的系统后重试");
		} finally {
			setBusy(false);
		}
	}
	const name = new Map(systems.map((system) => [system.id, `${system.name} (${system.code})`]));
	const sentSystems = new Set(dispatches.map((item) => item.system_id));
	const confirmed =
		detail?.impactMatches.filter(
			(item) => item.operator_decision === "confirmed_in" && !sentSystems.has(item.system_id),
		) ?? [];
	return (
		<Space orientation="vertical" size="large" style={{ width: "100%" }}>
			<Typography.Title level={2}>排查发起向导</Typography.Title>
			<Steps
				size="small"
				items={[
					{ title: "上传通知与 AI 拆解" },
					{ title: "微调排查表" },
					{ title: "确认影响系统" },
					{ title: "双通道派单" },
				]}
			/>
			{error ? <Alert type="error" showIcon title={error} /> : null}
			<Card title="1. 上传 Word/PDF 排查通知" extra={busy ? <Spin size="small" /> : null}>
				<input
					aria-label="上传排查通知"
					type="file"
					accept=".docx,.pdf"
					disabled={busy}
					onChange={(event) => {
						const file = event.currentTarget.files?.[0];
						if (file) void upload(file);
					}}
				/>
				{notice ? <Typography.Text type="success">通知已拆解，规则映射与截止时间请人工复核。</Typography.Text> : null}
			</Card>
			{notice ? (
				<Card title="2. 在线微调检查清单">
					<Space orientation="vertical" style={{ width: "100%" }}>
						<Input
							aria-label="专项名称"
							value={title}
							onChange={(event) => setTitle(event.target.value)}
							placeholder="专项名称"
						/>
						<Input
							aria-label="风险类型"
							value={riskType}
							onChange={(event) => setRiskType(event.target.value)}
							placeholder="风险类型"
						/>
						<Input.TextArea
							aria-label="范围说明"
							value={scope}
							onChange={(event) => setScope(event.target.value)}
							rows={2}
						/>
						<label>
							截止时间{" "}
							<input
								aria-label="排查截止时间"
								type="datetime-local"
								value={deadline}
								onChange={(event) => setDeadline(event.target.value)}
							/>
						</label>
						{items.map((item, index) => (
							<Card
								size="small"
								key={`${index}-${item.category}`}
								title={`检查项 ${index + 1}`}
								extra={item.mappedRuleId ? <Tag color="green">已关联规则 {item.mappedRuleId}</Tag> : null}
							>
								<Space orientation="vertical" style={{ width: "100%" }}>
									<Input
										aria-label={`检查项${index + 1}标题`}
										value={item.title}
										onChange={(event) => editItem(index, { title: event.target.value })}
									/>
									<Input
										aria-label={`检查项${index + 1}分类`}
										value={item.category}
										onChange={(event) => editItem(index, { category: event.target.value })}
									/>
									<Input.TextArea
										aria-label={`检查项${index + 1}要求`}
										value={item.requirement}
										onChange={(event) => editItem(index, { requirement: event.target.value })}
										rows={2}
									/>
									<Input.TextArea
										aria-label={`检查项${index + 1}填报指引`}
										value={item.fillGuide}
										onChange={(event) => editItem(index, { fillGuide: event.target.value })}
										rows={2}
									/>
									<Select
										aria-label={`检查项${index + 1}证据类型`}
										value={item.requiredEvidence}
										onChange={(value: Evidence) => editItem(index, { requiredEvidence: value })}
										options={evidenceOptions}
									/>
									<Select
										aria-label={`检查项${index + 1}只读探针`}
										value={item.probeKey ?? "none"}
										onChange={(value: ProbeKey | "none") =>
											editItem(
												index,
												value === "none"
													? { probeKey: undefined, probeParams: undefined, mappedRuleId: undefined }
													: { probeKey: value, probeParams: {}, mappedRuleId: undefined },
											)
										}
										options={probeOptions}
									/>
									{item.probeKey === "service_version" ? (
										<Select
											aria-label={`检查项${index + 1}服务`}
											placeholder="选择白名单服务"
											value={item.probeParams?.service ?? null}
											options={["os", "nginx", "openssh", "apache2"].map((value) => ({ label: value, value }))}
											onChange={(value: string) => editItem(index, { probeParams: { service: value } })}
										/>
									) : null}
									{item.probeKey === "config_grep" ? (
										<Space wrap>
											<Select
												aria-label={`检查项${index + 1}配置`}
												style={{ minWidth: 180 }}
												placeholder="允许的只读配置"
												value={item.probeParams?.config ?? null}
												options={["os-release", "proc-version", "os-version"].map((value) => ({ label: value, value }))}
												onChange={(value: string) =>
													editItem(index, { probeParams: { ...item.probeParams, config: value } })
												}
											/>
											<Input
												aria-label={`检查项${index + 1}匹配词`}
												placeholder="只读匹配词（1–128 字）"
												maxLength={128}
												value={item.probeParams?.pattern ?? ""}
												onChange={(event) =>
													editItem(index, { probeParams: { ...item.probeParams, pattern: event.target.value } })
												}
											/>
										</Space>
									) : null}
									{item.probeKey === "port_listen_check" ? (
										<Input
											aria-label={`检查项${index + 1}端口`}
											placeholder="可选：1–65535；留空列举监听端口"
											value={item.probeParams?.port ?? ""}
											onChange={(event) =>
												editItem(index, { probeParams: event.target.value ? { port: Number(event.target.value) } : {} })
											}
										/>
									) : null}
									<Button
										size="small"
										danger
										disabled={items.length <= 1}
										onClick={() => setItems((previous) => previous.filter((_, position) => position !== index))}
									>
										移除检查项
									</Button>
								</Space>
							</Card>
						))}
						<Button
							disabled={items.length >= 200}
							onClick={() =>
								setItems((previous) => [
									...previous,
									{ title: "", category: "主机", requirement: "", fillGuide: "", requiredEvidence: "text" },
								])
							}
						>
							添加检查项
						</Button>
						<Button type="primary" loading={busy} onClick={() => void createCampaign()}>
							创建排查专项
						</Button>
					</Space>
				</Card>
			) : null}
			<Card
				title="3. 影响匹配与管理员确认"
				extra={
					<Button onClick={() => void match()} loading={busy} disabled={!selected}>
						重新匹配资产 / SBOM
					</Button>
				}
			>
				<Select
					aria-label="选择排查专项"
					style={{ width: "100%" }}
					value={selected || null}
					placeholder="选择专项"
					onChange={(value: string) => void loadDetail(value)}
					options={campaigns.map((item) => ({ label: item.title, value: item.id }))}
				/>
				<Divider />
				<Table
					rowKey="id"
					size="small"
					pagination={false}
					dataSource={detail?.impactMatches ?? []}
					columns={[
						{ title: "业务系统", dataIndex: "system_id", render: (value: string) => name.get(value) ?? value },
						{
							title: "研判",
							render: (_: unknown, row: ImpactMatch) => (
								<Space>
									<Tag>{row.match_mode}</Tag>
									<span>{Math.round(row.confidence * 100)}%</span>
									<span>{row.reason}</span>
								</Space>
							),
						},
						{
							title: "确认",
							render: (_: unknown, row: ImpactMatch) => (
								<Space>
									<Button
										size="small"
										type={row.operator_decision === "confirmed_in" ? "primary" : "default"}
										onClick={() => void decide(row.id, "confirmed_in")}
									>
										纳入
									</Button>
									<Button size="small" onClick={() => void decide(row.id, "confirmed_out")}>
										排除
									</Button>
								</Space>
							),
						},
					]}
				/>
			</Card>
			<Card title="4. 群 @责任人 + 企业应用 1v1 双通道派单">
				<Checkbox.Group
					aria-label="选择派单系统"
					value={checked}
					onChange={(values) => setChecked(values.map(String))}
					options={confirmed.map((item) => ({
						label: name.get(item.system_id) ?? item.system_id,
						value: item.system_id,
					}))}
				/>
				<Divider />
				<Button type="primary" loading={busy} disabled={!checked.length} onClick={() => void sendDispatches()}>
					一键派单
				</Button>
				{links.map((item) => (
					<Alert
						key={item.dispatch.system_id}
						type={item.queued ? "warning" : "success"}
						title={`${name.get(item.dispatch.system_id) ?? item.dispatch.system_id}：${item.queued ? "内网 IM 离线，已入待发队列" : "已派送"}`}
						description={<Typography.Text copyable>{item.fillUrl}</Typography.Text>}
						style={{ marginTop: 12 }}
					/>
				))}
				{dispatches.length ? (
					<Table
						rowKey="id"
						size="small"
						pagination={false}
						dataSource={dispatches}
						style={{ marginTop: 16 }}
						columns={[
							{ title: "已派系统", dataIndex: "system_id", render: (value: string) => name.get(value) ?? value },
							{ title: "IM 状态", dataIndex: "im_status" },
							{ title: "只读机检", dataIndex: "agent_job_status" },
							{ title: "填报", dataIndex: "fill_status" },
						]}
					/>
				) : null}
			</Card>
		</Space>
	);
}
