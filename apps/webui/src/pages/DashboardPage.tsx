import {
	AlertOutlined,
	AppstoreOutlined,
	ArrowRightOutlined,
	AuditOutlined,
	CheckCircleOutlined,
	DatabaseOutlined,
	DesktopOutlined,
	FileSearchOutlined,
	ReloadOutlined,
	RightOutlined,
	RocketOutlined,
	SafetyCertificateOutlined,
	SearchOutlined,
	SendOutlined,
} from "@ant-design/icons";
import {
	Alert,
	Button,
	Card,
	Col,
	Drawer,
	Empty,
	Input,
	Progress,
	Row,
	Segmented,
	Select,
	Space,
	Statistic,
	Table,
	Tag,
	Typography,
} from "antd";
import type { KeyboardEvent, ReactNode } from "react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { apiJson, postJson } from "../lib/api.js";
import {
	auditEventLabel,
	criticalityMeta,
	envLabel,
	matchMethodLabel,
	osTypeLabel,
	parseSafeAuditDetail,
	protectionStateMeta,
	remediationStatusMeta,
	severityMeta,
} from "../lib/labels.js";
import { type ConsoleUserSession, canAccessPage, type PageId } from "../shell/navigation.js";

interface LinkedCampaignRef {
	id: string;
	title: string;
	status: string;
}

interface Notice {
	id: string;
	title: string;
	source_filename?: string;
	file_type?: string;
	parse_status: string;
	parse_error?: string | null;
	created_at: number;
	linkedCampaigns?: LinkedCampaignRef[];
}

interface Campaign {
	id: string;
	title: string;
	status: string;
	deadline_at: number | null;
}

interface AffectedSystemDetail {
	id: string;
	code: string;
	name: string;
	department: string;
	criticality: string;
	env: string;
	hosts: Array<{ hostname: string; hostIp: string; osType: string }>;
	campaigns: Array<{ id: string; title: string; status: string; matchMode: string; reason: string }>;
}

interface RemediationTaskDetail {
	id: string;
	campaignId: string;
	campaignTitle: string;
	systemId: string;
	systemName: string;
	department: string;
	title: string;
	severity: string;
	status: string;
	dueAt: number;
	remindCount: number;
	closedAt: number | null;
	overdue: boolean;
	onTime: boolean;
}

interface Agent {
	id: string;
	hostname?: string;
	displayName?: string;
	osType?: string;
	osDistro?: string;
	osArch?: string;
	ipAddrs?: string[];
	online: boolean;
	stale?: boolean;
	protectionState: string;
	lastHeartbeatAt?: number;
	killerApp?: string | null;
	offlineReason?: string;
	abnormalMarked?: boolean;
	abnormalRecovered?: boolean;
	abnormalCount?: number;
	lastAbnormalAt?: number | null;
}

interface AgentAudit {
	id: string;
	agentId: string;
	hostname?: string;
	eventType: string;
	severity: string;
	detailJson?: string;
	occurredAt: number;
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

interface LlmCheckpointView {
	id: string;
	taskKind: "notice_extract" | "campaign_match" | "campaign_triage" | "campaign_report";
	targetId: string;
	status: string;
	totalUnits: number;
	completedUnits: number;
	lastError: string | null;
	attemptCount: number;
	updatedAt: number;
}

interface DashboardData {
	notices: Notice[];
	campaigns: Campaign[];
	agents: Agent[];
	audits: AgentAudit[];
	progress: RemediationProgress;
	affectedSystems: number;
	affectedSystemDetails: AffectedSystemDetail[];
	remediationTasks: RemediationTaskDetail[];
	llmCheckpoints: LlmCheckpointView[];
}

type KpiDetailKind = "notices" | "systems" | "remediation" | "agents";

const emptyProgress: RemediationProgress = {
	total: 0,
	closed: 0,
	onTime: 0,
	overdue: 0,
	onTimeRate: 0,
	overdueRate: 0,
	byDepartment: {},
};

const campaignStatusMeta: Record<string, { label: string; color: string }> = {
	draft: { label: "草稿待确认", color: "default" },
	matching: { label: "资产匹配中", color: "processing" },
	dispatched: { label: "已派单排查", color: "blue" },
	collecting: { label: "结果收集中", color: "cyan" },
	summarizing: { label: "AI 甄别汇总", color: "purple" },
	rectifying: { label: "整改跟踪中", color: "orange" },
	closed: { label: "已闭环归档", color: "success" },
};

const noticeParseMeta: Record<string, { label: string; color: string }> = {
	pending: { label: "待解析", color: "default" },
	pending_llm: { label: "大模型断联待续跑", color: "gold" },
	parsed: { label: "已解析待确认", color: "warning" },
	confirmed: { label: "已确认归档", color: "success" },
	failed: { label: "解析失败", color: "error" },
};

const llmTaskKindLabels: Record<LlmCheckpointView["taskKind"], string> = {
	notice_extract: "通知智能拆解",
	campaign_match: "资产语义匹配",
	campaign_triage: "误报/漏报复核",
	campaign_report: "归档摘要生成",
};

const workflowSteps: Array<{
	code: string;
	title: string;
	desc: string;
	target: PageId;
	icon: ReactNode;
}> = [
	{
		code: "第 1 步",
		title: "排查发起",
		desc: "智能解析 Word / PDF 通知",
		target: "campaigns",
		icon: <FileSearchOutlined />,
	},
	{
		code: "第 2 步",
		title: "资产匹配",
		desc: "结合台账与组件清单圈定范围",
		target: "inventory",
		icon: <DatabaseOutlined />,
	},
	{
		code: "第 3 步",
		title: "任务分发",
		desc: "消息提醒与终端核查联动派发",
		target: "campaigns",
		icon: <SendOutlined />,
	},
	{
		code: "第 4 步",
		title: "结果甄别",
		desc: "智能筛查误报漏报并出报告",
		target: "triage",
		icon: <AuditOutlined />,
	},
	{
		code: "第 5 步",
		title: "整改跟踪",
		desc: "超期自动催办与复测闭环",
		target: "remediation",
		icon: <CheckCircleOutlined />,
	},
];

function timeLabel(value: number | null | undefined): string {
	if (!value) return "未设定";
	return new Date(value < 10_000_000_000 ? value * 1000 : value).toLocaleString("zh-CN");
}

function isTaskClosed(status: string): boolean {
	return status === "verified_closed" || status === "accepted_risk";
}

function ComplianceRing({
	percent,
	onlineCount,
	totalAgents,
}: {
	percent: number;
	onlineCount: number;
	totalAgents: number;
}) {
	const clamped = Math.max(0, Math.min(100, percent));
	const radius = 46;
	const circumference = 2 * Math.PI * radius;
	const offset = circumference - (clamped / 100) * circumference;
	return (
		<div className="hero-gauge-card">
			<div className="hero-gauge-ring">
				<svg viewBox="0 0 116 116" width="116" height="116" aria-hidden="true">
					<circle className="gauge-track" cx="58" cy="58" r={radius} />
					<circle
						className="gauge-arc"
						cx="58"
						cy="58"
						r={radius}
						strokeDasharray={circumference}
						strokeDashoffset={offset}
					/>
				</svg>
				<div className="hero-gauge-value">
					<strong>{clamped}%</strong>
					<span>按期率</span>
				</div>
			</div>
			<div className="hero-gauge-meta">
				<div className="hero-gauge-row">
					<span className="live-dot" aria-hidden="true" />
					<span>在线灵镜探针</span>
					<strong>
						{onlineCount} / {totalAgents}
					</strong>
				</div>
				<div className="hero-gauge-caption">只读安全检查 · 异常离线实时溯源</div>
			</div>
		</div>
	);
}

export const CRITICAL_ALERT_DISMISS_STORAGE_PREFIX = "sentinel:dismissed-critical-alert:";

export function criticalAlertStorageKey(username?: string): string {
	return `${CRITICAL_ALERT_DISMISS_STORAGE_PREFIX}${username || "anonymous"}`;
}

export function clearDismissedCriticalAlerts(): void {
	if (typeof window === "undefined") return;
	try {
		const keys: string[] = [];
		for (let i = 0; i < window.sessionStorage.length; i++) {
			const key = window.sessionStorage.key(i);
			if (key?.startsWith(CRITICAL_ALERT_DISMISS_STORAGE_PREFIX)) keys.push(key);
		}
		for (const key of keys) window.sessionStorage.removeItem(key);
	} catch {
		/* ignore storage restrictions */
	}
}

export function buildActiveOfflineAlertSignature(
	agents: ReadonlyArray<Pick<Agent, "id" | "protectionState" | "abnormalMarked">>,
	audits: ReadonlyArray<Pick<AgentAudit, "id" | "agentId" | "severity">>,
): string {
	const abnormalIds = agents
		.filter((agent) => agent.protectionState === "abnormal_offline" || agent.abnormalMarked === true)
		.map((agent) => agent.id)
		.sort();
	if (abnormalIds.length === 0) return "";
	const abnormalSet = new Set(abnormalIds);
	const latestCritical =
		audits.find(
			(audit) => (audit.severity === "critical" || audit.severity === "high") && abnormalSet.has(audit.agentId),
		) ?? audits.find((audit) => audit.severity === "critical" || audit.severity === "high");
	return `${abnormalIds.join(",")}|${latestCritical?.id ?? ""}`;
}

function readDismissedCriticalAlert(username?: string): string {
	if (typeof window === "undefined") return "";
	try {
		return window.sessionStorage.getItem(criticalAlertStorageKey(username)) ?? "";
	} catch {
		return "";
	}
}

function saveDismissedCriticalAlert(signature: string, username?: string): void {
	if (typeof window === "undefined") return;
	try {
		window.sessionStorage.setItem(criticalAlertStorageKey(username), signature);
	} catch {
		/* ignore storage restrictions */
	}
}

export function DashboardPage({
	onNavigate,
	currentUser,
	liveAlertSeq = 0,
}: {
	onNavigate?: (page: string) => void;
	currentUser?: ConsoleUserSession | undefined;
	liveAlertSeq?: number;
}) {
	const canCampaigns = canAccessPage(currentUser, "campaigns");
	const canInventory = canAccessPage(currentUser, "inventory");
	const canAgents = canAccessPage(currentUser, "agents");
	const canRemediation = canAccessPage(currentUser, "remediation");
	const canExitAudit = canAccessPage(currentUser, "exit-audit");
	const [data, setData] = useState<DashboardData>({
		notices: [],
		campaigns: [],
		agents: [],
		audits: [],
		progress: emptyProgress,
		affectedSystems: 0,
		affectedSystemDetails: [],
		remediationTasks: [],
		llmCheckpoints: [],
	});
	const [loading, setLoading] = useState(true);
	const [resumingCheckpointId, setResumingCheckpointId] = useState<string>("");
	const [error, setError] = useState("");
	const [dismissedAlertSig, setDismissedAlertSig] = useState<string>(() =>
		readDismissedCriticalAlert(currentUser?.username),
	);
	const [activeDetail, setActiveDetail] = useState<KpiDetailKind | null>(null);
	const [searchText, setSearchText] = useState("");
	const [noticeFilter, setNoticeFilter] = useState<"pending" | "all">("all");
	const [systemCritFilter, setSystemCritFilter] = useState<"all" | "core" | "important" | "normal">("all");
	const [systemDeptFilter, setSystemDeptFilter] = useState<string>("all");
	const [remediationFilter, setRemediationFilter] = useState<"all" | "open" | "overdue" | "closed">("all");
	const [remediationDeptFilter, setRemediationDeptFilter] = useState<string>("all");
	const [agentFilter, setAgentFilter] = useState<"abnormal" | "offline" | "all">("all");

	const refresh = useCallback(async () => {
		setLoading(true);
		try {
			const summary = await apiJson<Partial<DashboardData>>("/api/dashboard/summary");
			setData({
				notices: summary.notices ?? [],
				campaigns: summary.campaigns ?? [],
				agents: summary.agents ?? [],
				audits: summary.audits ?? [],
				progress: summary.progress ?? emptyProgress,
				affectedSystems: summary.affectedSystems ?? 0,
				affectedSystemDetails: summary.affectedSystemDetails ?? [],
				remediationTasks: summary.remediationTasks ?? [],
				llmCheckpoints: summary.llmCheckpoints ?? [],
			});
			setError("");
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "总览加载失败");
		} finally {
			setLoading(false);
		}
	}, []);

	useEffect(() => {
		setDismissedAlertSig(readDismissedCriticalAlert(currentUser?.username));
	}, [currentUser?.username]);

	useEffect(() => {
		void refresh();
	}, [refresh]);

	useEffect(() => {
		if (liveAlertSeq > 0) {
			void refresh();
		}
	}, [liveAlertSeq, refresh]);

	const pending = data.notices.filter((notice) => notice.parse_status !== "confirmed").length;
	const onlineAgents = data.agents.filter((agent) => agent.online).length;
	const offlineAgents = data.agents.filter((agent) => !agent.online).length;
	const abnormalAgentList = data.agents.filter(
		(agent) => agent.protectionState === "abnormal_offline" || agent.abnormalMarked === true,
	);
	const abnormalAgents = abnormalAgentList.length;
	const criticalAudits = data.audits.filter((audit) => audit.severity === "critical");
	const activeOfflineAlertSig = buildActiveOfflineAlertSignature(data.agents, data.audits);
	const showOfflineAlertPopup = activeOfflineAlertSig.length > 0 && dismissedAlertSig !== activeOfflineAlertSig;
	const dismissOfflineAlert = useCallback(() => {
		if (!activeOfflineAlertSig) return;
		setDismissedAlertSig(activeOfflineAlertSig);
		saveDismissedCriticalAlert(activeOfflineAlertSig, currentUser?.username);
	}, [activeOfflineAlertSig, currentUser?.username]);
	const onTimePct = Math.round(data.progress.onTimeRate * 100);
	const departments = Object.entries(data.progress.byDepartment).map(([name, value]) => ({
		name,
		...value,
		rate: value.total ? Math.round((value.onTime / value.total) * 100) : 0,
	}));

	const openDetail = useCallback(
		(kind: KpiDetailKind, opts?: { department?: string }) => {
			setSearchText("");
			if (kind === "notices") {
				setNoticeFilter(pending > 0 ? "pending" : "all");
			} else if (kind === "systems") {
				setSystemCritFilter("all");
				setSystemDeptFilter("all");
			} else if (kind === "remediation") {
				setRemediationFilter("all");
				setRemediationDeptFilter(opts?.department ?? "all");
			} else if (kind === "agents") {
				setAgentFilter(abnormalAgents > 0 ? "abnormal" : "all");
			}
			setActiveDetail(kind);
			void refresh();
		},
		[abnormalAgents, pending, refresh],
	);

	const onCardKeyDown = (kind: KpiDetailKind) => (event: KeyboardEvent) => {
		if (event.key === "Enter" || event.key === " ") {
			event.preventDefault();
			openDetail(kind);
		}
	};

	const normalizedSearch = searchText.trim().toLowerCase();

	const filteredNotices = useMemo(() => {
		return data.notices.filter((notice) => {
			if (noticeFilter === "pending" && notice.parse_status === "confirmed") return false;
			if (!normalizedSearch) return true;
			const linkedText = (notice.linkedCampaigns ?? []).map((item) => item.title).join(" ");
			return `${notice.title} ${notice.source_filename ?? ""} ${notice.file_type ?? ""} ${linkedText}`
				.toLowerCase()
				.includes(normalizedSearch);
		});
	}, [data.notices, noticeFilter, normalizedSearch]);

	const systemDepartments = useMemo(() => {
		return [...new Set(data.affectedSystemDetails.map((item) => item.department).filter(Boolean))].sort((a, b) =>
			a.localeCompare(b, "zh-CN"),
		);
	}, [data.affectedSystemDetails]);

	const filteredSystems = useMemo(() => {
		return data.affectedSystemDetails.filter((sys) => {
			if (systemCritFilter !== "all" && sys.criticality !== systemCritFilter) return false;
			if (systemDeptFilter !== "all" && sys.department !== systemDeptFilter) return false;
			if (!normalizedSearch) return true;
			const hostText = sys.hosts.map((h) => `${h.hostname} ${h.hostIp}`).join(" ");
			const cmpText = sys.campaigns.map((c) => `${c.title} ${c.reason}`).join(" ");
			return `${sys.name} ${sys.code} ${sys.department} ${hostText} ${cmpText}`
				.toLowerCase()
				.includes(normalizedSearch);
		});
	}, [data.affectedSystemDetails, normalizedSearch, systemCritFilter, systemDeptFilter]);

	const remediationDepartments = useMemo(() => {
		return [...new Set(data.remediationTasks.map((item) => item.department).filter(Boolean))].sort((a, b) =>
			a.localeCompare(b, "zh-CN"),
		);
	}, [data.remediationTasks]);

	const remediationCounts = useMemo(() => {
		let open = 0;
		let overdue = 0;
		let closed = 0;
		for (const task of data.remediationTasks) {
			if (isTaskClosed(task.status)) {
				closed++;
			} else {
				open++;
				if (task.overdue) overdue++;
			}
		}
		return { open, overdue, closed, total: data.remediationTasks.length };
	}, [data.remediationTasks]);

	const filteredRemediation = useMemo(() => {
		return data.remediationTasks.filter((task) => {
			if (remediationFilter === "open" && isTaskClosed(task.status)) return false;
			if (remediationFilter === "overdue" && !task.overdue) return false;
			if (remediationFilter === "closed" && !isTaskClosed(task.status)) return false;
			if (remediationDeptFilter !== "all" && task.department !== remediationDeptFilter) return false;
			if (!normalizedSearch) return true;
			return `${task.title} ${task.systemName} ${task.department} ${task.campaignTitle}`
				.toLowerCase()
				.includes(normalizedSearch);
		});
	}, [data.remediationTasks, normalizedSearch, remediationDeptFilter, remediationFilter]);

	const filteredAgents = useMemo(() => {
		return data.agents.filter((agent) => {
			if (agentFilter === "abnormal" && agent.protectionState !== "abnormal_offline" && agent.abnormalMarked !== true)
				return false;
			if (agentFilter === "offline" && agent.online) return false;
			if (!normalizedSearch) return true;
			const ips = (agent.ipAddrs ?? []).join(" ");
			return `${agent.displayName ?? ""} ${agent.hostname ?? ""} ${agent.id} ${ips} ${agent.killerApp ?? ""} ${agent.offlineReason ?? ""}`
				.toLowerCase()
				.includes(normalizedSearch);
		});
	}, [agentFilter, data.agents, normalizedSearch]);

	const drawerMeta = useMemo(() => {
		if (activeDetail === "notices") {
			return {
				title: "排查通知明细",
				icon: <FileSearchOutlined style={{ color: "#165dff" }} />,
				badge: `待处理 ${pending} / 共归档 ${data.notices.length} 份`,
				badgeColor: pending > 0 ? "blue" : "default",
				navTarget: canCampaigns ? ("campaigns" as PageId) : null,
				navLabel: "前往排查发起",
			};
		}
		if (activeDetail === "systems") {
			return {
				title: "受影响业务系统明细",
				icon: <AppstoreOutlined style={{ color: "#4f46e5" }} />,
				badge: `共 ${data.affectedSystems} 套`,
				badgeColor: "geekblue",
				navTarget: canInventory ? ("inventory" as PageId) : null,
				navLabel: "前往资产与组件",
			};
		}
		if (activeDetail === "remediation") {
			return {
				title: "部门按期整改明细",
				icon: <SafetyCertificateOutlined style={{ color: "#059669" }} />,
				badge: `按期率 ${onTimePct}% · 已闭环 ${data.progress.closed}/${data.progress.total}`,
				badgeColor: data.progress.overdue > 0 ? "volcano" : "green",
				navTarget: canRemediation ? ("remediation" as PageId) : null,
				navLabel: "前往整改跟踪",
			};
		}
		if (activeDetail === "agents") {
			return {
				title: "灵镜探针与离线溯源明细",
				icon: <AlertOutlined style={{ color: abnormalAgents > 0 ? "#e11d48" : "#0891b2" }} />,
				badge:
					abnormalAgents > 0
						? `异常离线 ${abnormalAgents} 台 / 共 ${data.agents.length} 台`
						: `共 ${data.agents.length} 台终端`,
				badgeColor: abnormalAgents > 0 ? "error" : "cyan",
				navTarget: canAgents ? ("agents" as PageId) : null,
				navLabel: "前往灵镜探针",
			};
		}
		return null;
	}, [
		abnormalAgents,
		activeDetail,
		canAgents,
		canCampaigns,
		canInventory,
		canRemediation,
		data.affectedSystems,
		data.agents.length,
		data.notices.length,
		data.progress.closed,
		data.progress.overdue,
		data.progress.total,
		onTimePct,
		pending,
	]);

	return (
		<div className="dashboard-stack">
			<section className="hero-banner">
				<div className="hero-radar" aria-hidden="true">
					<span className="radar-ring radar-ring-1" />
					<span className="radar-ring radar-ring-2" />
					<span className="radar-sweep" />
				</div>
				<div className="hero-main">
					<div className="hero-badge">
						<span className="live-dot" aria-hidden="true" />
						智能安全排查闭环指挥台
					</div>
					<Typography.Title level={2} className="hero-title">
						排查工作台
					</Typography.Title>
					<p className="hero-subtitle">通知拆解、组件影响匹配、任务派发、误报漏报复核与终端监控统一总览</p>
					<div className="hero-actions">
						{canCampaigns && (
							<Button type="primary" icon={<RocketOutlined />} onClick={() => onNavigate?.("campaigns")}>
								发起新排查
							</Button>
						)}
						{canInventory && (
							<Button className="hero-ghost-btn" icon={<DatabaseOutlined />} onClick={() => onNavigate?.("inventory")}>
								资产与组件
							</Button>
						)}
						{canAgents && (
							<Button className="hero-ghost-btn" icon={<DesktopOutlined />} onClick={() => onNavigate?.("agents")}>
								灵镜探针 ({onlineAgents}/{data.agents.length})
							</Button>
						)}
						<Button
							className="hero-ghost-btn"
							icon={<ReloadOutlined spin={loading} />}
							onClick={() => void refresh()}
							loading={loading}
						>
							刷新态势
						</Button>
					</div>
				</div>
				<ComplianceRing percent={onTimePct} onlineCount={onlineAgents} totalAgents={data.agents.length} />
			</section>

			{error && <Alert type="error" showIcon title="总览数据未能更新" description={error} />}
			{data.llmCheckpoints.length > 0 && (
				<Alert
					type="warning"
					showIcon
					title={`检测到 ${data.llmCheckpoints.length} 项因大模型断联暂停的 AI 任务（已提交进度已落盘，恢复后续跑未完成单元）`}
					description={
						<Space orientation="vertical" size={6} style={{ width: "100%", marginTop: 4 }}>
							{data.llmCheckpoints.slice(0, 5).map((cp) => (
								<Space key={cp.id} wrap size={8}>
									<Tag color="gold">{llmTaskKindLabels[cp.taskKind] ?? cp.taskKind}</Tag>
									<Typography.Text>
										进度 {cp.completedUnits}/{cp.totalUnits}
										{cp.lastError ? ` · 断联原因：${cp.lastError}` : ""}
									</Typography.Text>
									<Button
										size="small"
										type="primary"
										loading={resumingCheckpointId === cp.id}
										onClick={async () => {
											setResumingCheckpointId(cp.id);
											try {
												await postJson(`/api/llm/checkpoints/${encodeURIComponent(cp.id)}/resume`, {});
												await refresh();
											} catch (cause) {
												setError(cause instanceof Error ? cause.message : "断点续跑失败");
											} finally {
												setResumingCheckpointId("");
											}
										}}
									>
										大模型恢复后一键续跑
									</Button>
								</Space>
							))}
						</Space>
					}
				/>
			)}
			{showOfflineAlertPopup &&
				(() => {
					const abnormalIds = new Set(abnormalAgentList.map((item) => item.id));
					const latest = criticalAudits.find((item) => abnormalIds.has(item.agentId)) ?? criticalAudits[0];
					const latestAgent = abnormalAgentList[0];
					const detail = latest?.detailJson ? parseSafeAuditDetail(latest.detailJson, latest.eventType) : null;
					const label = latest ? auditEventLabel(latest.eventType, latest.detailJson) : "异常离线";
					const hostPrefix = latest?.hostname || latestAgent?.hostname || latestAgent?.displayName || "";
					const reasonText = detail?.offlineReason || latestAgent?.offlineReason || "";
					const titleText =
						criticalAudits.length > 0
							? `检测到 ${abnormalAgents} 台异常离线终端（最近 ${criticalAudits.length} 条严重离线告警）`
							: `检测到 ${abnormalAgents} 台异常离线终端`;
					return (
						<Alert
							type="error"
							showIcon
							className="pulse-alert-card"
							data-offline-alert="active"
							closable={{
								"aria-label": "关闭终端离线告警提示",
								onClose: () => dismissOfflineAlert(),
							}}
							title={titleText}
							description={`最近事件：${hostPrefix ? `${hostPrefix} · ` : ""}${label}${reasonText ? `（${reasonText}）` : ""}，请及时核查。`}
							action={
								<Space size={6}>
									<Button size="small" onClick={() => openDetail("agents")}>
										查看明细
									</Button>
									{canExitAudit && (
										<Button size="small" danger type="primary" onClick={() => onNavigate?.("exit-audit")}>
											查看审计
										</Button>
									)}
								</Space>
							}
						/>
					);
				})()}

			<section className="workflow-strip" aria-label="安全排查五步流程">
				{workflowSteps.map((step, index) => {
					const stepAllowed = canAccessPage(currentUser, step.target);
					return (
						<button
							key={step.code}
							type="button"
							className="workflow-node"
							style={{ animationDelay: `${index * 65}ms` }}
							disabled={!stepAllowed}
							onClick={() => {
								if (stepAllowed) onNavigate?.(step.target);
							}}
						>
							<div className="workflow-node-head">
								<span className="workflow-icon">{step.icon}</span>
								<span className="workflow-code">{step.code}</span>
								{index < workflowSteps.length - 1 && (
									<ArrowRightOutlined className="workflow-arrow" aria-hidden="true" />
								)}
							</div>
							<strong>{step.title}</strong>
							<span>{step.desc}</span>
						</button>
					);
				})}
			</section>

			<Row gutter={[16, 16]}>
				<Col xs={24} sm={12} xl={6}>
					<Card
						className={`kpi-card kpi-blue kpi-card-clickable${activeDetail === "notices" ? " kpi-card-active" : ""}`}
						style={{ animationDelay: "40ms" }}
						role="button"
						tabIndex={0}
						aria-label="查看待处理排查通知明细"
						data-kpi-card="notices"
						onClick={() => openDetail("notices")}
						onKeyDown={onCardKeyDown("notices")}
					>
						<div className="kpi-card-inner">
							<Statistic title="待处理排查通知" value={pending} suffix="份" />
							<span className="kpi-icon-badge kpi-icon-blue" aria-hidden="true">
								<FileSearchOutlined />
							</span>
						</div>
						<div className="kpi-foot">
							<span className="kpi-foot-text">共归档 {data.notices.length} 份排查通知原文</span>
							<span className="kpi-foot-link">
								查看明细 <RightOutlined />
							</span>
						</div>
					</Card>
				</Col>
				<Col xs={24} sm={12} xl={6}>
					<Card
						className={`kpi-card kpi-indigo kpi-card-clickable${activeDetail === "systems" ? " kpi-card-active" : ""}`}
						style={{ animationDelay: "100ms" }}
						role="button"
						tabIndex={0}
						aria-label="查看受影响系统明细"
						data-kpi-card="systems"
						onClick={() => openDetail("systems")}
						onKeyDown={onCardKeyDown("systems")}
					>
						<div className="kpi-card-inner">
							<Statistic title="受影响系统" value={data.affectedSystems} suffix="套" />
							<span className="kpi-icon-badge kpi-icon-indigo" aria-hidden="true">
								<AppstoreOutlined />
							</span>
						</div>
						<div className="kpi-foot">
							<span className="kpi-foot-text">已确认纳入排查专项的业务系统</span>
							<span className="kpi-foot-link">
								查看明细 <RightOutlined />
							</span>
						</div>
					</Card>
				</Col>
				<Col xs={24} sm={12} xl={6}>
					<Card
						className={`kpi-card kpi-emerald kpi-card-clickable${activeDetail === "remediation" ? " kpi-card-active" : ""}`}
						style={{ animationDelay: "160ms" }}
						role="button"
						tabIndex={0}
						aria-label="查看部门按期整改明细"
						data-kpi-card="remediation"
						onClick={() => openDetail("remediation")}
						onKeyDown={onCardKeyDown("remediation")}
					>
						<div className="kpi-card-inner">
							<Statistic title="部门按期整改率" value={onTimePct} suffix="%" />
							<span className="kpi-icon-badge kpi-icon-emerald" aria-hidden="true">
								<SafetyCertificateOutlined />
							</span>
						</div>
						<div className="kpi-foot">
							<span className="kpi-foot-text">
								已闭环 {data.progress.closed} / {data.progress.total} 项整改任务
							</span>
							<span className="kpi-foot-link">
								查看明细 <RightOutlined />
							</span>
						</div>
					</Card>
				</Col>
				<Col xs={24} sm={12} xl={6}>
					<Card
						className={`kpi-card kpi-card-clickable ${abnormalAgents > 0 ? "kpi-crimson kpi-alert-pulse" : "kpi-teal"}${activeDetail === "agents" ? " kpi-card-active" : ""}`}
						style={{ animationDelay: "220ms" }}
						role="button"
						tabIndex={0}
						aria-label="查看异常离线终端明细"
						data-kpi-card="agents"
						onClick={() => openDetail("agents")}
						onKeyDown={onCardKeyDown("agents")}
					>
						<div className="kpi-card-inner">
							<Statistic
								title="异常离线终端"
								value={abnormalAgents}
								suffix="台"
								{...(abnormalAgents ? { valueStyle: { color: "#e11d48" } } : {})}
							/>
							<span
								className={`kpi-icon-badge ${abnormalAgents > 0 ? "kpi-icon-crimson" : "kpi-icon-teal"}`}
								aria-hidden="true"
							>
								<AlertOutlined />
							</span>
						</div>
						<div className="kpi-foot">
							<span className="kpi-foot-text">
								{abnormalAgents > 0 ? "检测到未授权离线或强杀，请立即核查" : "全部在管灵镜探针处于受控守护状态"}
							</span>
							<span className="kpi-foot-link">
								查看明细 <RightOutlined />
							</span>
						</div>
					</Card>
				</Col>
			</Row>

			<Row gutter={[16, 16]}>
				<Col xs={24} xl={14}>
					<Card
						className="panel-card"
						title="最近排查专项"
						extra={
							canCampaigns ? (
								<Button type="link" onClick={() => onNavigate?.("campaigns")}>
									进入排查向导 <ArrowRightOutlined />
								</Button>
							) : undefined
						}
					>
						<Table
							rowKey="id"
							size="small"
							pagination={{ pageSize: 5 }}
							dataSource={data.campaigns}
							columns={[
								{ title: "专项", dataIndex: "title", ellipsis: true },
								{
									title: "状态",
									dataIndex: "status",
									render: (value: string) => {
										const meta = campaignStatusMeta[value];
										return <Tag color={meta?.color ?? "default"}>{meta?.label ?? value}</Tag>;
									},
								},
								{ title: "截止时间", dataIndex: "deadline_at", render: (value: number | null) => timeLabel(value) },
							]}
						/>
					</Card>
				</Col>
				<Col xs={24} xl={10}>
					<Card
						className="panel-card"
						title="部门整改进度"
						extra={
							canRemediation ? (
								<Button type="link" onClick={() => onNavigate?.("remediation")}>
									查看整改 <ArrowRightOutlined />
								</Button>
							) : undefined
						}
					>
						{departments.length === 0 ? (
							<div className="empty-panel-box">
								<Typography.Text type="secondary">暂无整改任务，可先从排查发起向导创建专项</Typography.Text>
								{canCampaigns && (
									<Button size="small" type="primary" ghost onClick={() => onNavigate?.("campaigns")}>
										去发起排查
									</Button>
								)}
							</div>
						) : (
							departments.map((department) => (
								<button
									key={department.name}
									type="button"
									className="dept-progress-row dept-progress-row-clickable"
									style={{ width: "100%", textAlign: "left" }}
									onClick={() => openDetail("remediation", { department: department.name })}
								>
									<Space style={{ justifyContent: "space-between", width: "100%" }}>
										<span className="dept-name">{department.name}</span>
										<span className="dept-stat">
											{department.onTime}/{department.total} 按期
											{department.overdue > 0 ? ` · ${department.overdue} 逾期` : ""}
										</span>
									</Space>
									<Progress
										percent={department.rate}
										size="small"
										status={department.overdue ? "exception" : "active"}
										strokeColor={department.overdue ? "#e11d48" : { "0%": "#165dff", "100%": "#0ea5e9" }}
									/>
								</button>
							))
						)}
					</Card>
				</Col>
			</Row>

			<Drawer
				open={activeDetail !== null}
				onClose={() => setActiveDetail(null)}
				size={920}
				title={
					drawerMeta ? (
						<Space size={8} wrap>
							{drawerMeta.icon}
							<span>{drawerMeta.title}</span>
							<Tag color={drawerMeta.badgeColor} style={{ marginInlineEnd: 0 }}>
								{drawerMeta.badge}
							</Tag>
						</Space>
					) : null
				}
				extra={
					<Space size={8}>
						<Button size="small" icon={<ReloadOutlined spin={loading} />} onClick={() => void refresh()}>
							刷新
						</Button>
						{activeDetail === "agents" && abnormalAgents > 0 && canExitAudit && (
							<Button
								size="small"
								danger
								onClick={() => {
									setActiveDetail(null);
									onNavigate?.("exit-audit");
								}}
							>
								查看退出审计
							</Button>
						)}
						{drawerMeta?.navTarget && (
							<Button
								size="small"
								type="primary"
								onClick={() => {
									const target = drawerMeta.navTarget;
									setActiveDetail(null);
									if (target) onNavigate?.(target);
								}}
							>
								{drawerMeta.navLabel} <ArrowRightOutlined />
							</Button>
						)}
					</Space>
				}
			>
				{activeDetail === "notices" && (
					<div>
						<div className="kpi-drawer-summary">
							<Tag color="blue">待处理 {pending} 份</Tag>
							<Tag color="green">已确认归档 {data.notices.length - pending} 份</Tag>
							<Tag>累计归档 {data.notices.length} 份</Tag>
						</div>
						<div className="kpi-drawer-toolbar">
							<Segmented
								value={noticeFilter}
								onChange={(value) => setNoticeFilter(value as "pending" | "all")}
								options={[
									{ label: `待处理 (${pending})`, value: "pending" },
									{ label: `全部归档 (${data.notices.length})`, value: "all" },
								]}
							/>
							<Input
								allowClear
								style={{ width: 300 }}
								prefix={<SearchOutlined />}
								placeholder="按通知标题、原始文件名、关联专项检索"
								value={searchText}
								onChange={(e) => setSearchText(e.target.value)}
							/>
						</div>
						<Table
							rowKey="id"
							size="small"
							loading={loading}
							dataSource={filteredNotices}
							pagination={{ pageSize: 8, showSizeChanger: false, showTotal: (total) => `共 ${total} 份通知` }}
							locale={{
								emptyText: (
									<Empty
										image={Empty.PRESENTED_IMAGE_SIMPLE}
										description={
											noticeFilter === "pending" && data.notices.length > 0
												? "当前没有待处理通知，可切换到「全部归档」查看全部历史通知"
												: "暂无符合条件的排查通知"
										}
									/>
								),
							}}
							columns={[
								{
									title: "通知标题与源文件",
									dataIndex: "title",
									render: (_: string, row: Notice) => (
										<div>
											<Typography.Text strong>{row.title}</Typography.Text>
											<div style={{ marginTop: 4, fontSize: 12, color: "#64748b" }}>
												<Space size={6} wrap>
													{row.file_type && <Tag style={{ marginInlineEnd: 0 }}>{row.file_type.toUpperCase()}</Tag>}
													<span>{row.source_filename || "手工录入"}</span>
												</Space>
											</div>
										</div>
									),
								},
								{
									title: "解析状态",
									dataIndex: "parse_status",
									width: 140,
									render: (value: string, row: Notice) => {
										const meta = noticeParseMeta[value] ?? { label: value, color: "default" };
										return (
											<div>
												<Tag color={meta.color}>{meta.label}</Tag>
												{row.parse_error && (
													<div style={{ fontSize: 12, color: "#e11d48", marginTop: 4 }}>{row.parse_error}</div>
												)}
											</div>
										);
									},
								},
								{
									title: "关联排查专项",
									dataIndex: "linkedCampaigns",
									width: 240,
									render: (items: LinkedCampaignRef[] | undefined) => {
										if (!items || items.length === 0) {
											return <Typography.Text type="secondary">尚未发起专项</Typography.Text>;
										}
										return (
											<Space orientation="vertical" size={4}>
												{items.map((cmp) => {
													const st = campaignStatusMeta[cmp.status];
													return (
														<Space key={cmp.id} size={4} wrap>
															<span>{cmp.title}</span>
															<Tag color={st?.color ?? "default"} style={{ marginInlineEnd: 0 }}>
																{st?.label ?? cmp.status}
															</Tag>
														</Space>
													);
												})}
											</Space>
										);
									},
								},
								{
									title: "归档时间",
									dataIndex: "created_at",
									width: 170,
									render: (value: number) => timeLabel(value),
								},
							]}
						/>
					</div>
				)}

				{activeDetail === "systems" && (
					<div>
						<div className="kpi-drawer-summary">
							<Tag color="geekblue">受影响系统共 {data.affectedSystemDetails.length} 套</Tag>
							<Tag color="red">
								核心系统 {data.affectedSystemDetails.filter((s) => s.criticality === "core").length} 套
							</Tag>
							<Tag color="orange">
								重要系统 {data.affectedSystemDetails.filter((s) => s.criticality === "important").length} 套
							</Tag>
							<Tag color="blue">
								非核心系统 {data.affectedSystemDetails.filter((s) => s.criticality === "normal").length} 套
							</Tag>
							<Tag>涉及部门 {systemDepartments.length} 个</Tag>
						</div>
						<div className="kpi-drawer-toolbar">
							<Space wrap size={8}>
								<Segmented
									value={systemCritFilter}
									onChange={(value) => setSystemCritFilter(value as "all" | "core" | "important" | "normal")}
									options={[
										{ label: `全部 (${data.affectedSystemDetails.length})`, value: "all" },
										{
											label: `核心 (${data.affectedSystemDetails.filter((s) => s.criticality === "core").length})`,
											value: "core",
										},
										{
											label: `重要 (${data.affectedSystemDetails.filter((s) => s.criticality === "important").length})`,
											value: "important",
										},
										{
											label: `非核心 (${data.affectedSystemDetails.filter((s) => s.criticality === "normal").length})`,
											value: "normal",
										},
									]}
								/>
								{systemDepartments.length > 1 && (
									<Select
										style={{ width: 160 }}
										value={systemDeptFilter}
										onChange={setSystemDeptFilter}
										options={[
											{ label: "全部部门", value: "all" },
											...systemDepartments.map((dept) => ({ label: dept, value: dept })),
										]}
									/>
								)}
							</Space>
							<Input
								allowClear
								style={{ width: 300 }}
								prefix={<SearchOutlined />}
								placeholder="按系统名称、编号、部门、IP 或专项检索"
								value={searchText}
								onChange={(e) => setSearchText(e.target.value)}
							/>
						</div>
						<Table
							rowKey="id"
							size="small"
							loading={loading}
							dataSource={filteredSystems}
							pagination={{ pageSize: 8, showSizeChanger: false, showTotal: (total) => `共 ${total} 套系统` }}
							locale={{
								emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无符合条件的受影响业务系统" />,
							}}
							columns={[
								{
									title: "业务系统",
									dataIndex: "name",
									width: 210,
									render: (_: string, row: AffectedSystemDetail) => (
										<div>
											<Typography.Text strong>{row.name}</Typography.Text>
											<div style={{ marginTop: 4, fontSize: 12, color: "#64748b" }}>
												<Space size={6} wrap>
													<code>{row.code}</code>
													<Tag style={{ marginInlineEnd: 0 }}>{envLabel(row.env)}</Tag>
												</Space>
											</div>
										</div>
									),
								},
								{
									title: "级别与部门",
									dataIndex: "department",
									width: 170,
									render: (_: string, row: AffectedSystemDetail) => {
										const crit = criticalityMeta(row.criticality);
										return (
											<Space orientation="vertical" size={4}>
												<Tag color={crit.color} style={{ marginInlineEnd: 0 }}>
													{crit.label}
												</Tag>
												<Typography.Text type="secondary" style={{ fontSize: 12 }}>
													{row.department}
												</Typography.Text>
											</Space>
										);
									},
								},
								{
									title: "关联主机 / IP",
									dataIndex: "hosts",
									width: 190,
									render: (hosts: AffectedSystemDetail["hosts"]) => {
										if (!hosts.length) return <Typography.Text type="secondary">未登记主机</Typography.Text>;
										return (
											<Space orientation="vertical" size={2}>
												{hosts.slice(0, 3).map((host, idx) => (
													<Typography.Text key={`${host.hostIp}-${host.hostname}-${idx}`} style={{ fontSize: 12 }}>
														{host.hostname || "未命名主机"}
														{host.hostIp ? ` (${host.hostIp})` : ""}
													</Typography.Text>
												))}
												{hosts.length > 3 && (
													<Typography.Text type="secondary" style={{ fontSize: 12 }}>
														另有 {hosts.length - 3} 台主机
													</Typography.Text>
												)}
											</Space>
										);
									},
								},
								{
									title: "命中的排查专项与依据",
									dataIndex: "campaigns",
									render: (campaigns: AffectedSystemDetail["campaigns"]) => (
										<Space orientation="vertical" size={6} style={{ width: "100%" }}>
											{campaigns.map((cmp) => {
												const st = campaignStatusMeta[cmp.status];
												return (
													<div key={cmp.id}>
														<Space size={6} wrap>
															<Typography.Text strong style={{ fontSize: 13 }}>
																{cmp.title}
															</Typography.Text>
															<Tag color={st?.color ?? "default"} style={{ marginInlineEnd: 0 }}>
																{st?.label ?? cmp.status}
															</Tag>
															<Tag color="blue" style={{ marginInlineEnd: 0 }}>
																{matchMethodLabel(cmp.matchMode)}
															</Tag>
														</Space>
														{cmp.reason && (
															<div style={{ fontSize: 12, color: "#64748b", marginTop: 2 }}>{cmp.reason}</div>
														)}
													</div>
												);
											})}
										</Space>
									),
								},
							]}
						/>
					</div>
				)}

				{activeDetail === "remediation" && (
					<div>
						<div className="kpi-drawer-summary">
							<Tag color="green">按期率 {onTimePct}%</Tag>
							<Tag color="blue">
								已闭环 {data.progress.closed} / {data.progress.total} 项
							</Tag>
							<Tag color="cyan">待闭环 {remediationCounts.open} 项</Tag>
							<Tag color={data.progress.overdue > 0 ? "error" : "default"}>已逾期 {data.progress.overdue} 项</Tag>
						</div>
						<div className="kpi-drawer-toolbar">
							<Space wrap size={8}>
								<Segmented
									value={remediationFilter}
									onChange={(value) => setRemediationFilter(value as "all" | "open" | "overdue" | "closed")}
									options={[
										{ label: `全部 (${remediationCounts.total})`, value: "all" },
										{ label: `待闭环 (${remediationCounts.open})`, value: "open" },
										{ label: `已逾期 (${remediationCounts.overdue})`, value: "overdue" },
										{ label: `已闭环 (${remediationCounts.closed})`, value: "closed" },
									]}
								/>
								{remediationDepartments.length > 0 && (
									<Select
										style={{ width: 160 }}
										value={remediationDeptFilter}
										onChange={setRemediationDeptFilter}
										options={[
											{ label: "全部部门", value: "all" },
											...remediationDepartments.map((dept) => ({ label: dept, value: dept })),
										]}
									/>
								)}
							</Space>
							<Input
								allowClear
								style={{ width: 280 }}
								prefix={<SearchOutlined />}
								placeholder="按整改事项、系统、部门或专项检索"
								value={searchText}
								onChange={(e) => setSearchText(e.target.value)}
							/>
						</div>
						<Table
							rowKey="id"
							size="small"
							loading={loading}
							dataSource={filteredRemediation}
							pagination={{ pageSize: 8, showSizeChanger: false, showTotal: (total) => `共 ${total} 项整改任务` }}
							locale={{
								emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无符合条件的整改任务" />,
							}}
							columns={[
								{
									title: "整改事项",
									dataIndex: "title",
									render: (_: string, row: RemediationTaskDetail) => (
										<div>
											<Typography.Text strong>{row.title}</Typography.Text>
											<div style={{ fontSize: 12, color: "#64748b", marginTop: 2 }}>{row.campaignTitle}</div>
										</div>
									),
								},
								{
									title: "业务系统 / 部门",
									dataIndex: "systemName",
									width: 170,
									render: (_: string, row: RemediationTaskDetail) => (
										<Space orientation="vertical" size={2}>
											<Typography.Text>{row.systemName}</Typography.Text>
											<Tag style={{ marginInlineEnd: 0 }}>{row.department}</Tag>
										</Space>
									),
								},
								{
									title: "等级",
									dataIndex: "severity",
									width: 80,
									render: (value: string) => {
										const meta = severityMeta(value);
										return <Tag color={meta.color}>{meta.label}</Tag>;
									},
								},
								{
									title: "当前状态",
									dataIndex: "status",
									width: 145,
									render: (value: string, row: RemediationTaskDetail) => {
										const meta = remediationStatusMeta(value);
										return (
											<Space size={4} wrap>
												<Tag color={meta.color} style={{ marginInlineEnd: 0 }}>
													{meta.label}
												</Tag>
												{row.overdue && value !== "overdue" && (
													<Tag color="error" style={{ marginInlineEnd: 0 }}>
														已逾期
													</Tag>
												)}
												{row.onTime && (
													<Tag color="success" style={{ marginInlineEnd: 0 }}>
														按期
													</Tag>
												)}
											</Space>
										);
									},
								},
								{
									title: "截止与闭环时间",
									dataIndex: "dueAt",
									width: 195,
									render: (_: number, row: RemediationTaskDetail) => (
										<div style={{ fontSize: 12 }}>
											<div>截止：{timeLabel(row.dueAt)}</div>
											{row.closedAt && <div style={{ color: "#059669" }}>闭环：{timeLabel(row.closedAt)}</div>}
											{row.remindCount > 0 && (
												<Typography.Text type="secondary">已催办 {row.remindCount} 次</Typography.Text>
											)}
										</div>
									),
								},
							]}
						/>
					</div>
				)}

				{activeDetail === "agents" && (
					<div>
						<div className="kpi-drawer-summary">
							<Tag color={abnormalAgents > 0 ? "error" : "success"}>异常离线 {abnormalAgents} 台</Tag>
							<Tag color="green">在线受控 {onlineAgents} 台</Tag>
							<Tag color={offlineAgents > 0 ? "warning" : "default"}>当前离线 {offlineAgents} 台</Tag>
							<Tag>在管终端共 {data.agents.length} 台</Tag>
						</div>
						<div className="kpi-drawer-toolbar">
							<Segmented
								value={agentFilter}
								onChange={(value) => setAgentFilter(value as "abnormal" | "offline" | "all")}
								options={[
									{ label: `异常离线 (${abnormalAgents})`, value: "abnormal" },
									{ label: `全部离线 (${offlineAgents})`, value: "offline" },
									{ label: `全部终端 (${data.agents.length})`, value: "all" },
								]}
							/>
							<Input
								allowClear
								style={{ width: 300 }}
								prefix={<SearchOutlined />}
								placeholder="按终端名称、主机名、IP 或离线原因检索"
								value={searchText}
								onChange={(e) => setSearchText(e.target.value)}
							/>
						</div>
						<Table
							rowKey="id"
							size="small"
							loading={loading}
							dataSource={filteredAgents}
							pagination={{ pageSize: 8, showSizeChanger: false, showTotal: (total) => `共 ${total} 台终端` }}
							locale={{
								emptyText: (
									<Empty
										image={Empty.PRESENTED_IMAGE_SIMPLE}
										description={
											agentFilter === "abnormal" && data.agents.length > 0
												? "当前没有异常离线终端，可切换到「全部终端」查看所有主机状态"
												: "暂无符合条件的灵镜探针"
										}
									/>
								),
							}}
							columns={[
								{
									title: "终端名称与系统",
									dataIndex: "displayName",
									width: 210,
									render: (_: string, row: Agent) => (
										<div>
											<Typography.Text strong>{row.displayName || row.hostname || row.id}</Typography.Text>
											<div style={{ marginTop: 4, fontSize: 12, color: "#64748b" }}>
												<Space size={6} wrap>
													{row.osType && (
														<Tag style={{ marginInlineEnd: 0 }}>
															{osTypeLabel(row.osType)}
															{row.osArch ? ` / ${row.osArch}` : ""}
														</Tag>
													)}
													{row.hostname && row.hostname !== row.displayName && <span>{row.hostname}</span>}
												</Space>
											</div>
										</div>
									),
								},
								{
									title: "IP 地址",
									dataIndex: "ipAddrs",
									width: 140,
									render: (ips: string[] | undefined) =>
										ips && ips.length > 0 ? ips.join(", ") : <Typography.Text type="secondary">—</Typography.Text>,
								},
								{
									title: "状态",
									dataIndex: "protectionState",
									width: 150,
									render: (_: string, row: Agent) => {
										const stateMeta = protectionStateMeta(row.protectionState);
										return (
											<Space size={4} wrap>
												<Tag color={row.online ? "success" : "error"} style={{ marginInlineEnd: 0 }}>
													{row.online ? "在线" : "离线"}
												</Tag>
												{row.online && row.abnormalMarked ? (
													<Tag color="volcano" style={{ marginInlineEnd: 0 }}>
														曾异常重启
													</Tag>
												) : (
													<Tag color={stateMeta.color} style={{ marginInlineEnd: 0 }}>
														{stateMeta.label}
													</Tag>
												)}
											</Space>
										);
									},
								},
								{
									title: "离线原因 / 溯源",
									dataIndex: "offlineReason",
									render: (_: string, row: Agent) => (
										<Space orientation="vertical" size={4}>
											{row.killerApp && (
												<Tag color="error" style={{ marginInlineEnd: 0 }}>
													终止应用：{row.killerApp}
												</Tag>
											)}
											<Typography.Text
												type={row.protectionState === "abnormal_offline" || row.abnormalMarked ? "danger" : "secondary"}
												style={{ fontSize: 12 }}
											>
												{row.offlineReason || (row.online ? "运行正常" : "离线未上报原因")}
											</Typography.Text>
										</Space>
									),
								},
								{
									title: "最近心跳",
									dataIndex: "lastHeartbeatAt",
									width: 170,
									render: (value: number | undefined) => timeLabel(value),
								},
							]}
						/>
					</div>
				)}
			</Drawer>
		</div>
	);
}
