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
import { UploadDropzone } from "../components/FileTransferUI.js";
import { apiJson, postJson } from "../lib/api.js";
import {
	ALL_PROBE_OPTIONS,
	CONFIG_AUDIT_TARGET_OPTIONS,
	CONFIG_GREP_OPTIONS,
	dispatchStatusLabel,
	FILE_INDICATOR_ROOT_OPTIONS,
	matchMethodLabel,
	probeKeyLabel,
	type ReadOnlyProbeKey,
	SERVICE_VERSION_OPTIONS,
} from "../lib/labels.js";
import type { ConsoleUserSession } from "../shell/navigation.js";

type Evidence = "text" | "screenshot" | "command_output" | "file";
type ProbeKey = ReadOnlyProbeKey;
interface ProbeParams {
	commandId?: "package_version" | "file_grep";
	subject?: string;
	service?: string;
	config?: string;
	pattern?: string;
	port?: number;
	publicOnly?: boolean;
	filter?: string;
	query?: string;
	includeKb?: boolean;
	target?: string;
	expect?: "must_match" | "must_not_match" | "report_only";
	root?: string;
	filename?: string;
	contentPattern?: string;
	maxDepth?: number;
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
	affectedProducts?: Array<{ name: string; versionConstraint?: string }>;
	deadlineAt: string | null;
	checklistItems: Array<ChecklistDraft & { suggestedProbeKey?: string; suggestedProbeParams?: ProbeParams }>;
}
interface LlmCheckpointItem {
	id: string;
	taskKind: "notice_extract" | "campaign_match" | "campaign_triage" | "campaign_report";
	targetId: string;
	status: string;
	totalUnits: number;
	completedUnits: number;
	lastError: string | null;
}

interface NoticeCreated {
	record: { id: string; parse_status?: string };
	extracted: ExtractedNotice | null;
	pendingLlm?: boolean;
	checkpoint?: LlmCheckpointItem;
	ruleAdjustments?: {
		noticeFilename: string;
		created: Array<{ id: string; title: string }>;
		updated: Array<{ id: string; title: string }>;
		skippedOlder?: Array<{ id: string; title: string }>;
	};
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
	checklistItems: Array<{ id: string; title: string; probe_key?: string | null; probe_params_json?: string }>;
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
interface AutoInspectItemOutcome {
	checklistItemId: string;
	title: string;
	probeKey: ProbeKey;
	verdict: "hit" | "clear" | "na" | "error";
	summary: string;
}
interface AutoInspectSystemOutcome {
	systemId: string;
	systemName: string;
	agentId: string | null;
	online: boolean;
	sbomRefreshed: boolean;
	sbomCount: number;
	nonCompliantCount: number;
	compliantCount: number;
	unassessedCount: number;
	errorCount: number;
	items: AutoInspectItemOutcome[];
}
interface AutoInspectReport {
	campaignId: string;
	campaignTitle: string;
	inspectedSystems: number;
	onlineAgents: number;
	offlineSystems: number;
	totalChecks: number;
	nonCompliantCount: number;
	compliantCount: number;
	unassessedCount: number;
	errorCount: number;
	details: AutoInspectSystemOutcome[];
}
const probeKeys = new Set<ProbeKey>(ALL_PROBE_OPTIONS.map((item) => item.value));
const safePackageSubject = /^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$/;
const readonlyFileRoots = ["/etc/", "/opt/", "/srv/", "/usr/local/", "/var/www/"];
const readonlyWindowsFileRoots = ["c:\\programdata\\", "c:\\program files\\", "c:\\program files (x86)\\"];
const safeConfigFilename =
	/^(?:[A-Za-z0-9][A-Za-z0-9._ -]{0,127}\.(?:conf|cfg|ini|xml|yml|yaml|properties|txt|json|toml|config|defs)|os-release|sshd_config)$/i;
const deniedSensitivePath =
	/(^|[\\/._-])(shadow|gshadow|id_rsa|id_ed25519|id_ecdsa|id_dsa|htpasswd|netrc|pgpass|credentials?|secrets?|master\.key|private|ntds\.dit|sam|security|truststore|keytab|wallet)([\\/._-]|$)|\.(key|pem|pfx|p12|p8|ppk|jks|keystore|kdbx|kdb|keytab|env)$/i;

function isApprovedReadonlyFile(path: string): boolean {
	if (
		!path ||
		path.length > 512 ||
		[...path].some((char) => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127) ||
		/[<>|;&`$%]/.test(path) ||
		deniedSensitivePath.test(path)
	)
		return false;
	if (path.includes("//") || path.includes("\\\\") || path.split(/[\\/]/).some((part) => part === "." || part === ".."))
		return false;
	if (
		!readonlyFileRoots.some((root) => path.startsWith(root)) &&
		!readonlyWindowsFileRoots.some((root) => path.toLowerCase().startsWith(root))
	)
		return false;
	return safeConfigFilename.test(path.split(/[\\/]/).at(-1) ?? "");
}

function normalizeReadonlyCommandParams(params: ProbeParams | undefined): ProbeParams {
	return {
		...(params?.commandId !== undefined ? { commandId: params.commandId } : {}),
		...(params?.subject !== undefined ? { subject: params.subject } : {}),
		...(params?.pattern !== undefined ? { pattern: params.pattern } : {}),
		...(params?.expect !== undefined ? { expect: params.expect } : {}),
	};
}
const serviceAliasSet = new Set(SERVICE_VERSION_OPTIONS.map((item) => item.value));
const configGrepSet = new Set(CONFIG_GREP_OPTIONS.map((item) => item.value));
const fileRootSet = new Set(FILE_INDICATOR_ROOT_OPTIONS.map((item) => item.value));
const evidenceOptions = [
	{ label: "文字说明", value: "text" },
	{ label: "截图", value: "screenshot" },
	{ label: "只读输出", value: "command_output" },
	{ label: "附件", value: "file" },
];
const probeOptions = [{ label: "不下发机检（仅人工自查）", value: "none" }, ...ALL_PROBE_OPTIONS];

export function noticeChecklistDraft(extracted: ExtractedNotice): ChecklistDraft[] {
	return extracted.checklistItems.map((item) => {
		const validKey =
			item.suggestedProbeKey && probeKeys.has(item.suggestedProbeKey as ProbeKey)
				? (item.suggestedProbeKey as ProbeKey)
				: undefined;
		return {
			title: item.title,
			category: item.category,
			requirement: item.requirement,
			fillGuide: item.fillGuide,
			requiredEvidence: item.requiredEvidence,
			...(item.mappedRuleId ? { mappedRuleId: item.mappedRuleId } : {}),
			...(validKey ? { probeKey: validKey } : {}),
			...(validKey && item.suggestedProbeParams
				? {
						probeParams:
							validKey === "readonly_command"
								? normalizeReadonlyCommandParams(item.suggestedProbeParams)
								: item.suggestedProbeParams,
					}
				: {}),
		};
	});
}

export function validateChecklistDrafts(items: ChecklistDraft[]): void {
	if (!items.length || items.length > 200) throw new Error("检查项数量须为 1–200");
	for (const item of items) {
		if (!item.title.trim() || !item.category.trim() || !item.requirement.trim() || !item.fillGuide.trim())
			throw new Error("检查项标题、分类、要求与填报指引均不能为空");
		if (item.probeKey === "service_version" && !serviceAliasSet.has(item.probeParams?.service ?? ""))
			throw new Error("服务版本探针须由管理员指定白名单服务");
		if (
			item.probeKey === "config_grep" &&
			(!configGrepSet.has(item.probeParams?.config ?? "") || !item.probeParams?.pattern?.trim())
		)
			throw new Error("配置只读匹配探针须指定允许的配置和匹配词");
		if (
			item.probeKey === "port_listen_check" &&
			item.probeParams?.port !== undefined &&
			(!Number.isInteger(item.probeParams.port) || item.probeParams.port < 1 || item.probeParams.port > 65535)
		)
			throw new Error("监听端口必须为 1–65535");
		if (item.probeKey === "software_inventory_search" && !item.probeParams?.query?.trim())
			throw new Error("通用软件/补丁检索探针须指定检索关键词");
		if (item.probeKey === "config_audit" && (!item.probeParams?.target?.trim() || !item.probeParams?.pattern?.trim()))
			throw new Error("配置基线审计探针须指定配置目标和正则表达式");
		if (
			item.probeKey === "file_indicator_check" &&
			(!fileRootSet.has(item.probeParams?.root ?? "") || !item.probeParams?.filename?.trim())
		)
			throw new Error("漏洞文件特征核查探针须指定白名单目录和文件名通配符");
		if (item.probeKey === "readonly_command") {
			const params = item.probeParams;
			if (params?.commandId === "package_version") {
				if (
					Object.keys(params).some((key) => key !== "commandId" && key !== "subject") ||
					!safePackageSubject.test(params.subject ?? "")
				)
					throw new Error("只读包版本模板只能填写单个合法包名，不能包含命令或额外参数");
			} else if (params?.commandId === "file_grep") {
				if (
					Object.keys(params).some((key) => !["commandId", "subject", "pattern", "expect"].includes(key)) ||
					!isApprovedReadonlyFile(params.subject ?? "") ||
					!params.pattern ||
					params.pattern.length > 128 ||
					(params.expect !== undefined && !["must_match", "must_not_match", "report_only"].includes(params.expect))
				)
					throw new Error("只读文件匹配模板须指定允许目录下的配置文件、1–128 字符模式与合规预期");
				try {
					new RegExp(params.pattern);
				} catch {
					throw new Error("只读文件匹配模式不是有效正则表达式");
				}
			} else {
				throw new Error("只读命令模板只能选择包版本或配置文件匹配，不接收自由命令");
			}
		}
	}
}

export function approvalForFileContentProbe(
	items: ChecklistDraft[],
	role: ConsoleUserSession["role"] | undefined,
	confirmed: boolean,
): boolean {
	if (!items.some((item) => item.probeKey === "readonly_command" && item.probeParams?.commandId === "file_grep"))
		return false;
	if (role !== "admin") throw new Error("读取终端配置文件内容的探针仅允许管理员审核批准");
	if (!confirmed) throw new Error("请管理员逐项审核文件路径与匹配模式，并显式确认只读文件内容采集");
	return true;
}

export function FileContentProbeApprovalControl(props: {
	visible: boolean;
	userRole: ConsoleUserSession["role"] | undefined;
	approved: boolean;
	onChange: (approved: boolean) => void;
}) {
	if (!props.visible) return null;
	if (props.userRole !== "admin")
		return <Alert type="warning" showIcon title="配置文件内容采集需管理员审核，当前账号不能批准或下发此类探针" />;
	return (
		<Checkbox
			aria-label="管理员批准只读配置文件内容采集"
			checked={props.approved}
			onChange={(event) => props.onChange(event.target.checked)}
		>
			我已逐项审核配置文件绝对路径、匹配模式与合规预期，批准本次只读内容采集
		</Checkbox>
	);
}

export function ReadonlyCommandFields(props: {
	index: number;
	params: ProbeParams | undefined;
	onChange: (params: ProbeParams) => void;
}) {
	const { index, params, onChange } = props;
	return (
		<Space orientation="vertical" style={{ width: "100%" }}>
			<Alert
				type="warning"
				showIcon
				title="AI 仅建议受限只读模板；管理人员审核字段后，服务端与 Agent 将再次按白名单校验，不接收自由 Shell 命令"
			/>
			<Select
				aria-label={`检查项${index + 1}只读命令模板`}
				style={{ minWidth: 260 }}
				value={params?.commandId ?? "package_version"}
				options={[
					{ value: "package_version", label: "查询已安装软件包版本" },
					{ value: "file_grep", label: "只读匹配指定配置文件" },
				]}
				onChange={(commandId: "package_version" | "file_grep") =>
					onChange(
						commandId === "package_version"
							? { commandId, subject: "" }
							: { commandId, subject: "", pattern: "", expect: "report_only" },
					)
				}
			/>
			{params?.commandId === "package_version" ? (
				<Input
					aria-label={`检查项${index + 1}软件包名`}
					placeholder="单个包名，例如 openssl；不能填写命令、参数或管道"
					maxLength={128}
					value={params.subject ?? ""}
					onChange={(event) => onChange({ commandId: "package_version", subject: event.target.value })}
				/>
			) : null}
			{params?.commandId === "file_grep" ? (
				<Space wrap style={{ width: "100%" }}>
					<Input
						aria-label={`检查项${index + 1}配置文件绝对路径`}
						style={{ minWidth: 320 }}
						placeholder="例如 /etc/ssh/sshd_config；仅允许指定目录中的配置文件"
						maxLength={512}
						value={params.subject ?? ""}
						onChange={(event) =>
							onChange({
								commandId: "file_grep",
								subject: event.target.value,
								pattern: params.pattern ?? "",
								expect: params.expect ?? "report_only",
							})
						}
					/>
					<Input
						aria-label={`检查项${index + 1}只读匹配模式`}
						style={{ minWidth: 240 }}
						placeholder="只读正则模式（1–128 字符）"
						maxLength={128}
						value={params.pattern ?? ""}
						onChange={(event) =>
							onChange({
								commandId: "file_grep",
								subject: params.subject ?? "",
								pattern: event.target.value,
								expect: params.expect ?? "report_only",
							})
						}
					/>
					<Select
						aria-label={`检查项${index + 1}只读匹配预期`}
						style={{ minWidth: 160 }}
						value={params.expect ?? "report_only"}
						options={[
							{ value: "must_match", label: "必须匹配" },
							{ value: "must_not_match", label: "禁止匹配" },
							{ value: "report_only", label: "仅采集证据" },
						]}
						onChange={(expect: "must_match" | "must_not_match" | "report_only") =>
							onChange({ commandId: "file_grep", subject: params.subject ?? "", pattern: params.pattern ?? "", expect })
						}
					/>
				</Space>
			) : null}
		</Space>
	);
}

export function CampaignsPage(props: { currentUser?: ConsoleUserSession | undefined } = {}) {
	const [campaigns, setCampaigns] = useState<Campaign[]>([]);
	const [systems, setSystems] = useState<BusinessSystem[]>([]);
	const [selected, setSelected] = useState<string>("");
	const [detail, setDetail] = useState<CampaignDetail | null>(null);
	const [notice, setNotice] = useState<NoticeCreated | null>(null);
	const [uploadedFile, setUploadedFile] = useState<{ name: string; size: number } | null>(null);
	const [items, setItems] = useState<ChecklistDraft[]>([]);
	const [title, setTitle] = useState("");
	const [riskType, setRiskType] = useState("");
	const [scope, setScope] = useState("");
	const [deadline, setDeadline] = useState("");
	const [checked, setChecked] = useState<string[]>([]);
	const [dispatches, setDispatches] = useState<CampaignDispatch[]>([]);
	const [links, setLinks] = useState<DispatchResult[]>([]);
	const [autoReport, setAutoReport] = useState<AutoInspectReport | null>(null);
	const [pausedCheckpoints, setPausedCheckpoints] = useState<LlmCheckpointItem[]>([]);
	const [autoRunOnCreate, setAutoRunOnCreate] = useState(true);
	const [fileContentApproved, setFileContentApproved] = useState(false);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const hasFileContentProbe = items.some(
		(item) => item.probeKey === "readonly_command" && item.probeParams?.commandId === "file_grep",
	);

	const refresh = useCallback(async (): Promise<void> => {
		const [campaignReply, systemReply, cpReply] = await Promise.all([
			apiJson<{ campaigns: Campaign[] }>("/api/campaigns"),
			apiJson<{ systems: BusinessSystem[] }>("/api/inventory/systems?limit=200"),
			apiJson<{ checkpoints: LlmCheckpointItem[] }>("/api/llm/checkpoints?status=paused_llm_offline").catch(() => ({
				checkpoints: [] as LlmCheckpointItem[],
			})),
		]);
		setCampaigns(campaignReply.campaigns);
		setSystems(systemReply.systems);
		setPausedCheckpoints(cpReply.checkpoints ?? []);
	}, []);
	async function loadDetail(id: string): Promise<void> {
		if (id !== selected) {
			setLinks([]);
			setAutoReport(null);
		}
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
		setFileContentApproved(false);
		try {
			if (!/\.(?:docx|pdf)$/i.test(file.name)) throw new Error("仅支持 .docx 或 .pdf 排查通知");
			const created = await apiJson<NoticeCreated>("/api/notices", {
				method: "POST",
				headers: { "X-Filename": file.name, "Content-Type": file.type || "application/octet-stream" },
				body: file,
			});
			setNotice(created);
			setUploadedFile({ name: file.name, size: file.size });
			if (created.extracted) {
				setItems(noticeChecklistDraft(created.extracted));
				setTitle(created.extracted.title);
				setRiskType(created.extracted.riskTypes[0] ?? "专项排查");
				setScope(created.extracted.scopeDescription);
				setDeadline(created.extracted.deadlineAt ? dayjs(created.extracted.deadlineAt).format("YYYY-MM-DDTHH:mm") : "");
			} else {
				setItems([]);
				await refresh();
			}
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "通知拆解失败");
		} finally {
			setBusy(false);
		}
	}
	async function resumeNotice(noticeId: string): Promise<void> {
		setBusy(true);
		setError("");
		setFileContentApproved(false);
		try {
			const resumed = await postJson<NoticeCreated>(`/api/notices/${encodeURIComponent(noticeId)}/resume`, {});
			setNotice(resumed);
			if (resumed.extracted) {
				setItems(noticeChecklistDraft(resumed.extracted));
				setTitle(resumed.extracted.title);
				setRiskType(resumed.extracted.riskTypes[0] ?? "专项排查");
				setScope(resumed.extracted.scopeDescription);
				setDeadline(resumed.extracted.deadlineAt ? dayjs(resumed.extracted.deadlineAt).format("YYYY-MM-DDTHH:mm") : "");
			}
			await refresh();
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "断点续跑通知拆解失败");
		} finally {
			setBusy(false);
		}
	}
	async function resumeCheckpoint(cp: LlmCheckpointItem): Promise<void> {
		if (cp.taskKind === "notice_extract") {
			await resumeNotice(cp.targetId);
			return;
		}
		setBusy(true);
		setError("");
		try {
			await postJson(`/api/llm/checkpoints/${encodeURIComponent(cp.id)}/resume`, {});
			await refresh();
			if (selected && selected === cp.targetId) {
				await loadDetail(selected);
			}
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "断点续跑失败");
		} finally {
			setBusy(false);
		}
	}
	function editItem(index: number, patch: Partial<ChecklistDraft>): void {
		setFileContentApproved(false);
		setItems((previous) => previous.map((item, position) => (position === index ? { ...item, ...patch } : item)));
	}
	async function createCampaign(): Promise<void> {
		setBusy(true);
		setError("");
		try {
			const deadlineAt = new Date(deadline).getTime();
			if (!Number.isFinite(deadlineAt) || deadlineAt <= Date.now()) throw new Error("请填写未来的排查截止时间");
			validateChecklistDrafts(items);
			const approveFileContentProbe = approvalForFileContentProbe(items, props.currentUser?.role, fileContentApproved);
			const created = await postJson<{
				campaign: Campaign;
				autoInspect?: AutoInspectReport | null;
				autoInspectSkippedReason?: string;
			}>("/api/campaigns", {
				noticeId: notice?.record.id ?? null,
				title,
				riskType,
				scopeSummary: scope,
				deadlineAt,
				checklistItems: items,
				autoInspect: autoRunOnCreate,
				...(approveFileContentProbe ? { approveFileContentProbe: true } : {}),
			});
			await refresh();
			await loadDetail(created.campaign.id);
			if (created.autoInspect) {
				setAutoReport(created.autoInspect);
			}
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
	async function runAutoInspect(): Promise<void> {
		if (!selected) return;
		setBusy(true);
		setError("");
		try {
			const report = await postJson<AutoInspectReport>(`/api/campaigns/${encodeURIComponent(selected)}/auto-inspect`, {
				...(checked.length ? { systemIds: checked } : {}),
				refreshInventory: true,
			});
			setAutoReport(report);
			await loadDetail(selected);
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "自动核查失败");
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
					{ title: "上传通知并智能拆解" },
					{ title: "核对检查清单" },
					{ title: "确认影响系统" },
					{ title: "一键下发任务" },
				]}
			/>
			{error ? <Alert type="error" showIcon title={error} /> : null}
			{pausedCheckpoints.length > 0 ? (
				<Alert
					type="warning"
					showIcon
					title={`有 ${pausedCheckpoints.length} 项大模型断联任务待续跑（已提交批次已落盘，未提交调用可能重试）`}
					description={
						<Space orientation="vertical" size={6} style={{ width: "100%", marginTop: 4 }}>
							{pausedCheckpoints.slice(0, 5).map((cp) => (
								<Space key={cp.id} wrap size={8}>
									<Tag color="gold">
										{cp.taskKind === "notice_extract"
											? "通知拆解"
											: cp.taskKind === "campaign_match"
												? "资产语义匹配"
												: cp.taskKind === "campaign_triage"
													? "误报/漏报复核"
													: "归档报告摘要"}
									</Tag>
									<Typography.Text>
										进度 {cp.completedUnits}/{cp.totalUnits}
										{cp.lastError ? ` · ${cp.lastError}` : ""}
									</Typography.Text>
									<Button size="small" type="primary" disabled={busy} onClick={() => void resumeCheckpoint(cp)}>
										大模型恢复后一键续跑
									</Button>
								</Space>
							))}
						</Space>
					}
				/>
			) : null}
			<Card title="1. 上传 Word / PDF 排查通知" extra={busy ? <Spin size="small" /> : null}>
				<UploadDropzone
					title="拖拽排查通知文件到此处，或点击选择文件"
					subtitle="上传后系统将自动拆解排查要求、受影响组件与截止时间，拆解结果支持人工微调"
					formats={["Word 文档 (.docx)", "PDF 文档 (.pdf)"]}
					accept=".docx,.pdf"
					maxSizeLabel="单文件最大 16 MB"
					inputAriaLabel="上传排查通知"
					loading={busy}
					selectedFileName={uploadedFile?.name}
					selectedFileSize={uploadedFile?.size}
					statusHint={notice ? "已完成拆解" : undefined}
					onSelectFile={(file) => void upload(file)}
				/>
				{notice?.pendingLlm ? (
					<Alert
						type="warning"
						showIcon
						style={{ marginTop: 12 }}
						title="大模型当前断联，通知原文已安全落盘并保留原始上传先后顺序"
						description="无需重新上传文件；模型恢复后从已提交断点继续，未提交的模型请求可能重新调用，并沿用原始上传时间戳参与规则优先级合并。"
						action={
							<Button size="small" type="primary" disabled={busy} onClick={() => void resumeNotice(notice.record.id)}>
								大模型恢复后一键续跑
							</Button>
						}
					/>
				) : notice?.extracted ? (
					<Alert
						type="success"
						showIcon
						style={{ marginTop: 12 }}
						title={
							notice.ruleAdjustments &&
							(notice.ruleAdjustments.created.length > 0 ||
								notice.ruleAdjustments.updated.length > 0 ||
								(notice.ruleAdjustments.skippedOlder?.length ?? 0) > 0)
								? `通知已拆解，规则库已按文件上传先后自适应合并（新增 ${notice.ruleAdjustments.created.length} 条、最新文件覆盖冲突 ${notice.ruleAdjustments.updated.length} 条${(notice.ruleAdjustments.skippedOlder?.length ?? 0) > 0 ? `、保留较新规则跳过 ${notice.ruleAdjustments.skippedOlder?.length} 条` : ""}，未覆盖旧规则已完整保留）`
								: "通知已拆解，规则映射与截止时间请在下方复核确认。"
						}
						description={
							notice.ruleAdjustments &&
							(notice.ruleAdjustments.created.length > 0 ||
								notice.ruleAdjustments.updated.length > 0 ||
								(notice.ruleAdjustments.skippedOlder?.length ?? 0) > 0) ? (
								<Space wrap size={[6, 6]}>
									{notice.ruleAdjustments.created.map((rule) => (
										<Tag key={rule.id} color="green">
											新增规则：{rule.title}
										</Tag>
									))}
									{notice.ruleAdjustments.updated.map((rule) => (
										<Tag key={rule.id} color="blue">
											最新文件优先覆盖：{rule.title}
										</Tag>
									))}
									{(notice.ruleAdjustments.skippedOlder ?? []).map((rule) => (
										<Tag key={rule.id} color="gold">
											已保留较新文件规则：{rule.title}
										</Tag>
									))}
								</Space>
							) : undefined
						}
					/>
				) : null}
			</Card>
			{notice?.extracted ? (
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
						{notice.extracted.affectedProducts && notice.extracted.affectedProducts.length > 0 ? (
							<div style={{ marginTop: 4 }}>
								<Typography.Text type="secondary" style={{ display: "block", marginBottom: 6 }}>
									自动识别的受影响软件 / 中间件 / 框架 / Fat JAR 组件：
								</Typography.Text>
								<Space wrap size={[6, 6]}>
									{notice.extracted.affectedProducts.map((product, pIdx) => (
										<Tag key={`${pIdx}-${product.name}`} color="orange">
											{product.name}
											{product.versionConstraint ? ` (${product.versionConstraint})` : ""}
										</Tag>
									))}
								</Space>
							</div>
						) : null}
						{items.map((item, index) => (
							<Card
								size="small"
								key={`${index}-${item.category}`}
								title={`检查项 ${index + 1}`}
								extra={
									<Space size={6}>
										{item.probeKey ? <Tag color="blue">已自动编译：{probeKeyLabel(item.probeKey)}</Tag> : null}
										{item.mappedRuleId ? <Tag color="green">已关联规则 {item.mappedRuleId}</Tag> : null}
									</Space>
								}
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
													: {
															probeKey: value,
															probeParams:
																value === "readonly_command" ? { commandId: "package_version", subject: "" } : {},
															mappedRuleId: undefined,
														},
											)
										}
										options={probeOptions}
									/>
									{item.probeKey === "readonly_command" ? (
										<ReadonlyCommandFields
											index={index}
											params={item.probeParams}
											onChange={(probeParams) => editItem(index, { probeParams })}
										/>
									) : null}
									{item.probeKey === "software_inventory_search" ? (
										<Space wrap style={{ width: "100%" }}>
											<Input
												aria-label={`检查项${index + 1}检索关键词`}
												style={{ minWidth: 280 }}
												placeholder="输入待检索软件/框架/中间件/补丁关键词（逗号分隔）"
												value={item.probeParams?.query ?? ""}
												onChange={(event) =>
													editItem(index, { probeParams: { ...item.probeParams, query: event.target.value } })
												}
											/>
											<Checkbox
												checked={item.probeParams?.includeKb !== false}
												onChange={(event) =>
													editItem(index, { probeParams: { ...item.probeParams, includeKb: event.target.checked } })
												}
											>
												含 Windows KB 补丁核查
											</Checkbox>
										</Space>
									) : null}
									{item.probeKey === "service_version" ? (
										<Select
											aria-label={`检查项${index + 1}服务`}
											showSearch
											optionFilterProp="label"
											placeholder="选择待查中间件/服务/运行时/内核"
											value={item.probeParams?.service ?? null}
											options={SERVICE_VERSION_OPTIONS}
											onChange={(value: string) => editItem(index, { probeParams: { service: value } })}
										/>
									) : null}
									{item.probeKey === "config_audit" ? (
										<Space wrap style={{ width: "100%" }}>
											<Select
												aria-label={`检查项${index + 1}审计目标`}
												showSearch
												optionFilterProp="label"
												style={{ minWidth: 200 }}
												placeholder="选择配置文件目标"
												value={item.probeParams?.target ?? null}
												options={CONFIG_AUDIT_TARGET_OPTIONS}
												onChange={(value: string) =>
													editItem(index, { probeParams: { ...item.probeParams, target: value } })
												}
											/>
											<Select
												aria-label={`检查项${index + 1}合规模式`}
												style={{ minWidth: 160 }}
												value={item.probeParams?.expect ?? "must_match"}
												options={[
													{ value: "must_match", label: "必须包含" },
													{ value: "must_not_match", label: "禁止出现" },
													{ value: "report_only", label: "仅摘录" },
												]}
												onChange={(value: "must_match" | "must_not_match" | "report_only") =>
													editItem(index, { probeParams: { ...item.probeParams, expect: value } })
												}
											/>
											<Input
												aria-label={`检查项${index + 1}审计正则`}
												style={{ minWidth: 240 }}
												placeholder="配置正则（1–128 字）"
												maxLength={128}
												value={item.probeParams?.pattern ?? ""}
												onChange={(event) =>
													editItem(index, { probeParams: { ...item.probeParams, pattern: event.target.value } })
												}
											/>
										</Space>
									) : null}
									{item.probeKey === "file_indicator_check" ? (
										<Space wrap style={{ width: "100%" }}>
											<Select
												aria-label={`检查项${index + 1}搜索目录`}
												style={{ minWidth: 200 }}
												placeholder="选择白名单目录"
												value={item.probeParams?.root ?? null}
												options={FILE_INDICATOR_ROOT_OPTIONS}
												onChange={(value: string) =>
													editItem(index, { probeParams: { ...item.probeParams, root: value } })
												}
											/>
											<Input
												aria-label={`检查项${index + 1}文件名通配符`}
												style={{ minWidth: 200 }}
												placeholder="文件名通配符（如 *log4j*.jar）"
												value={item.probeParams?.filename ?? ""}
												onChange={(event) =>
													editItem(index, { probeParams: { ...item.probeParams, filename: event.target.value } })
												}
											/>
											<Input
												aria-label={`检查项${index + 1}内容特征`}
												style={{ minWidth: 200 }}
												placeholder="可选：文件内容特征正则"
												value={item.probeParams?.contentPattern ?? ""}
												onChange={(event) =>
													editItem(index, {
														probeParams: {
															...item.probeParams,
															...(event.target.value ? { contentPattern: event.target.value } : {}),
														},
													})
												}
											/>
										</Space>
									) : null}
									{item.probeKey === "config_grep" ? (
										<Space wrap>
											<Select
												aria-label={`检查项${index + 1}配置`}
												style={{ minWidth: 180 }}
												placeholder="选择只读配置项"
												value={item.probeParams?.config ?? null}
												options={CONFIG_GREP_OPTIONS}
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
										<Space wrap>
											<Input
												aria-label={`检查项${index + 1}端口`}
												placeholder="可选：1–65535；留空列举监听端口"
												value={item.probeParams?.port ?? ""}
												onChange={(event) =>
													editItem(index, {
														probeParams: event.target.value
															? { ...item.probeParams, port: Number(event.target.value) }
															: { ...(item.probeParams?.publicOnly ? { publicOnly: true } : {}) },
													})
												}
											/>
											<Checkbox
												checked={Boolean(item.probeParams?.publicOnly)}
												onChange={(event) =>
													editItem(index, {
														probeParams: {
															...(item.probeParams?.port !== undefined ? { port: item.probeParams.port } : {}),
															...(event.target.checked ? { publicOnly: true } : {}),
														},
													})
												}
											>
												仅检查对外暴露端口
											</Checkbox>
										</Space>
									) : null}
									{item.probeKey === "process_cmdlines" ? (
										<Input
											aria-label={`检查项${index + 1}进程过滤`}
											placeholder="可选：进程/JVM 参数过滤正则（留空列举进程）"
											value={item.probeParams?.filter ?? ""}
											onChange={(event) =>
												editItem(index, { probeParams: event.target.value ? { filter: event.target.value } : {} })
											}
										/>
									) : null}
									<Button
										size="small"
										danger
										disabled={items.length <= 1}
										onClick={() => {
											setFileContentApproved(false);
											setItems((previous) => previous.filter((_, position) => position !== index));
										}}
									>
										移除检查项
									</Button>
								</Space>
							</Card>
						))}
						<Space wrap align="center">
							<Button
								disabled={items.length >= 200}
								onClick={() => {
									setFileContentApproved(false);
									setItems((previous) => [
										...previous,
										{ title: "", category: "主机", requirement: "", fillGuide: "", requiredEvidence: "text" },
									]);
								}}
							>
								添加检查项
							</Button>
							<Checkbox checked={autoRunOnCreate} onChange={(event) => setAutoRunOnCreate(event.target.checked)}>
								创建专项后立即自动控制对应在线服务器执行终端核查（含 Fat JAR / 中间件 / 框架 / 补丁 / 基线）
							</Checkbox>
						</Space>
						<FileContentProbeApprovalControl
							visible={hasFileContentProbe}
							userRole={props.currentUser?.role}
							approved={fileContentApproved}
							onChange={setFileContentApproved}
						/>
						<Button type="primary" loading={busy} onClick={() => void createCampaign()}>
							{autoRunOnCreate ? "创建排查专项并自动下发核查" : "创建排查专项"}
						</Button>
					</Space>
				</Card>
			) : null}
			<Card
				title="3. 影响范围匹配与确认"
				extra={
					<Button onClick={() => void match()} loading={busy} disabled={!selected}>
						重新匹配资产与组件
					</Button>
				}
			>
				<Select
					aria-label="选择排查专项"
					style={{ width: "100%" }}
					value={selected || null}
					placeholder="选择排查专项"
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
							title: "匹配依据",
							render: (_: unknown, row: ImpactMatch) => (
								<Space wrap>
									<Tag color="blue">{matchMethodLabel(row.match_mode)}</Tag>
									<span>可信度 {Math.round(row.confidence * 100)}%</span>
									<span>{row.reason}</span>
								</Space>
							),
						},
						{
							title: "确认结果",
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
			<Card
				title="4. 文档驱动自动核查与派单联动"
				extra={
					<Button type="primary" loading={busy} disabled={!selected} onClick={() => void runAutoInspect()}>
						一键自动核查在线服务器
					</Button>
				}
			>
				<Alert
					type="info"
					showIcon
					style={{ marginBottom: 14 }}
					title="服务端按 Word / PDF 自动编译的只读核查计划直连目标服务器校验合规状态"
					description="点击「一键自动核查在线服务器」后，服务端将自动刷新 8 类实时组件清单并执行中间件、框架、补丁、配置基线、端口与漏洞文件核查，自动判定是否符合文档规定并写入结果甄别台账。"
				/>
				{autoReport ? (
					<div style={{ marginBottom: 16 }}>
						<Alert
							type={autoReport.nonCompliantCount > 0 ? "error" : "success"}
							showIcon
							title={`自动核查完成：覆盖 ${autoReport.inspectedSystems} 个系统（在线 ${autoReport.onlineAgents} / 离线跳过 ${autoReport.offlineSystems}），共执行 ${autoReport.totalChecks} 项核查 — 不符合文档规定 ${autoReport.nonCompliantCount} 项、符合规定 ${autoReport.compliantCount} 项、待人工确认 ${autoReport.unassessedCount} 项`}
							style={{ marginBottom: 12 }}
						/>
						<Table
							rowKey="systemId"
							size="small"
							pagination={false}
							dataSource={autoReport.details}
							columns={[
								{ title: "目标业务系统", dataIndex: "systemName", width: 180 },
								{
									title: "灵镜探针状态",
									key: "online",
									width: 140,
									render: (_: unknown, row: AutoInspectSystemOutcome) =>
										row.online ? (
											<Tag color="green">在线 · {row.agentId}</Tag>
										) : (
											<Tag color="default">{row.agentId ? "离线跳过" : "未绑定终端"}</Tag>
										),
								},
								{
									title: "合规判定汇总",
									key: "summary",
									width: 220,
									render: (_: unknown, row: AutoInspectSystemOutcome) =>
										row.online ? (
											<Space wrap size={4}>
												{row.nonCompliantCount > 0 && <Tag color="red">不符合规定 {row.nonCompliantCount}</Tag>}
												{row.compliantCount > 0 && <Tag color="green">符合规定 {row.compliantCount}</Tag>}
												{row.unassessedCount > 0 && <Tag color="default">待确认 {row.unassessedCount}</Tag>}
												{row.errorCount > 0 && <Tag color="orange">异常 {row.errorCount}</Tag>}
											</Space>
										) : (
											<Typography.Text type="secondary">请待终端上线或通过人工派单核查</Typography.Text>
										),
								},
								{
									title: "核查证据明细",
									key: "items",
									render: (_: unknown, row: AutoInspectSystemOutcome) => (
										<Space orientation="vertical" size={4} style={{ width: "100%" }}>
											{row.items.map((item) => (
												<div key={item.checklistItemId} style={{ fontSize: 12.5, lineHeight: 1.5 }}>
													<Tag
														color={
															item.verdict === "hit"
																? "red"
																: item.verdict === "clear"
																	? "green"
																	: item.verdict === "error"
																		? "orange"
																		: "default"
														}
													>
														{item.verdict === "hit"
															? "不符合规定"
															: item.verdict === "clear"
																? "符合规定"
																: item.verdict === "error"
																	? "异常"
																	: "待确认"}
													</Tag>
													<strong>{item.title}</strong>
													<span style={{ color: "#475569", marginLeft: 6 }}>{item.summary}</span>
												</div>
											))}
										</Space>
									),
								},
							]}
						/>
						<Divider />
					</div>
				) : null}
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
				<Space wrap>
					<Button type="primary" loading={busy} disabled={!checked.length} onClick={() => void sendDispatches()}>
						一键派单（IM + 填报链接）
					</Button>
				</Space>
				{links.map((item) => (
					<Alert
						key={item.dispatch.system_id}
						type={item.queued ? "warning" : "success"}
						title={`${name.get(item.dispatch.system_id) ?? item.dispatch.system_id}：${item.queued ? "消息网关未连通，已进入待发队列" : "已成功派发"}`}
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
							{
								title: "通知状态",
								dataIndex: "im_status",
								render: (value: string) => <Tag>{dispatchStatusLabel(value)}</Tag>,
							},
							{
								title: "终端核查",
								dataIndex: "agent_job_status",
								render: (value: string) => <Tag>{dispatchStatusLabel(value)}</Tag>,
							},
							{
								title: "填报进度",
								dataIndex: "fill_status",
								render: (value: string) => <Tag>{dispatchStatusLabel(value)}</Tag>,
							},
						]}
					/>
				) : null}
			</Card>
		</Space>
	);
}
