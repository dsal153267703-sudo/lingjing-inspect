import { AlertFilled, CheckCircleFilled, DownloadOutlined } from "@ant-design/icons";
import {
	Alert,
	Button,
	Card,
	Checkbox,
	Descriptions,
	Divider,
	Input,
	Modal,
	Select,
	Space,
	Table,
	Tag,
	Typography,
} from "antd";
import { useEffect, useState } from "react";
import { PlatformDownloadCard } from "../components/FileTransferUI.js";
import { agentIdPattern, agentPath, apiBinary, apiJson, apiPages, downloadBlob, postJson } from "../lib/api.js";
import {
	ALL_PROBE_OPTIONS,
	ALL_SBOM_SCOPES,
	ALL_SCOPE_OPTIONS,
	CONFIG_AUDIT_TARGET_OPTIONS,
	CONFIG_GREP_OPTIONS,
	FILE_INDICATOR_ROOT_OPTIONS,
	osTypeLabel,
	type ReadOnlyProbeKey,
	type SbomScope,
	SERVICE_VERSION_OPTIONS,
} from "../lib/labels.js";
import { type ConsoleUserSession, hasUserPermission, isComponentRestricted } from "../shell/navigation.js";

export type AgentOs = "windows" | "linux" | "kylinos";
export type AgentArch = "amd64" | "arm64";
export interface CheckAgent {
	id: string;
	hostname: string;
	displayName: string;
	osType: AgentOs;
	osDistro: string;
	osArch: AgentArch;
	ipAddrs: string[];
	agentVersion: string;
	guardEnabled: boolean;
	guardProvisioned?: boolean;
	guardVerified?: boolean;
	guardStale?: boolean;
	guardHeartbeatAt?: number | null;
	protectionState: "protected" | "exit_authorized" | "abnormal_offline" | "maintenance";
	online: boolean;
	stale: boolean;
	lastHeartbeatAt: number;
	createdAt: number;
	offlineReason?: string;
	killerApp?: string | null;
	abnormalMarked?: boolean;
	abnormalRecovered?: boolean;
	abnormalCount?: number;
	lastAbnormalAt?: number | null;
	pendingJobsCount?: number;
	tokenId?: string;
}

interface AgentToken {
	id: string;
	label: string;
	revoked: boolean;
	createdAt: number;
	lastUsedAt: number | null;
	defaultSystemId?: string | null;
	boundAgentId?: string | null;
}
interface SystemOption {
	id: string;
	code: string;
	name: string;
}
interface Enrollment {
	agent: CheckAgent;
	token: string;
	deviceSecret: string;
	guardSecret?: string;
	certPin: string | null;
}
interface AgentDetail {
	agent: CheckAgent;
	authorizations: unknown[];
	audits: unknown[];
}
interface AgentResult {
	ok: boolean;
	reqId?: string;
	status?: "queued" | "dispatched" | "completed" | "failed" | "cancelled_revoked";
	queued?: boolean;
	resultBytes?: number;
	resultSha256?: string;
	evidenceUrl?: string;
	error?: string;
}
interface ManualJobLookup {
	job: { id: string; status: string; error_message?: string | null } | null;
	output: {
		outcome: string;
		result_sha256: string;
		result_bytes: number;
		captured_at: number;
	} | null;
	evidenceDownloadAvailable: boolean;
}
interface ManualJobSummary {
	id: string;
	status: string;
	manualRequest: boolean;
}
type Platform = "linux-amd64" | "linux-arm64" | "windows-amd64";
type Scope = SbomScope;
type ProbeKey = ReadOnlyProbeKey;
type EnrollmentDraft = {
	agentId: string;
	hostname: string;
	osType: AgentOs;
	osDistro: string;
	osArch: AgentArch;
	agentVersion: string;
	label: string;
	managerUrl: string;
	systemId: string;
};

const platformCards: Array<{
	value: Platform;
	cardType: "windows" | "linux-amd64" | "linux-arm64";
	title: string;
	subtitle: string;
	archLabel: string;
}> = [
	{
		value: "windows-amd64",
		cardType: "windows",
		title: "Windows 客户端",
		subtitle: "适用于 Windows 10 / 11 及服务器系统",
		archLabel: "64 位",
	},
	{
		value: "linux-amd64",
		cardType: "linux-amd64",
		title: "Linux / 银河麒麟（通用架构）",
		subtitle: "适用于常规服务器与桌面主机",
		archLabel: "x86_64",
	},
	{
		value: "linux-arm64",
		cardType: "linux-arm64",
		title: "国产信创 / 银河麒麟（ARM）",
		subtitle: "适用于飞腾、鲲鹏等国产处理器",
		archLabel: "ARM64",
	},
];

const scopeOptions = ALL_SCOPE_OPTIONS;
const probeOptions = ALL_PROBE_OPTIONS;
function defaultParamsForProbe(probeKey: ProbeKey): Record<string, string | number | boolean> {
	switch (probeKey) {
		case "software_inventory_search":
			return { query: "nginx", includeKb: true };
		case "service_version":
			return { service: "nginx" };
		case "config_audit":
			return { target: "sshd", pattern: "^\\s*PermitRootLogin\\s+no\\b", expect: "must_match" };
		case "file_indicator_check":
			return { root: "full_disk", filename: "*.jsp", maxDepth: 24 };
		case "port_listen_check":
			return {};
		case "process_cmdlines":
			return {};
		case "config_grep":
			return { config: "os-release", pattern: "VERSION" };
		case "readonly_command":
			return { commandId: "package_version", subject: "nginx" };
	}
}
function safeParseProbeJson(raw: string): Record<string, unknown> {
	try {
		const parsed = JSON.parse(raw) as unknown;
		return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : {};
	} catch {
		return {};
	}
}
const initialDraft: EnrollmentDraft = {
	agentId: "",
	hostname: "",
	osType: "linux",
	osDistro: "",
	osArch: "amd64",
	agentVersion: "1.2.0",
	label: "",
	managerUrl: "",
	systemId: "",
};

function validatedGatewayUrl(managerUrl: string): string {
	let url: URL;
	try {
		url = new URL(managerUrl);
	} catch {
		throw new Error("连接地址须为 wss://内网主机[:端口]/ws/agent");
	}
	if (url.protocol !== "wss:" || url.pathname !== "/ws/agent" || url.username || url.password || url.search || url.hash)
		throw new Error("连接地址须为 wss://内网主机[:端口]/ws/agent");
	return url.toString();
}

export function agentStatus(agent: CheckAgent): { label: string; color: string } {
	if (agent.protectionState === "abnormal_offline") return { label: "异常离线", color: "red" };
	if (agent.protectionState === "exit_authorized") return { label: "已授权退出", color: "blue" };
	if (agent.protectionState === "maintenance") return { label: "维护中", color: "gold" };
	if (agent.online && agent.guardStale) return { label: "Guard 独立心跳失联", color: "red" };
	if (agent.stale) return { label: "心跳超时", color: "orange" };
	if (!agent.online) {
		if (agent.abnormalMarked) return { label: "异常离线", color: "red" };
		return { label: agent.lastHeartbeatAt ? "已离线" : "待首次上线", color: "default" };
	}
	if (agent.guardProvisioned !== true)
		return {
			label: agent.guardProvisioned === false ? "Agent 在线，Guard 未置入密钥" : "Agent 在线，Guard 状态未知",
			color: "red",
		};
	if (agent.guardVerified !== true) return { label: "Agent 在线，Guard 未验证", color: "orange" };
	if (agent.abnormalMarked) return { label: "在线（曾异常重启）", color: "volcano" };
	return { label: "在线受控", color: "green" };
}

export function formatAgentOfflineReason(agent: CheckAgent): {
	text: string;
	killerApp: string | null;
	tone: "normal" | "danger" | "info" | "muted";
} {
	if (agent.abnormalMarked) {
		return {
			text: agent.offlineReason || (agent.online ? "已在主机自动重启恢复（曾异常退出/掉线）" : "未获授权异常离线"),
			killerApp: agent.killerApp ?? null,
			tone: "danger",
		};
	}
	if (agent.protectionState === "exit_authorized") {
		return { text: agent.offlineReason || "已获管理员授权退出", killerApp: null, tone: "info" };
	}
	if (agent.protectionState === "maintenance") {
		return { text: agent.offlineReason || "系统维护暂停中", killerApp: null, tone: "info" };
	}
	if (agent.online && agent.guardStale) {
		return { text: "Guard 独立心跳已超时；不能用 Agent 心跳代替守护进程证明", killerApp: null, tone: "danger" };
	}
	if (agent.online && agent.protectionState === "protected") {
		if (agent.guardProvisioned !== true || agent.guardVerified !== true) {
			return { text: "Agent 在线，但 Guard 独立证明缺失，不能确认受控", killerApp: null, tone: "danger" };
		}
		return { text: agent.offlineReason || "运行正常", killerApp: null, tone: "normal" };
	}
	if (agent.killerApp) {
		return {
			text: agent.offlineReason || `被「${agent.killerApp}」终止`,
			killerApp: agent.killerApp,
			tone: "danger",
		};
	}
	if (agent.protectionState === "abnormal_offline") {
		return { text: agent.offlineReason || "异常离线（未知外部终止）", killerApp: null, tone: "danger" };
	}
	return {
		text: agent.offlineReason || (agent.lastHeartbeatAt ? "心跳超时或网络中断" : "待客户端首次上线"),
		killerApp: null,
		tone: "muted",
	};
}

/** The administrator receives this secret once. Do not persist it in browser storage or a server log. */
export function installationParameters(enrollment: Enrollment, managerUrl: string): string {
	if (!enrollment.certPin || !/^[0-9a-fA-F]{64}$/.test(enrollment.certPin))
		throw new Error("管理端未启用 TLS 加密，无法生成可校验的检查端安装参数");
	const gatewayUrl = validatedGatewayUrl(managerUrl);
	const windows = enrollment.agent.osType === "windows";
	return JSON.stringify(
		{
			managerUrl: gatewayUrl,
			agentId: enrollment.agent.id,
			token: enrollment.token,
			certPin: enrollment.certPin.toLowerCase(),
			deviceSecret: enrollment.deviceSecret,
			bootId: `boot-${enrollment.agent.id}`,
			version: enrollment.agent.agentVersion,
			guardIpc: windows ? "\\\\.\\pipe\\SentinelAgent-guard" : "/run/sentinel-agent/guard/guard.sock",
			controlIpc: windows ? "\\\\.\\pipe\\SentinelAgent-control" : "/run/sentinel-agent/control.sock",
			auditPath: windows ? "C:\\ProgramData\\SentinelAgent\\audit.wal" : "/var/lib/sentinel-agent/audit.wal",
		},
		null,
		2,
	);
}

export function resultText(result: AgentResult): string {
	const id = result.reqId ? `任务 ${result.reqId}。` : "";
	if (result.queued || result.status === "queued" || result.status === "dispatched")
		return `${id}任务已持久排队或下发，尚未证明终端扫描完成；请稍后刷新任务状态。`;
	if (!result.ok) return `${id}${result.error ?? "核查失败，需查看任务与审计状态"}`;
	if (result.status === "completed")
		return `${id}终端结果已持久化（${result.resultBytes ?? "未知"} 字节，SHA-256：${result.resultSha256 ?? "未返回"}）。原始证据需按权限另行下载。`;
	return `${id}尚未取得可证明扫描完成的结果，请查看任务状态。`;
}

async function manualRequestId(agentId: string, kind: "sbom" | "probe", payload: unknown): Promise<string> {
	const bytes = new TextEncoder().encode(JSON.stringify({ agentId, kind, payload }));
	if (!globalThis.crypto?.subtle || !globalThis.crypto.randomUUID)
		throw new Error("浏览器安全随机数或摘要接口不可用，无法保证重试不重复下发");
	const digest = Array.from(new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes)))
		.map((byte) => byte.toString(16).padStart(2, "0"))
		.join("");
	const storageKey = `agent-manual-pending:${agentId}:${kind}`;
	try {
		const previous = window.sessionStorage.getItem(storageKey);
		if (previous) {
			const parsed: unknown = JSON.parse(previous);
			if (
				parsed &&
				typeof parsed === "object" &&
				"digest" in parsed &&
				parsed.digest === digest &&
				"requestId" in parsed &&
				typeof parsed.requestId === "string" &&
				/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(parsed.requestId)
			)
				return parsed.requestId;
		}
	} catch {
		// Private browsing can disable storage; the server still validates a new UUID and payload digest.
	}
	const requestId = globalThis.crypto.randomUUID();
	try {
		window.sessionStorage.setItem(storageKey, JSON.stringify({ digest, requestId }));
	} catch {
		// In this case a browser restart cannot replay the same request ID automatically.
	}
	return requestId;
}

function clearManualRequestId(agentId: string, kind: "sbom" | "probe"): void {
	try {
		window.sessionStorage.removeItem(`agent-manual-pending:${agentId}:${kind}`);
	} catch {
		// The visible job ID and server-side job ledger remain available.
	}
}

function guardSecretFile(secret: string): string {
	const decoded = atob(secret);
	if (decoded.length !== 32 || btoa(decoded) !== secret) throw new Error("Guard 密钥格式无效，禁止生成安装文件");
	return `${secret}\n`;
}

function canAckAgentAbnormal(canAckAbnormal: boolean, agent: CheckAgent): boolean {
	return (
		canAckAbnormal &&
		Boolean(agent.abnormalMarked) &&
		(agent.online || agent.protectionState === "exit_authorized" || agent.protectionState === "maintenance")
	);
}

export function AgentsPage({
	initialAgents = [],
	currentUser,
	liveAlertSeq = 0,
}: {
	initialAgents?: CheckAgent[];
	currentUser?: ConsoleUserSession | undefined;
	liveAlertSeq?: number;
}) {
	const canManage = hasUserPermission(currentUser, "agents:manage");
	const canAckAbnormal = !currentUser || currentUser.role === "admin";
	const isAdmin = !currentUser || currentUser.role === "admin";
	const [agents, setAgents] = useState(initialAgents);
	const [tokens, setTokens] = useState<AgentToken[]>([]);
	const [systems, setSystems] = useState<SystemOption[]>([]);
	const [selected, setSelected] = useState<AgentDetail | null>(null);
	const [draft, setDraft] = useState(initialDraft);
	const [enrollOpen, setEnrollOpen] = useState(false);
	const [enrollment, setEnrollment] = useState<Enrollment | null>(null);
	const [guardProvision, setGuardProvision] = useState<{ agentId: string; guardSecret: string } | null>(null);
	const [guardProvisionReason, setGuardProvisionReason] = useState("");
	const [recoverReason, setRecoverReason] = useState("");
	const [issuedToken, setIssuedToken] = useState("");
	const [tokenLabel, setTokenLabel] = useState("");
	const [tokenSystemId, setTokenSystemId] = useState("");
	const [scopes, setScopes] = useState<Scope[]>([...ALL_SBOM_SCOPES]);
	const [probe, setProbe] = useState<ProbeKey>("software_inventory_search");
	const [probeParams, setProbeParams] = useState(
		JSON.stringify(defaultParamsForProbe("software_inventory_search"), null, 2),
	);
	const [output, setOutput] = useState("");
	const [manualReqId, setManualReqId] = useState("");
	const [manualEvidenceAvailable, setManualEvidenceAvailable] = useState(false);
	const [manualJobs, setManualJobs] = useState<ManualJobSummary[]>([]);
	const [downloadingPlatform, setDownloadingPlatform] = useState<Platform | null>(null);
	const [downloadingManual, setDownloadingManual] = useState(false);
	const [error, setError] = useState("");
	const [busy, setBusy] = useState(false);
	const [revision, setRevision] = useState(0);

	useEffect(() => {
		void revision;
		let active = true;
		const loaders: [Promise<CheckAgent[]>, Promise<AgentToken[]>, Promise<SystemOption[]>] = [
			apiPages<CheckAgent>("/api/agents", "agents"),
			canManage ? apiPages<AgentToken>("/api/agents/tokens", "tokens") : Promise.resolve([]),
			canManage
				? apiPages<SystemOption>("/api/inventory/systems", "systems").catch(() => [] as SystemOption[])
				: Promise.resolve([]),
		];
		void Promise.all(loaders).then(
			([agentRows, tokenRows, systemRows]) => {
				if (active) {
					const manageableSystems = systemRows.filter((sys) => !isComponentRestricted(currentUser, sys.id));
					setAgents(agentRows);
					setTokens(tokenRows);
					setSystems(manageableSystems);
					if (!isAdmin && manageableSystems.length > 0) {
						setTokenSystemId((prev) => prev || manageableSystems[0]?.id || "");
						setDraft((prev) => (prev.systemId ? prev : { ...prev, systemId: manageableSystems[0]?.id ?? "" }));
					}
					setError("");
				}
			},
			(reason: unknown) => {
				if (active) setError(reason instanceof Error ? reason.message : "终端清单加载失败");
			},
		);
		return () => {
			active = false;
		};
	}, [revision, canManage, currentUser, isAdmin]);

	useEffect(() => {
		if (liveAlertSeq > 0) {
			setRevision((value) => value + 1);
		}
	}, [liveAlertSeq]);

	const refresh = () => setRevision((value) => value + 1);
	const ackAbnormal = (agentId: string) =>
		void run(async () => {
			await postJson<{ agent: CheckAgent }>(`${agentPath(agentId)}/ack-abnormal`, {});
			if (selected && selected.agent.id === agentId) {
				setSelected(await apiJson<AgentDetail>(agentPath(agentId)));
			}
			refresh();
		});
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
	const openAgent = (id: string) =>
		void run(async () => {
			setSelected(await apiJson<AgentDetail>(agentPath(id)));
			setOutput("");
			try {
				const last = typeof window === "undefined" ? "" : (window.sessionStorage.getItem(`agent-job:${id}`) ?? "");
				const pending = ["sbom", "probe"]
					.map((kind) => {
						const text = window.sessionStorage.getItem(`agent-manual-pending:${id}:${kind}`);
						if (!text) return "";
						const parsed: unknown = JSON.parse(text);
						return parsed && typeof parsed === "object" && "requestId" in parsed && typeof parsed.requestId === "string"
							? parsed.requestId
							: "";
					})
					.find(Boolean);
				setManualReqId(last || pending || "");
			} catch {
				setManualReqId("");
			}
			setManualEvidenceAvailable(false);
			if (canManage) {
				try {
					const recent = await apiJson<{ jobs: ManualJobSummary[] }>(
						`/api/agent-jobs?agentId=${encodeURIComponent(id)}`,
					);
					setManualJobs(recent.jobs.filter((job) => job.manualRequest));
				} catch {
					setManualJobs([]);
				}
			}
		});
	const rememberManualJob = (agentId: string, result: AgentResult) => {
		if (result.reqId) {
			setManualReqId(result.reqId);
			try {
				if (typeof window !== "undefined") window.sessionStorage.setItem(`agent-job:${agentId}`, result.reqId);
			} catch {
				// A private browser may disable storage; the task remains searchable by its visible reqId.
			}
		}
		setManualEvidenceAvailable(Boolean(result.evidenceUrl && result.status === "completed"));
		if (result.reqId) {
			setManualJobs((rows) => {
				const next = rows.filter((row) => row.id !== result.reqId);
				return [{ id: result.reqId ?? "", status: result.status ?? "queued", manualRequest: true }, ...next].slice(
					0,
					100,
				);
			});
		}
		setOutput(resultText(result).slice(0, 100_000));
	};
	const refreshManualJob = () =>
		void run(async () => {
			if (!selected || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$/.test(manualReqId))
				throw new Error("请填写合法的任务编号");
			const detail = await apiJson<ManualJobLookup>(
				`${agentPath(selected.agent.id)}/jobs/${encodeURIComponent(manualReqId)}`,
			);
			setManualEvidenceAvailable(detail.evidenceDownloadAvailable);
			if (detail.job) {
				setManualJobs((rows) =>
					rows.map((row) => (row.id === manualReqId ? { ...row, status: detail.job?.status ?? row.status } : row)),
				);
			}
			const jobStatus = detail.job?.status ?? "不存在或已转隔离证据";
			const evidence = detail.output
				? `；已保存 ${detail.output.result_bytes} 字节，SHA-256：${detail.output.result_sha256}`
				: "；尚无可下载的已持久化输出";
			setOutput(`任务 ${manualReqId}：${jobStatus}${evidence}。${detail.job?.error_message ?? ""}`);
		});
	const downloadManualEvidence = () =>
		void run(async () => {
			if (!selected || !manualEvidenceAvailable || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$/.test(manualReqId))
				throw new Error("请先刷新并确认该任务证据已持久化");
			const blob = await apiBinary(`${agentPath(selected.agent.id)}/jobs/${encodeURIComponent(manualReqId)}/evidence`);
			downloadBlob(blob, `agent-${selected.agent.id}-job-${manualReqId}.bin`);
		});
	const enroll = () =>
		void run(async () => {
			validatedGatewayUrl(managerUrl);
			if (
				!agentIdPattern.test(draft.agentId) ||
				!draft.hostname.trim() ||
				!draft.label.trim() ||
				!draft.osDistro.trim()
			)
				throw new Error("请填写合法的终端编号、主机名、系统版本和用途标签");
			const result = await postJson<Enrollment>("/api/agents/enroll", {
				agentId: draft.agentId,
				hostname: draft.hostname.trim(),
				osType: draft.osType,
				osDistro: draft.osDistro.trim(),
				osArch: draft.osArch,
				agentVersion: draft.agentVersion.trim(),
				label: draft.label.trim(),
				...(draft.systemId ? { systemId: draft.systemId } : {}),
			});
			setEnrollment(result);
			setEnrollOpen(false);
			refresh();
		});
	const recoverInitialEnrollment = (agent: CheckAgent) =>
		void run(async () => {
			if (!isAdmin) throw new Error("只有管理员可重置首次安装凭据");
			if (!agent.tokenId) throw new Error("缺少原始令牌标识，无法重置首次安装凭据");
			if (!recoverReason.trim()) throw new Error("请填写重置首次安装凭据的原因");
			const result = await postJson<Enrollment>(`${agentPath(agent.id)}/recover-initial-enrollment`, {
				expectedTokenId: agent.tokenId,
				reason: recoverReason.trim(),
			});
			setEnrollment(result);
			setRecoverReason("");
			setSelected(null);
			refresh();
		});
	const provisionGuard = (agentId: string) =>
		void run(async () => {
			if (currentUser?.role !== "admin") throw new Error("只有管理员可初始化独立 Guard 身份");
			if (!guardProvisionReason.trim()) throw new Error("请填写 Guard 密钥初始化原因");
			const bytes = new Uint8Array(32);
			globalThis.crypto.getRandomValues(bytes);
			try {
				const guardSecret = btoa(String.fromCharCode(...bytes));
				await postJson(`${agentPath(agentId)}/guard-key-provision`, {
					guardSecret,
					reason: guardProvisionReason.trim(),
				});
				setGuardProvision({ agentId, guardSecret });
			} finally {
				bytes.fill(0);
			}
			setGuardProvisionReason("");
			setSelected(null);
			refresh();
		});
	const issueToken = () =>
		void run(async () => {
			if (!tokenLabel.trim()) throw new Error("请填写接入密钥用途标签");
			if (!isAdmin && !tokenSystemId) throw new Error("普通用户签发接入密钥前须选择已完整分配的业务系统");
			const issued = await postJson<{ token: string; tokenView: AgentToken }>("/api/agents/tokens", {
				label: tokenLabel.trim(),
				defaultSystemId: tokenSystemId || null,
			});
			setIssuedToken(issued.token);
			setTokenLabel("");
			refresh();
		});
	const download = (platform: Platform) =>
		void run(async () => {
			setDownloadingPlatform(platform);
			try {
				const blob = await apiBinary(`/api/agents/v1/downloads/${platform}`);
				downloadBlob(blob, `${platform}.zip`);
			} finally {
				setDownloadingPlatform(null);
			}
		});
	const downloadManual = () =>
		void run(async () => {
			setDownloadingManual(true);
			try {
				const blob = await apiBinary("/api/agents/manual");
				downloadBlob(blob, "灵镜探针使用说明.docx");
			} finally {
				setDownloadingManual(false);
			}
		});
	const collectSbom = (targetScopes: Scope[]) =>
		void run(async () => {
			if (!selected || targetScopes.length === 0) throw new Error("请选择终端和至少一项采集范围");
			const agentId = selected.agent.id;
			const payload = {
				scopes: targetScopes,
				timeoutMs: 120_000,
			};
			const requestId = await manualRequestId(agentId, "sbom", payload);
			const result = await postJson<AgentResult>(`${agentPath(agentId)}/sbom`, { ...payload, requestId });
			rememberManualJob(agentId, result);
			clearManualRequestId(agentId, "sbom");
		});
	const collect = () => collectSbom(scopes);
	const runFullDiskEdrCollect = () => {
		const all = [...ALL_SBOM_SCOPES];
		setScopes(all);
		collectSbom(all);
	};
	const runProbe = () =>
		void run(async () => {
			if (!selected) throw new Error("请先选择终端");
			let params: unknown;
			try {
				params = JSON.parse(probeParams) as unknown;
			} catch {
				throw new Error("核查参数须为合法 JSON 对象");
			}
			if (
				params === null ||
				Array.isArray(params) ||
				typeof params !== "object" ||
				Object.values(params).some(
					(value) =>
						value !== null && typeof value !== "string" && typeof value !== "number" && typeof value !== "boolean",
				)
			)
				throw new Error("核查参数只能包含简单键值");
			const timeoutMs =
				probe === "file_indicator_check" || probe === "config_audit" || probe === "software_inventory_search"
					? 90_000
					: 30_000;
			const agentId = selected.agent.id;
			const payload = {
				probeKey: probe,
				params,
				timeoutMs,
			};
			const requestId = await manualRequestId(agentId, "probe", payload);
			const result = await postJson<AgentResult>(`${agentPath(agentId)}/readonly-probe`, { ...payload, requestId });
			rememberManualJob(agentId, result);
			clearManualRequestId(agentId, "probe");
		});
	const managerUrl =
		draft.managerUrl ||
		(typeof window === "undefined" ? "wss://manager.internal/ws/agent" : `wss://${window.location.host}/ws/agent`);

	return (
		<main aria-label="灵镜探针">
			<Space orientation="vertical" size="large" style={{ width: "100%" }}>
				<div>
					<Typography.Title level={2} style={{ marginBottom: 4 }}>
						灵镜探针
					</Typography.Title>
					<Typography.Text type="secondary">
						管理 Windows、Linux 与银河麒麟灵镜探针（LingJing Agent），支持全盘全路径后台静默采集/核查及异常离线溯源。
					</Typography.Text>
				</div>
				{error && <Alert type="error" showIcon title={error} />}
				<Card
					title="终端清单"
					extra={
						<Space wrap>
							<Button loading={downloadingManual} onClick={downloadManual}>
								下载使用说明 (.docx)
							</Button>
							<Button onClick={refresh}>刷新</Button>
							{canManage && (
								<Button type="primary" onClick={() => setEnrollOpen(true)}>
									预登记终端
								</Button>
							)}
						</Space>
					}
				>
					<Table
						rowKey="id"
						dataSource={agents}
						scroll={{ x: 760 }}
						pagination={{ pageSize: 10 }}
						columns={[
							{
								title: "终端名称",
								dataIndex: "hostname",
								key: "hostname",
								width: 170,
								render: (_: string, agent: CheckAgent) => (
									<Button
										type="link"
										style={{ paddingInline: 0, whiteSpace: "normal", textAlign: "left", height: "auto" }}
										onClick={() => openAgent(agent.id)}
									>
										{agent.displayName || agent.hostname}
									</Button>
								),
							},
							{
								title: "系统架构",
								key: "platform",
								width: 112,
								render: (_: unknown, agent: CheckAgent) =>
									`${osTypeLabel(agent.osType)} / ${agent.osArch === "arm64" ? "ARM64" : "64 位"}`,
							},
							{
								title: "在线状态",
								key: "status",
								width: 120,
								render: (_: unknown, agent: CheckAgent) => (
									<Space orientation="vertical" size={4}>
										<Tag color={agentStatus(agent).color}>{agentStatus(agent).label}</Tag>
										{(agent.pendingJobsCount ?? 0) > 0 && (
											<Tag color="processing">待续传任务 {agent.pendingJobsCount} 项</Tag>
										)}
									</Space>
								),
							},
							{
								title: "离线原因",
								key: "offlineReason",
								render: (_: unknown, agent: CheckAgent) => {
									const info = formatAgentOfflineReason(agent);
									if (info.tone === "normal") {
										return (
											<span className="offline-reason-ok">
												<CheckCircleFilled /> {info.text}
											</span>
										);
									}
									if (info.tone === "danger") {
										return (
											<div className="offline-reason-cell">
												<span className="offline-killer-badge">
													<AlertFilled /> {info.killerApp ? `终止应用：${info.killerApp}` : info.text}
												</span>
												{info.killerApp && info.text !== info.killerApp && (
													<span className="offline-reason-muted">{info.text}</span>
												)}
											</div>
										);
									}
									if (info.tone === "info") {
										return (
											<Tag color="blue" style={{ whiteSpace: "normal", maxWidth: "100%" }}>
												{info.text}
											</Tag>
										);
									}
									return <span className="offline-reason-muted">{info.text}</span>;
								},
							},
							{
								title: "最近心跳",
								key: "heartbeat",
								width: 150,
								render: (_: unknown, agent: CheckAgent) =>
									agent.lastHeartbeatAt ? new Date(agent.lastHeartbeatAt).toLocaleString("zh-CN") : "尚未连接",
							},
							{
								title: "操作",
								key: "actions",
								width: 196,
								render: (_: unknown, agent: CheckAgent) => (
									<Space size={6} wrap>
										<Button size="small" disabled={busy} onClick={() => openAgent(agent.id)}>
											{canManage ? "详情与核查" : "查看详情"}
										</Button>
										{canAckAgentAbnormal(canAckAbnormal, agent) && (
											<Button size="small" danger disabled={busy} onClick={() => ackAbnormal(agent.id)}>
												核销标记
											</Button>
										)}
									</Space>
								),
							},
						]}
					/>
				</Card>

				<Card title="客户端安装包下载" extra={<Typography.Text type="secondary">内网离线安装压缩包</Typography.Text>}>
					<div className="platform-dl-grid">
						{platformCards.map((item) => (
							<PlatformDownloadCard
								key={item.value}
								platform={item.cardType}
								title={item.title}
								subtitle={item.subtitle}
								archLabel={item.archLabel}
								loading={downloadingPlatform === item.value}
								onDownload={() => download(item.value)}
							/>
						))}
					</div>
				</Card>

				{canManage && (
					<Card title="终端接入密钥">
						<Space style={{ marginBottom: 14 }} wrap>
							<Input
								aria-label="接入密钥用途标签"
								placeholder="输入密钥用途说明（如：财务区服务器）"
								style={{ width: 240 }}
								value={tokenLabel}
								onChange={(event) => setTokenLabel(event.target.value)}
							/>
							{systems.length > 0 && (
								<Select
									aria-label="密钥默认绑定系统"
									allowClear={isAdmin}
									style={{ width: 240 }}
									placeholder={isAdmin ? "绑定业务系统（可选）" : "选择绑定业务系统（必填）"}
									value={tokenSystemId || undefined}
									options={systems.map((sys) => ({ value: sys.id, label: `${sys.name} (${sys.code})` }))}
									onChange={(value: string | undefined) => setTokenSystemId(value ?? "")}
								/>
							)}
							<Button type="primary" disabled={busy} onClick={issueToken}>
								创建接入密钥
							</Button>
						</Space>
						<Table
							rowKey="id"
							size="small"
							dataSource={tokens}
							pagination={{ pageSize: 5 }}
							columns={[
								{ title: "用途标签", dataIndex: "label", key: "label" },
								{
									title: "状态",
									key: "revoked",
									render: (_: unknown, token: AgentToken) => (
										<Tag color={token.revoked ? "default" : "success"}>{token.revoked ? "已停用" : "有效"}</Tag>
									),
								},
								{
									title: "操作",
									key: "action",
									render: (_: unknown, token: AgentToken) => (
										<Button
											danger
											size="small"
											disabled={busy || token.revoked}
											onClick={() =>
												void run(async () => {
													await postJson(`/api/agents/tokens/${encodeURIComponent(token.id)}/revoke`, {});
													refresh();
												})
											}
										>
											停用
										</Button>
									),
								},
							]}
						/>
					</Card>
				)}
			</Space>

			<Modal
				title="预登记灵镜探针"
				open={enrollOpen}
				onCancel={() => setEnrollOpen(false)}
				onOk={enroll}
				confirmLoading={busy}
				okText="登记并生成安装参数"
			>
				<Space orientation="vertical" style={{ width: "100%" }}>
					<Input
						aria-label="终端编号"
						placeholder="终端编号（字母或数字，如 host-01）"
						value={draft.agentId}
						onChange={(event) => setDraft({ ...draft, agentId: event.target.value })}
					/>
					<Input
						aria-label="主机名"
						placeholder="主机名"
						value={draft.hostname}
						onChange={(event) => setDraft({ ...draft, hostname: event.target.value })}
					/>
					<Space>
						<Select
							aria-label="操作系统"
							value={draft.osType}
							options={[
								{ value: "linux", label: "Linux" },
								{ value: "kylinos", label: "银河麒麟" },
								{ value: "windows", label: "Windows" },
							]}
							onChange={(osType: AgentOs) => setDraft({ ...draft, osType })}
						/>
						<Select
							aria-label="芯片架构"
							value={draft.osArch}
							options={[
								{ value: "amd64", label: "64 位 (x86_64)" },
								{ value: "arm64", label: "国产 ARM64" },
							]}
							onChange={(osArch: AgentArch) => setDraft({ ...draft, osArch })}
						/>
					</Space>
					<Input
						aria-label="系统版本"
						placeholder="系统版本（如 Windows Server 2022 / 银河麒麟 V10）"
						value={draft.osDistro}
						onChange={(event) => setDraft({ ...draft, osDistro: event.target.value })}
					/>
					<Input
						aria-label="客户端版本"
						placeholder="客户端版本"
						value={draft.agentVersion}
						onChange={(event) => setDraft({ ...draft, agentVersion: event.target.value })}
					/>
					{systems.length > 0 && (
						<Select
							aria-label="关联业务系统"
							allowClear={isAdmin}
							style={{ width: "100%" }}
							placeholder={isAdmin ? "关联业务系统（可选）" : "关联业务系统（普通用户必选）"}
							value={draft.systemId || undefined}
							options={systems.map((sys) => ({ value: sys.id, label: `${sys.name} (${sys.code})` }))}
							onChange={(value: string | undefined) => setDraft({ ...draft, systemId: value ?? "" })}
						/>
					)}
					<Input
						aria-label="用途标签"
						placeholder="用途标签"
						value={draft.label}
						onChange={(event) => setDraft({ ...draft, label: event.target.value })}
					/>
					<Input
						aria-label="管理端连接地址"
						placeholder="wss://内网管理端地址:端口/ws/agent"
						value={draft.managerUrl}
						onChange={(event) => setDraft({ ...draft, managerUrl: event.target.value })}
					/>
					<Typography.Text type="secondary">留空默认使用当前站点地址；如启用了独立终端端口请手动填写。</Typography.Text>
				</Space>
			</Modal>

			<Modal
				title="一次性安装参数与独立 Guard 密钥"
				open={enrollment !== null}
				onCancel={() => setEnrollment(null)}
				footer={<Button onClick={() => setEnrollment(null)}>已安全保存，关闭</Button>}
				width={760}
				destroyOnHidden
			>
				<Alert
					type="warning"
					showIcon
					title="enroll.json 仅供受限 Agent 使用，Guard 密钥必须单独交给管理员并放入 root/SYSTEM 专属文件；两者不可合并。安装完成后立即清除交付临时文件，关闭窗口后无法再次明文查看。"
				/>
				{enrollment &&
					(() => {
						try {
							const text = installationParameters(enrollment, managerUrl);
							const isWin = enrollment.agent.osType === "windows";
							const guardKeyFile = enrollment.guardSecret ? guardSecretFile(enrollment.guardSecret) : null;
							const installHint = isWin
								? '# 以下路径是 Windows 测试终端客体系统路径，不是管理端宿主 C: 盘\nicacls .\\enroll.json /inheritance:r /grant:r "SYSTEM:F" "Administrators:F"\nicacls .\\guard.secret /inheritance:r /grant:r "SYSTEM:F" "Administrators:F"\n.\\install.ps1 -EnrollmentFile .\\enroll.json -GuardSecretFile .\\guard.secret -CaCertificateFile .\\server.crt -CodeSigningCertFile .\\sentinel-codesign.cer -RequireValidSignature\nif ($?) { Remove-Item .\\enroll.json, .\\guard.secret -Force }'
								: "# 在 Linux / 麒麟 root 会话中执行；不可把 Guard 密钥放入 enroll.json\nset -e\nchown root:root ./enroll.json ./guard.secret && chmod 600 ./enroll.json ./guard.secret\nbash ./install.sh --enroll-file ./enroll.json --guard-secret-file ./guard.secret --ca-file ./server.crt && rm -f ./enroll.json ./guard.secret";
							return (
								<Space orientation="vertical" style={{ width: "100%", marginTop: 12 }}>
									<Space wrap>
										<Button
											type="primary"
											icon={<DownloadOutlined />}
											onClick={() =>
												downloadBlob(
													new Blob([text], { type: "application/json;charset=utf-8" }),
													`enroll-${enrollment.agent.id}.json`,
												)
											}
										>
											一键下载 enroll-{enrollment.agent.id}.json
										</Button>
										<Typography.Text type="secondary">
											下载后重命名或直接作为 enroll.json 传入安装脚本（--enroll-file / -EnrollmentFile）
										</Typography.Text>
									</Space>
									{guardKeyFile ? (
										<Space orientation="vertical">
											<Alert
												type="warning"
												title="独立 Guard 密钥仅管理员可领取一次；交付终端后重命名为 guard.secret，不得写入 enroll.json、Agent 进程参数、普通日志或浏览器存储。"
											/>
											<Button
												icon={<DownloadOutlined />}
												onClick={() =>
													downloadBlob(
														new Blob([guardKeyFile], { type: "text/plain;charset=utf-8" }),
														`guard-${enrollment.agent.id}.secret`,
													)
												}
											>
												单独下载 Guard 密钥文件
											</Button>
										</Space>
									) : (
										<Alert
											type="warning"
											title="该终端尚未向当前会话交付 Guard 密钥。请由管理员离线初始化独立密钥后再安装，不得直接以 Agent 密钥代替。"
										/>
									)}
									<Typography.Paragraph copyable={{ text }}>
										<pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{text}</pre>
									</Typography.Paragraph>
									{guardKeyFile && (
										<Alert
											type="info"
											showIcon
											title={isWin ? "Windows 管理员 PowerShell 安装命令" : "Linux / 银河麒麟 root 安装命令"}
											description={<pre style={{ margin: 0, whiteSpace: "pre-wrap", fontSize: 12 }}>{installHint}</pre>}
										/>
									)}
								</Space>
							);
						} catch (reason) {
							return <Alert type="error" title={reason instanceof Error ? reason.message : "无法生成安装参数"} />;
						}
					})()}
			</Modal>

			<Modal
				title="管理员单独置入 Guard 身份密钥"
				open={guardProvision !== null}
				onCancel={() => setGuardProvision(null)}
				footer={<Button onClick={() => setGuardProvision(null)}>已安全交付，关闭</Button>}
				destroyOnHidden
			>
				<Alert
					type="warning"
					title="仅本次显示密钥；通过受保护渠道交给安装管理员，终端侧重命名为 guard.secret。不得放入 Agent enroll.json。"
				/>
				{guardProvision && (
					<Button
						style={{ marginTop: 12 }}
						icon={<DownloadOutlined />}
						onClick={() =>
							downloadBlob(
								new Blob([guardSecretFile(guardProvision.guardSecret)], { type: "text/plain;charset=utf-8" }),
								`guard-${guardProvision.agentId}.secret`,
							)
						}
					>
						下载独立 Guard 密钥
					</Button>
				)}
			</Modal>

			<Modal
				title="一次性接入密钥"
				open={Boolean(issuedToken)}
				onCancel={() => setIssuedToken("")}
				footer={<Button onClick={() => setIssuedToken("")}>关闭并清除</Button>}
				destroyOnHidden
			>
				<Alert type="warning" title="密钥仅展示本次，请及时保存，系统不会再次明文展示。" />
				<Typography.Paragraph copyable={{ text: issuedToken }}>
					<code>{issuedToken}</code>
				</Typography.Paragraph>
			</Modal>

			<Modal
				title={selected ? `终端详情：${selected.agent.hostname}` : "终端详情"}
				open={selected !== null}
				onCancel={() => {
					setSelected(null);
					setOutput("");
				}}
				footer={<Button onClick={() => setSelected(null)}>关闭</Button>}
				width={880}
				centered
				styles={{ body: { maxHeight: "74vh", overflowY: "auto", overflowX: "hidden", paddingRight: 6 } }}
				destroyOnHidden
			>
				{selected &&
					(() => {
						const parsedProbeParams = safeParseProbeJson(probeParams);
						const patchProbeParams = (patch: Record<string, string | number | boolean | undefined>) => {
							const next: Record<string, unknown> = { ...parsedProbeParams };
							for (const [k, v] of Object.entries(patch)) {
								if (v === undefined || v === "") delete next[k];
								else next[k] = v;
							}
							setProbeParams(JSON.stringify(next, null, 2));
						};
						return (
							<div className="agent-detail-stack">
								<Descriptions
									size="small"
									column={2}
									items={[
										{ key: "id", label: "终端编号", children: selected.agent.id },
										{
											key: "platform",
											label: "系统架构",
											children: `${osTypeLabel(selected.agent.osType)} / ${selected.agent.osArch === "arm64" ? "ARM64" : "64 位"}`,
										},
										{ key: "status", label: "在线状态", children: agentStatus(selected.agent).label },
										{
											key: "offlineReason",
											label: "离线原因",
											children: (
												<Space wrap size={8}>
													<span>{formatAgentOfflineReason(selected.agent).text}</span>
													{canAckAgentAbnormal(canAckAbnormal, selected.agent) && (
														<Button size="small" danger disabled={busy} onClick={() => ackAbnormal(selected.agent.id)}>
															确认核销异常标记
														</Button>
													)}
												</Space>
											),
										},
										{ key: "version", label: "客户端版本", children: selected.agent.agentVersion },
										{ key: "ip", label: "内网 IP", children: selected.agent.ipAddrs.join(", ") || "—" },
									]}
								/>
								{currentUser?.role === "admin" &&
									selected.agent.guardProvisioned === false &&
									!selected.agent.online && (
										<Space wrap>
											<Input
												aria-label="Guard 密钥初始化原因"
												placeholder="填写初始化独立 Guard 密钥的原因"
												value={guardProvisionReason}
												onChange={(event) => setGuardProvisionReason(event.target.value)}
											/>
											<Button disabled={busy} onClick={() => provisionGuard(selected.agent.id)}>
												初始化 Guard 密钥
											</Button>
										</Space>
									)}
								{isAdmin && !selected.agent.online && !selected.agent.lastHeartbeatAt && selected.agent.tokenId && (
									<Space wrap>
										<Input
											aria-label="首次安装凭据重置原因"
											placeholder="填写重新签发首装凭据的原因（仅未上线终端可用）"
											style={{ width: 320 }}
											value={recoverReason}
											onChange={(event) => setRecoverReason(event.target.value)}
										/>
										<Button disabled={busy} onClick={() => recoverInitialEnrollment(selected.agent)}>
											恢复首次安装凭据
										</Button>
									</Space>
								)}
								{canManage && (
									<>
										<Divider style={{ margin: "4px 0" }}>实时全盘全维度采集（8 类资产 · EDR 后台静默扫描）</Divider>
										<Checkbox.Group
											className="agent-scope-grid"
											options={scopeOptions}
											value={scopes}
											onChange={(values) => setScopes(values as Scope[])}
										/>
										<Space wrap>
											<Button type="primary" disabled={busy} loading={busy} onClick={runFullDiskEdrCollect}>
												一键全盘静默采集（EDR 全路径）
											</Button>
											<Button
												type="primary"
												ghost
												disabled={busy || scopes.length === 0}
												loading={busy}
												onClick={collect}
											>
												按所选范围采集
											</Button>
											<Button size="small" onClick={() => setScopes([...ALL_SBOM_SCOPES])}>
												全选 8 类
											</Button>
											<Button size="small" onClick={() => setScopes([])}>
												清空
											</Button>
										</Space>

										<Divider style={{ margin: "4px 0" }}>安全只读核查（通用免升级原语）</Divider>
										<div className="agent-probe-panel">
											<Select
												aria-label="只读核查项"
												style={{ width: "100%", maxWidth: 360 }}
												value={probe}
												options={probeOptions}
												onChange={(value: ProbeKey) => {
													setProbe(value);
													setProbeParams(JSON.stringify(defaultParamsForProbe(value), null, 2));
												}}
											/>

											{probe === "software_inventory_search" && (
												<div className="agent-probe-row">
													<Input
														aria-label="检索关键词"
														placeholder="输入任意软件/框架/中间件/OA/KB 补丁号（逗号分隔，如 nginx,geoserver,KB5034441）"
														value={typeof parsedProbeParams.query === "string" ? parsedProbeParams.query : ""}
														onChange={(event) => patchProbeParams({ query: event.target.value })}
													/>
													<Checkbox
														checked={parsedProbeParams.includeKb !== false}
														onChange={(event) => patchProbeParams({ includeKb: event.target.checked })}
													>
														同时核查 Windows 系统补丁 (KB)
													</Checkbox>
												</div>
											)}

											{probe === "service_version" && (
												<Select
													aria-label="选择白名单服务"
													showSearch
													optionFilterProp="label"
													style={{ width: "100%" }}
													placeholder="搜索并选择中间件、数据库、运行时、代理或内核"
													value={typeof parsedProbeParams.service === "string" ? parsedProbeParams.service : null}
													options={SERVICE_VERSION_OPTIONS}
													onChange={(value: string) => setProbeParams(JSON.stringify({ service: value }, null, 2))}
												/>
											)}

											{probe === "config_audit" && (
												<div className="agent-probe-row">
													<Select
														aria-label="审计配置目标"
														showSearch
														optionFilterProp="label"
														placeholder="选择配置目标（如 sshd / nginx / redis / tomcat）"
														value={typeof parsedProbeParams.target === "string" ? parsedProbeParams.target : null}
														options={CONFIG_AUDIT_TARGET_OPTIONS}
														onChange={(value: string) => patchProbeParams({ target: value })}
													/>
													<Select
														aria-label="合规判断模式"
														value={
															typeof parsedProbeParams.expect === "string" ? parsedProbeParams.expect : "must_match"
														}
														options={[
															{ value: "must_match", label: "必须包含匹配项 (must_match)" },
															{ value: "must_not_match", label: "禁止出现风险项 (must_not_match)" },
															{ value: "report_only", label: "仅只读摘录 (report_only)" },
														]}
														onChange={(value: string) => patchProbeParams({ expect: value })}
													/>
													<Input
														aria-label="审计正则表达式"
														placeholder="正则表达式（如 ^\\s*PermitRootLogin\\s+no\\b）"
														value={typeof parsedProbeParams.pattern === "string" ? parsedProbeParams.pattern : ""}
														onChange={(event) => patchProbeParams({ pattern: event.target.value })}
													/>
												</div>
											)}

											{probe === "file_indicator_check" && (
												<div className="agent-probe-row">
													<Select
														aria-label="扫描范围"
														value={typeof parsedProbeParams.root === "string" ? parsedProbeParams.root : "full_disk"}
														options={FILE_INDICATOR_ROOT_OPTIONS}
														onChange={(value: string) => patchProbeParams({ root: value })}
													/>
													<Input
														aria-label="文件名通配符"
														placeholder="文件名通配符（如 *log4j*.jar / *ecology*.jsp）"
														value={typeof parsedProbeParams.filename === "string" ? parsedProbeParams.filename : ""}
														onChange={(event) => patchProbeParams({ filename: event.target.value })}
													/>
													<Input
														aria-label="可选内容特征正则"
														placeholder="可选：文件内容只读正则（1–128 字符）"
														value={
															typeof parsedProbeParams.contentPattern === "string"
																? parsedProbeParams.contentPattern
																: ""
														}
														onChange={(event) => patchProbeParams({ contentPattern: event.target.value })}
													/>
												</div>
											)}

											{probe === "port_listen_check" && (
												<div className="agent-probe-row">
													<Input
														aria-label="监听端口号"
														placeholder="可选：端口号 1–65535；留空列出全部监听端口"
														value={parsedProbeParams.port !== undefined ? String(parsedProbeParams.port) : ""}
														onChange={(event) => {
															const raw = event.target.value.trim();
															if (!raw) {
																patchProbeParams({ port: undefined });
																return;
															}
															if (/^\d+$/.test(raw)) {
																const port = Number(raw);
																if (port >= 1 && port <= 65535) patchProbeParams({ port });
															}
														}}
													/>
													<Checkbox
														checked={Boolean(parsedProbeParams.publicOnly)}
														onChange={(event) =>
															patchProbeParams({ publicOnly: event.target.checked ? true : undefined })
														}
													>
														仅检查对外暴露端口（排除 127.0.0.1 / ::1）
													</Checkbox>
												</div>
											)}

											{probe === "process_cmdlines" && (
												<Input
													aria-label="进程过滤关键词"
													placeholder="可选：过滤进程或危险启动参数（如 log4j|formatMsgNoLookups|jdwp）"
													value={typeof parsedProbeParams.filter === "string" ? parsedProbeParams.filter : ""}
													onChange={(event) => patchProbeParams({ filter: event.target.value })}
												/>
											)}

											{probe === "config_grep" && (
												<div className="agent-probe-row">
													<Select
														aria-label="配置别名"
														value={
															typeof parsedProbeParams.config === "string" ? parsedProbeParams.config : "os-release"
														}
														options={CONFIG_GREP_OPTIONS}
														onChange={(value: string) => patchProbeParams({ config: value })}
													/>
													<Input
														aria-label="匹配词"
														placeholder="只读匹配词或正则"
														value={typeof parsedProbeParams.pattern === "string" ? parsedProbeParams.pattern : ""}
														onChange={(event) => patchProbeParams({ pattern: event.target.value })}
													/>
												</div>
											)}

											<Input.TextArea
												aria-label="核查参数"
												value={probeParams}
												rows={3}
												style={{ width: "100%", fontFamily: "ui-monospace, Consolas, monospace", fontSize: 12 }}
												onChange={(event) => setProbeParams(event.target.value)}
											/>
											<Typography.Text type="secondary" style={{ fontSize: 12 }}>
												客户端在 Windows（全物理盘符与 NTFS 挂载卷）、Linux
												与银河麒麟后台静默全盘遍历（不弹终端黑框、不依赖预设目录），硬性屏蔽私钥/口令文件，绝不修改目标主机。终端离线时只会持久排队，不能把提交成功当作扫描完成；请用任务编号刷新状态并下载证据。
											</Typography.Text>
											<div>
												<Button type="primary" disabled={busy} loading={busy} onClick={runProbe}>
													执行只读核查
												</Button>
											</div>
										</div>
										<Space wrap>
											<Input
												aria-label="手动核查任务编号"
												placeholder="填写任务编号，重启或断线后可查询"
												value={manualReqId}
												onChange={(event) => setManualReqId(event.target.value)}
												style={{ width: 330 }}
											/>
											<Select
												aria-label="最近手动核查任务"
												placeholder="选择最近任务"
												style={{ width: 280 }}
												options={manualJobs.map((job) => ({ value: job.id, label: `${job.id} · ${job.status}` }))}
												onChange={(value) => {
													setManualReqId(value);
													setManualEvidenceAvailable(false);
												}}
											/>
											<Button disabled={busy || !manualReqId} onClick={refreshManualJob}>
												刷新任务状态
											</Button>
											<Button disabled={busy || !manualEvidenceAvailable} onClick={downloadManualEvidence}>
												下载原始核查证据
											</Button>
										</Space>
										{output && <pre className="agent-probe-output">{output}</pre>}
									</>
								)}
							</div>
						);
					})()}
			</Modal>
		</main>
	);
}
