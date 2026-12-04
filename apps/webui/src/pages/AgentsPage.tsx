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
import { apiBinary, apiJson, apiPages, postJson } from "../lib/api.js";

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
	protectionState: "protected" | "exit_authorized" | "abnormal_offline" | "maintenance";
	online: boolean;
	stale: boolean;
	lastHeartbeatAt: number;
	createdAt: number;
}

interface AgentToken {
	id: string;
	label: string;
	revoked: boolean;
	createdAt: number;
	lastUsedAt: number | null;
}
interface Enrollment {
	agent: CheckAgent;
	token: string;
	deviceSecret: string;
	certPin: string | null;
}
interface AgentDetail {
	agent: CheckAgent;
	authorizations: unknown[];
	audits: unknown[];
}
interface AgentResult {
	ok: boolean;
	data?: { type: "Buffer"; data: number[] } | string;
	error?: string;
}
type Platform = "linux-amd64" | "linux-arm64" | "windows-amd64";
type Scope = "os_pkg" | "java_jar" | "python_pip" | "node_npm" | "ports_procs";
type ProbeKey = "process_cmdlines" | "service_version" | "config_grep" | "port_listen_check";
type EnrollmentDraft = {
	agentId: string;
	hostname: string;
	osType: AgentOs;
	osDistro: string;
	osArch: AgentArch;
	agentVersion: string;
	label: string;
	managerUrl: string;
};

const platformOptions: Array<{ value: Platform; label: string }> = [
	{ value: "linux-amd64", label: "Linux / 麒麟 x86_64" },
	{ value: "linux-arm64", label: "Linux / 麒麟 arm64" },
	{ value: "windows-amd64", label: "Windows amd64" },
];
const scopeOptions: Array<{ value: Scope; label: string }> = [
	{ value: "os_pkg", label: "系统包" },
	{ value: "java_jar", label: "JAR" },
	{ value: "python_pip", label: "Python" },
	{ value: "node_npm", label: "Node" },
	{ value: "ports_procs", label: "监听端口与进程" },
];
const probeOptions: Array<{ value: ProbeKey; label: string }> = [
	{ value: "process_cmdlines", label: "进程命令行" },
	{ value: "service_version", label: "服务版本" },
	{ value: "config_grep", label: "只读配置匹配" },
	{ value: "port_listen_check", label: "监听端口核查" },
];
const initialDraft: EnrollmentDraft = {
	agentId: "",
	hostname: "",
	osType: "linux",
	osDistro: "",
	osArch: "amd64",
	agentVersion: "1.0.0",
	label: "",
	managerUrl: "",
};
const agentIdPattern = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$/;

function agentPath(agentId: string): string {
	if (!agentIdPattern.test(agentId)) throw new Error("终端 ID 格式无效");
	return `/api/agents/${agentId}`;
}

function validatedGatewayUrl(managerUrl: string): string {
	let url: URL;
	try {
		url = new URL(managerUrl);
	} catch {
		throw new Error("网关地址必须是内网 wss://主机[:端口]/ws/agent");
	}
	if (url.protocol !== "wss:" || url.pathname !== "/ws/agent" || url.username || url.password || url.search || url.hash)
		throw new Error("网关地址必须是内网 wss://主机[:端口]/ws/agent");
	return url.toString();
}

export function agentStatus(agent: CheckAgent): { label: string; color: string } {
	if (agent.protectionState === "abnormal_offline") return { label: "异常失联", color: "red" };
	if (agent.stale) return { label: "心跳超时", color: "orange" };
	if (!agent.online) return { label: "离线", color: "default" };
	if (agent.protectionState === "exit_authorized") return { label: "已授权退出", color: "blue" };
	if (agent.protectionState === "maintenance") return { label: "维护中", color: "gold" };
	return { label: "在线受控", color: "green" };
}

/** The administrator receives this secret once. Do not persist it in browser storage or a server log. */
export function installationParameters(enrollment: Enrollment, managerUrl: string): string {
	if (!enrollment.certPin || !/^[0-9a-fA-F]{64}$/.test(enrollment.certPin))
		throw new Error("管理端未启用 TLS，无法生成可校验的检查端安装参数");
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

function resultText(result: AgentResult): string {
	if (!result.ok) return result.error ?? "检查失败";
	if (typeof result.data === "string") return result.data;
	if (result.data?.type === "Buffer" && Array.isArray(result.data.data)) {
		return new TextDecoder().decode(new Uint8Array(result.data.data));
	}
	return "检查端已响应，但没有可显示的内容";
}

function saveBlob(blob: Blob, filename: string): void {
	const url = URL.createObjectURL(blob);
	const anchor = document.createElement("a");
	anchor.href = url;
	anchor.download = filename;
	anchor.click();
	window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
}

export function AgentsPage({ initialAgents = [] }: { initialAgents?: CheckAgent[] }) {
	const [agents, setAgents] = useState(initialAgents);
	const [tokens, setTokens] = useState<AgentToken[]>([]);
	const [selected, setSelected] = useState<AgentDetail | null>(null);
	const [draft, setDraft] = useState(initialDraft);
	const [enrollOpen, setEnrollOpen] = useState(false);
	const [enrollment, setEnrollment] = useState<Enrollment | null>(null);
	const [issuedToken, setIssuedToken] = useState("");
	const [tokenLabel, setTokenLabel] = useState("");
	const [scopes, setScopes] = useState<Scope[]>(["os_pkg", "java_jar", "python_pip", "node_npm", "ports_procs"]);
	const [probe, setProbe] = useState<ProbeKey>("port_listen_check");
	const [probeParams, setProbeParams] = useState("{}");
	const [output, setOutput] = useState("");
	const [error, setError] = useState("");
	const [busy, setBusy] = useState(false);
	const [revision, setRevision] = useState(0);

	useEffect(() => {
		void revision;
		let active = true;
		void Promise.all([
			apiPages<CheckAgent>("/api/agents", "agents"),
			apiPages<AgentToken>("/api/agents/tokens", "tokens"),
		]).then(
			([agentRows, tokenRows]) => {
				if (active) {
					setAgents(agentRows);
					setTokens(tokenRows);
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
	}, [revision]);

	const refresh = () => setRevision((value) => value + 1);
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
				throw new Error("请填写合法终端 ID、主机名、系统发行版和用途标签");
			const result = await postJson<Enrollment>("/api/agents/enroll", {
				agentId: draft.agentId,
				hostname: draft.hostname.trim(),
				osType: draft.osType,
				osDistro: draft.osDistro.trim(),
				osArch: draft.osArch,
				agentVersion: draft.agentVersion.trim(),
				label: draft.label.trim(),
			});
			setEnrollment(result);
			setEnrollOpen(false);
			refresh();
		});
	const issueToken = () =>
		void run(async () => {
			if (!tokenLabel.trim()) throw new Error("请填写 Token 用途标签");
			const issued = await postJson<{ token: string; tokenView: AgentToken }>("/api/agents/tokens", {
				label: tokenLabel.trim(),
				defaultSystemId: null,
			});
			setIssuedToken(issued.token);
			setTokenLabel("");
			refresh();
		});
	const download = (platform: Platform) =>
		void run(async () => {
			const blob = await apiBinary(`/api/agents/v1/downloads/${platform}`);
			saveBlob(blob, `${platform}.zip`);
		});
	const collect = () =>
		void run(async () => {
			if (!selected || scopes.length === 0) throw new Error("请选择终端和至少一个采集范围");
			const result = await postJson<AgentResult>(`${agentPath(selected.agent.id)}/sbom`, { scopes, timeoutMs: 30_000 });
			setOutput(resultText(result).slice(0, 100_000));
		});
	const runProbe = () =>
		void run(async () => {
			if (!selected) throw new Error("请先选择终端");
			let params: unknown;
			try {
				params = JSON.parse(probeParams) as unknown;
			} catch {
				throw new Error("探针参数必须是 JSON 对象");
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
				throw new Error("探针参数只能是基本值组成的 JSON 对象");
			const result = await postJson<AgentResult>(`${agentPath(selected.agent.id)}/readonly-probe`, {
				probeKey: probe,
				params,
				timeoutMs: 30_000,
			});
			setOutput(resultText(result).slice(0, 100_000));
		});
	const managerUrl =
		draft.managerUrl ||
		(typeof window === "undefined" ? "wss://manager.internal/ws/agent" : `wss://${window.location.host}/ws/agent`);

	return (
		<main aria-label="检查终端">
			<Space direction="vertical" size="large" style={{ width: "100%" }}>
				<Typography.Title level={2}>检查终端</Typography.Title>
				<Typography.Text type="secondary">
					Windows / Linux / 麒麟 OS 在线受控检查端；仅下发固定只读采集和探针。
				</Typography.Text>
				{error && <Alert type="error" showIcon message={error} />}
				<Card
					title="终端清单"
					extra={
						<Space>
							<Button onClick={refresh}>刷新</Button>
							<Button type="primary" onClick={() => setEnrollOpen(true)}>
								预登记终端
							</Button>
						</Space>
					}
				>
					<Table
						rowKey="id"
						dataSource={agents}
						pagination={{ pageSize: 10 }}
						columns={[
							{
								title: "终端",
								dataIndex: "hostname",
								key: "hostname",
								render: (_: string, agent: CheckAgent) => (
									<Button type="link" onClick={() => openAgent(agent.id)}>
										{agent.displayName || agent.hostname}
									</Button>
								),
							},
							{
								title: "平台",
								key: "platform",
								render: (_: unknown, agent: CheckAgent) => `${agent.osType} / ${agent.osArch}`,
							},
							{
								title: "状态",
								key: "status",
								render: (_: unknown, agent: CheckAgent) => (
									<Tag color={agentStatus(agent).color}>{agentStatus(agent).label}</Tag>
								),
							},
							{
								title: "看门狗",
								key: "guard",
								render: (_: unknown, agent: CheckAgent) => (agent.guardEnabled ? "已启用" : "未启用"),
							},
							{
								title: "最近心跳",
								key: "heartbeat",
								render: (_: unknown, agent: CheckAgent) =>
									agent.lastHeartbeatAt ? new Date(agent.lastHeartbeatAt).toLocaleString() : "尚未连接",
							},
							{
								title: "操作",
								key: "actions",
								render: (_: unknown, agent: CheckAgent) => (
									<Button disabled={busy} onClick={() => openAgent(agent.id)}>
										触发采集 / 只读检查
									</Button>
								),
							},
						]}
					/>
				</Card>
				<Card title="安装包（内网下载）">
					<Space wrap>
						{platformOptions.map((item) => (
							<Button key={item.value} disabled={busy} onClick={() => download(item.value)}>
								下载 {item.label}
							</Button>
						))}
					</Space>
				</Card>
				<Card title="登记 Token">
					<Space>
						<Input
							aria-label="Token 用途标签"
							placeholder="用途标签"
							value={tokenLabel}
							onChange={(event) => setTokenLabel(event.target.value)}
						/>
						<Button disabled={busy} onClick={issueToken}>
							创建 Token
						</Button>
					</Space>
					<Table
						rowKey="id"
						size="small"
						dataSource={tokens}
						pagination={{ pageSize: 5 }}
						columns={[
							{ title: "标签", dataIndex: "label", key: "label" },
							{
								title: "状态",
								key: "revoked",
								render: (_: unknown, token: AgentToken) => (token.revoked ? "已吊销" : "有效"),
							},
							{
								title: "操作",
								key: "action",
								render: (_: unknown, token: AgentToken) => (
									<Button
										danger
										disabled={busy || token.revoked}
										onClick={() =>
											void run(async () => {
												await postJson(`/api/agents/tokens/${encodeURIComponent(token.id)}/revoke`, {});
												refresh();
											})
										}
									>
										吊销
									</Button>
								),
							},
						]}
					/>
				</Card>
			</Space>
			<Modal
				title="预登记检查终端"
				open={enrollOpen}
				onCancel={() => setEnrollOpen(false)}
				onOk={enroll}
				confirmLoading={busy}
				okText="登记并生成一次性凭据"
			>
				<Space direction="vertical" style={{ width: "100%" }}>
					<Input
						aria-label="终端 ID"
						placeholder="终端 ID"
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
								{ value: "kylinos", label: "麒麟 OS" },
								{ value: "windows", label: "Windows" },
							]}
							onChange={(osType: AgentOs) => setDraft({ ...draft, osType })}
						/>
						<Select
							aria-label="架构"
							value={draft.osArch}
							options={[
								{ value: "amd64", label: "amd64" },
								{ value: "arm64", label: "arm64" },
							]}
							onChange={(osArch: AgentArch) => setDraft({ ...draft, osArch })}
						/>
					</Space>
					<Input
						aria-label="发行版"
						placeholder="发行版 / Windows 版本"
						value={draft.osDistro}
						onChange={(event) => setDraft({ ...draft, osDistro: event.target.value })}
					/>
					<Input
						aria-label="检查端版本"
						placeholder="检查端版本"
						value={draft.agentVersion}
						onChange={(event) => setDraft({ ...draft, agentVersion: event.target.value })}
					/>
					<Input
						aria-label="用途标签"
						placeholder="用途标签"
						value={draft.label}
						onChange={(event) => setDraft({ ...draft, label: event.target.value })}
					/>
					<Input
						aria-label="WSS 网关地址"
						placeholder="wss://内网主机:端口/ws/agent"
						value={draft.managerUrl}
						onChange={(event) => setDraft({ ...draft, managerUrl: event.target.value })}
					/>
					<Typography.Text type="secondary">
						留空使用当前站点 WSS。若配置独立网关端口，请手动填写其地址。
					</Typography.Text>
				</Space>
			</Modal>
			<Modal
				title="一次性安装参数"
				open={enrollment !== null}
				onCancel={() => setEnrollment(null)}
				footer={<Button onClick={() => setEnrollment(null)}>已安全保存，关闭</Button>}
				width={760}
				destroyOnHidden
			>
				<Alert
					type="warning"
					showIcon
					message="含 Token 与设备密钥，只显示本次；请通过受控渠道输入 sentinel-agent --enroll-stdin，关闭后无法找回。终端必须先信任管理端证书或内网 CA，certPin 不能替代 X.509 信任链。"
				/>
				{enrollment &&
					(() => {
						try {
							return (
								<Typography.Paragraph copyable={{ text: installationParameters(enrollment, managerUrl) }}>
									<pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
										{installationParameters(enrollment, managerUrl)}
									</pre>
								</Typography.Paragraph>
							);
						} catch (reason) {
							return <Alert type="error" message={reason instanceof Error ? reason.message : "无法生成安装参数"} />;
						}
					})()}
			</Modal>
			<Modal
				title="一次性 Token"
				open={Boolean(issuedToken)}
				onCancel={() => setIssuedToken("")}
				footer={<Button onClick={() => setIssuedToken("")}>关闭并清除</Button>}
				destroyOnHidden
			>
				<Alert type="warning" message="Token 仅显示一次，不会保存到浏览器存储。" />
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
				width={850}
				destroyOnHidden
			>
				{selected && (
					<Space direction="vertical" style={{ width: "100%" }}>
						<Descriptions
							size="small"
							column={2}
							items={[
								{ key: "id", label: "终端 ID", children: selected.agent.id },
								{ key: "platform", label: "平台", children: `${selected.agent.osType} / ${selected.agent.osArch}` },
								{ key: "status", label: "状态", children: agentStatus(selected.agent).label },
								{ key: "version", label: "版本", children: selected.agent.agentVersion },
								{ key: "ip", label: "IP", children: selected.agent.ipAddrs.join(", ") || "—" },
							]}
						/>
						<Divider>实时 SBOM</Divider>
						<Checkbox.Group options={scopeOptions} value={scopes} onChange={(values) => setScopes(values as Scope[])} />
						<Button disabled={busy || !selected.agent.online || scopes.length === 0} onClick={collect}>
							触发采集
						</Button>
						<Divider>只读探针</Divider>
						<Select
							aria-label="只读探针"
							style={{ width: 240 }}
							value={probe}
							options={probeOptions}
							onChange={(value: ProbeKey) => setProbe(value)}
						/>
						<Input.TextArea
							aria-label="探针参数 JSON"
							value={probeParams}
							rows={3}
							onChange={(event) => setProbeParams(event.target.value)}
						/>
						<Typography.Text type="secondary">
							仅允许协议白名单探针。参数为 JSON 对象，不支持任意命令执行。
						</Typography.Text>
						<Button disabled={busy || !selected.agent.online} onClick={runProbe}>
							执行只读核查
						</Button>
						{output && <pre style={{ whiteSpace: "pre-wrap", maxHeight: 350, overflow: "auto" }}>{output}</pre>}
					</Space>
				)}
			</Modal>
		</main>
	);
}
