import {
	Alert,
	Button,
	Card,
	Col,
	Form,
	Input,
	InputNumber,
	Modal,
	Row,
	Select,
	Space,
	Switch,
	Table,
	Tabs,
	Tag,
	Typography,
} from "antd";
import { useCallback, useEffect, useState } from "react";
import { apiJson, postJson } from "../lib/api.js";

type Role = "extractor" | "matcher" | "triage" | "reporter";
type ImChannel = "feishu" | "dingtalk" | "wecom";

interface ModelView {
	id: string;
	name: string;
	baseUrl: string;
	modelId: string;
	timeoutMs?: number;
	hasApiKey: boolean;
	hasCustomCa: boolean;
}

interface ModelDraft extends ModelView {
	apiKey?: string;
	caCertPem?: string;
}

interface ModelLibrary {
	version: 1;
	models: ModelView[];
	roles: Record<Role, string | null>;
}

interface WebhookTarget {
	id: string;
	channel: ImChannel;
	enabled: boolean;
	webhook: string;
	secret?: string;
	keyword?: string;
	apiBaseUrl?: string;
	caCertPem?: string;
}

interface AppTarget {
	id: string;
	channel: ImChannel;
	enabled: boolean;
	apiBaseUrl: string;
	caCertPem?: string;
	appId?: string;
	appSecret?: string;
	corpId?: string;
	corpSecret?: string;
	agentId?: number;
	alertRecipientId?: string;
}

interface ImConfig {
	webhooks: WebhookTarget[];
	apps: AppTarget[];
}

const roleLabels: Record<Role, string> = {
	extractor: "通知拆解",
	matcher: "影响匹配",
	triage: "结果甄别",
	reporter: "报告生成",
};
const roles: Role[] = ["extractor", "matcher", "triage", "reporter"];
const channelOptions = [
	{ value: "feishu", label: "飞书" },
	{ value: "dingtalk", label: "钉钉" },
	{ value: "wecom", label: "企业微信" },
];

function newId(prefix: string): string {
	return `${prefix}_${crypto.randomUUID().replaceAll("-", "").slice(0, 16)}`;
}

function modelPayload(model: ModelDraft) {
	return {
		id: model.id,
		name: model.name.trim(),
		baseUrl: model.baseUrl.trim(),
		modelId: model.modelId.trim(),
		...(model.timeoutMs ? { timeoutMs: model.timeoutMs } : {}),
		...(model.apiKey?.trim() ? { apiKey: model.apiKey.trim() } : {}),
		...(model.caCertPem?.trim() ? { caCertPem: model.caCertPem.trim() } : {}),
	};
}

export function SettingsPage() {
	const [activeTab, setActiveTab] = useState("model");
	const [models, setModels] = useState<ModelDraft[]>([]);
	const [modelRoles, setModelRoles] = useState<Record<Role, string | null>>({
		extractor: null,
		matcher: null,
		triage: null,
		reporter: null,
	});
	const [im, setIm] = useState<ImConfig>({ webhooks: [], apps: [] });
	const [editingModel, setEditingModel] = useState<string | null>(null);
	const [modelOpen, setModelOpen] = useState(false);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [notice, setNotice] = useState("");
	const [modelForm] = Form.useForm<ModelDraft>();

	const refresh = useCallback(async () => {
		setBusy(true);
		try {
			const [library, imConfig] = await Promise.all([
				apiJson<ModelLibrary>("/api/models"),
				apiJson<ImConfig>("/api/settings/im"),
			]);
			setModels(library.models);
			setModelRoles(library.roles);
			setIm(imConfig);
			setError("");
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "设置加载失败");
		} finally {
			setBusy(false);
		}
	}, []);

	useEffect(() => {
		void refresh();
	}, [refresh]);

	function openModel(model?: ModelDraft) {
		setEditingModel(model?.id ?? null);
		modelForm.resetFields();
		modelForm.setFieldsValue(
			model
				? { ...model, apiKey: model.apiKey ?? "", caCertPem: model.caCertPem ?? "" }
				: {
						id: newId("model"),
						name: "",
						baseUrl: "",
						modelId: "",
						apiKey: "",
						caCertPem: "",
						hasApiKey: false,
						hasCustomCa: false,
					},
		);
		setModelOpen(true);
	}

	async function stageModel() {
		const values = await modelForm.validateFields();
		if (!/^[A-Za-z0-9_-]{1,80}$/.test(values.id)) {
			setError("模型 ID 仅可包含字母、数字、下划线与连字符");
			return;
		}
		if (models.some((model) => model.id === values.id && model.id !== editingModel)) {
			setError("模型 ID 已存在");
			return;
		}
		const prior = models.find((model) => model.id === editingModel);
		const value: ModelDraft = {
			...values,
			hasApiKey: !!values.apiKey || !!prior?.hasApiKey,
			hasCustomCa: !!values.caCertPem || !!prior?.hasCustomCa,
		};
		setModels((current) =>
			editingModel ? current.map((model) => (model.id === editingModel ? value : model)) : [...current, value],
		);
		setModelOpen(false);
		setError("");
		setNotice("模型已暂存；请点击「保存模型与角色配置」写入服务端");
	}

	async function saveModels() {
		const missing = models.find(
			(model) => (model.hasApiKey && !model.apiKey?.trim()) || (model.hasCustomCa && !model.caCertPem?.trim()),
		);
		if (missing) {
			setError(
				`模型「${missing.name}」的 API Key 或自签 CA 已被服务端脱敏；完整覆盖保存前必须重新输入已有密钥与证书，避免静默清除。`,
			);
			return;
		}
		setBusy(true);
		try {
			const library = await postJson<ModelLibrary>(
				"/api/models",
				{
					version: 1,
					models: models.map(modelPayload),
					roles: modelRoles,
				},
				"PUT",
			);
			setModels(library.models);
			setModelRoles(library.roles);
			setNotice("模型与四大业务角色配置已保存");
			setError("");
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "模型配置保存失败");
		} finally {
			setBusy(false);
		}
	}

	function updateWebhook(index: number, patch: Partial<WebhookTarget>) {
		setIm((current) => ({
			...current,
			webhooks: current.webhooks.map((value, position) => (position === index ? { ...value, ...patch } : value)),
		}));
	}

	function updateApp(index: number, patch: Partial<AppTarget>) {
		setIm((current) => ({
			...current,
			apps: current.apps.map((value, position) => (position === index ? { ...value, ...patch } : value)),
		}));
	}

	async function saveIm() {
		setBusy(true);
		try {
			await postJson<{ ok: boolean }>("/api/settings/im", im, "PUT");
			setNotice("双通道 IM 配置已保存；未接通内网网关时派单会进入待处理队列");
			setError("");
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "IM 配置保存失败");
		} finally {
			setBusy(false);
		}
	}

	const modelTab = (
		<Space orientation="vertical" size="large" style={{ width: "100%" }}>
			<Alert
				type="info"
				showIcon
				message="内网私有模型接入"
				description="支持 vLLM、Ollama、MindIE 的 OpenAI 兼容端点。baseUrl 应指向可从管理端访问的内网地址；自签 HTTPS 请配置 PEM CA。所有请求均由管理端直连，不使用公网模型。"
			/>
			<Alert
				type="warning"
				showIcon
				message="密钥脱敏与完整覆盖"
				description="模型配置读取时不回传 API Key 和 CA 证书。若修改并保存现有配置，必须重新输入所有已配置模型的密钥与 CA，否则界面拒绝覆盖，避免意外清除。"
			/>
			<Card
				title="模型库"
				extra={
					<Button type="primary" onClick={() => openModel()}>
						添加内网模型
					</Button>
				}
			>
				<Table
					rowKey="id"
					size="small"
					dataSource={models}
					pagination={false}
					columns={[
						{ title: "名称", dataIndex: "name" },
						{ title: "端点", dataIndex: "baseUrl", ellipsis: true },
						{ title: "模型标识", dataIndex: "modelId", ellipsis: true },
						{
							title: "保护",
							key: "security",
							render: (_value: unknown, model: ModelDraft) => (
								<Space>
									{model.hasApiKey && <Tag>API Key</Tag>}
									{model.hasCustomCa && <Tag>自签 CA</Tag>}
								</Space>
							),
						},
						{
							title: "操作",
							key: "actions",
							render: (_value: unknown, model: ModelDraft) => (
								<Space>
									<Button type="link" onClick={() => openModel(model)}>
										编辑
									</Button>
									<Button
										danger
										type="link"
										onClick={() => {
											setModels((current) => current.filter((item) => item.id !== model.id));
											setModelRoles(
												(current) =>
													Object.fromEntries(
														roles.map((role) => [role, current[role] === model.id ? null : current[role]]),
													) as Record<Role, string | null>,
											);
										}}
									>
										移除
									</Button>
								</Space>
							),
						},
					]}
				/>
			</Card>
			<Card title="四类业务模型路由">
				<Row gutter={[16, 16]}>
					{roles.map((role) => (
						<Col xs={24} md={12} key={role}>
							<Typography.Text strong>{roleLabels[role]}</Typography.Text>
							<Select
								allowClear
								placeholder="未分配（该业务不调用模型）"
								style={{ width: "100%", marginTop: 8 }}
								value={modelRoles[role] ?? undefined}
								onChange={(id: string | undefined) => setModelRoles((current) => ({ ...current, [role]: id ?? null }))}
								options={models.map((model) => ({ value: model.id, label: model.name }))}
							/>
						</Col>
					))}
				</Row>
				<Button type="primary" style={{ marginTop: 18 }} loading={busy} onClick={() => void saveModels()}>
					保存模型与角色配置
				</Button>
			</Card>
		</Space>
	);

	const imTab = (
		<Space orientation="vertical" size="large" style={{ width: "100%" }}>
			<Alert
				type="info"
				showIcon
				message="群机器人 @ 责任人 + 企业应用 1v1"
				description="群机器人通过责任人 IM 标识定向提醒；企业应用向责任人发送私信卡片。apiBaseUrl 可配置内网私有化网关，并支持内网自签 CA。失败派单排队，不阻断排查。"
			/>
			<Card
				title="群机器人"
				extra={
					<Button
						onClick={() =>
							setIm((current) => ({
								...current,
								webhooks: [
									...current.webhooks,
									{ id: newId("webhook"), channel: "feishu", enabled: false, webhook: "" },
								],
							}))
						}
					>
						添加机器人
					</Button>
				}
			>
				{im.webhooks.length === 0 && <Typography.Text type="secondary">尚未配置群机器人</Typography.Text>}
				{im.webhooks.map((target, index) => (
					<Card
						key={target.id}
						size="small"
						style={{ marginBottom: 12 }}
						title={
							<Space>
								<span>{target.id}</span>
								<Switch
									checked={target.enabled}
									onChange={(enabled) => updateWebhook(index, { enabled })}
									checkedChildren="启用"
									unCheckedChildren="停用"
								/>
							</Space>
						}
						extra={
							<Button
								danger
								type="link"
								onClick={() =>
									setIm((current) => ({
										...current,
										webhooks: current.webhooks.filter((value) => value.id !== target.id),
									}))
								}
							>
								移除
							</Button>
						}
					>
						<Row gutter={[12, 12]}>
							<Col xs={24} md={8}>
								<Typography.Text>渠道</Typography.Text>
								<Select
									style={{ width: "100%" }}
									value={target.channel}
									options={channelOptions}
									onChange={(channel: ImChannel) => updateWebhook(index, { channel })}
								/>
							</Col>
							<Col xs={24} md={16}>
								<Typography.Text>Webhook 地址</Typography.Text>
								<Input
									value={target.webhook}
									onChange={(event) => updateWebhook(index, { webhook: event.target.value })}
									placeholder="内网群机器人 Webhook"
								/>
							</Col>
							<Col xs={24} md={12}>
								<Typography.Text>内网 apiBaseUrl（可选）</Typography.Text>
								<Input
									value={target.apiBaseUrl}
									onChange={(event) => updateWebhook(index, { apiBaseUrl: event.target.value })}
									placeholder="私有化 API 根地址"
								/>
							</Col>
							<Col xs={24} md={12}>
								<Typography.Text>签名密钥 / 安全关键词（可选）</Typography.Text>
								<Input.Password
									value={target.secret}
									onChange={(event) => updateWebhook(index, { secret: event.target.value })}
									placeholder="机器人签名密钥"
								/>
								<Input
									value={target.keyword}
									onChange={(event) => updateWebhook(index, { keyword: event.target.value })}
									placeholder="安全关键词"
									style={{ marginTop: 8 }}
								/>
							</Col>
							<Col span={24}>
								<Typography.Text>内网自签 CA（PEM，可选）</Typography.Text>
								<Input.TextArea
									rows={3}
									value={target.caCertPem}
									onChange={(event) => updateWebhook(index, { caCertPem: event.target.value })}
								/>
							</Col>
						</Row>
					</Card>
				))}
			</Card>
			<Card
				title="企业自建应用 1v1 私信"
				extra={
					<Button
						onClick={() =>
							setIm((current) => ({
								...current,
								apps: [...current.apps, { id: newId("app"), channel: "feishu", enabled: false, apiBaseUrl: "" }],
							}))
						}
					>
						添加企业应用
					</Button>
				}
			>
				{im.apps.length === 0 && <Typography.Text type="secondary">尚未配置企业应用</Typography.Text>}
				{im.apps.map((target, index) => (
					<Card
						key={target.id}
						size="small"
						style={{ marginBottom: 12 }}
						title={
							<Space>
								<span>{target.id}</span>
								<Switch
									checked={target.enabled}
									onChange={(enabled) => updateApp(index, { enabled })}
									checkedChildren="启用"
									unCheckedChildren="停用"
								/>
							</Space>
						}
						extra={
							<Button
								danger
								type="link"
								onClick={() =>
									setIm((current) => ({ ...current, apps: current.apps.filter((value) => value.id !== target.id) }))
								}
							>
								移除
							</Button>
						}
					>
						<Row gutter={[12, 12]}>
							<Col xs={24} md={8}>
								<Typography.Text>渠道</Typography.Text>
								<Select
									style={{ width: "100%" }}
									value={target.channel}
									options={channelOptions}
									onChange={(channel: ImChannel) => updateApp(index, { channel })}
								/>
							</Col>
							<Col xs={24} md={16}>
								<Typography.Text>内网 apiBaseUrl</Typography.Text>
								<Input
									value={target.apiBaseUrl}
									onChange={(event) => updateApp(index, { apiBaseUrl: event.target.value })}
									placeholder="企业应用私有化 API 根地址"
								/>
							</Col>
							{target.channel === "wecom" ? (
								<>
									<Col xs={24} md={12}>
										<Typography.Text>企业 ID（corpId）</Typography.Text>
										<Input
											value={target.corpId}
											onChange={(event) => updateApp(index, { corpId: event.target.value })}
										/>
									</Col>
									<Col xs={24} md={12}>
										<Typography.Text>企业密钥（corpSecret）</Typography.Text>
										<Input.Password
											value={target.corpSecret}
											onChange={(event) => updateApp(index, { corpSecret: event.target.value })}
										/>
									</Col>
								</>
							) : (
								<>
									<Col xs={24} md={12}>
										<Typography.Text>应用 ID</Typography.Text>
										<Input value={target.appId} onChange={(event) => updateApp(index, { appId: event.target.value })} />
									</Col>
									<Col xs={24} md={12}>
										<Typography.Text>应用密钥</Typography.Text>
										<Input.Password
											value={target.appSecret}
											onChange={(event) => updateApp(index, { appSecret: event.target.value })}
										/>
									</Col>
								</>
							)}
							<Col xs={24} md={8}>
								<Typography.Text>Agent ID（钉钉 / 企业微信）</Typography.Text>
								<InputNumber
									style={{ width: "100%" }}
									min={1}
									precision={0}
									value={target.agentId ?? null}
									onChange={(value) => updateApp(index, { agentId: typeof value === "number" ? value : 0 })}
								/>
							</Col>
							<Col xs={24} md={16}>
								<Typography.Text>管理员告警接收人 ID（可选）</Typography.Text>
								<Input
									value={target.alertRecipientId}
									onChange={(event) => updateApp(index, { alertRecipientId: event.target.value })}
								/>
							</Col>
							<Col span={24}>
								<Typography.Text>内网自签 CA（PEM，可选）</Typography.Text>
								<Input.TextArea
									rows={3}
									value={target.caCertPem}
									onChange={(event) => updateApp(index, { caCertPem: event.target.value })}
								/>
							</Col>
						</Row>
					</Card>
				))}
			</Card>
			<Button type="primary" loading={busy} onClick={() => void saveIm()}>
				保存 IM 配置
			</Button>
		</Space>
	);

	const securityTab = (
		<Space orientation="vertical" size="large" style={{ width: "100%" }}>
			<Alert
				type="warning"
				showIcon
				message="运行态安全配置由服务进程控制"
				description="管理员口令、隐藏入口 gate、离线模式与 TLS 证书不能通过浏览器页面静默修改。请在内网主机上维护受保护的启动配置并执行自检。"
			/>
			<Row gutter={[16, 16]}>
				<Col xs={24} md={12}>
					<Card title="默认全离线模式">
						<Typography.Paragraph>
							服务默认将 SENTINEL_OFFLINE 设为 1。可使用{" "}
							<Typography.Text code>node apps/server/dist/index.js --check --offline</Typography.Text>{" "}
							在部署主机验证；本页不把默认值伪装成实时状态。
						</Typography.Paragraph>
						<Tag color="blue">默认启用；运行态以服务自检为准</Tag>
					</Card>
				</Col>
				<Col xs={24} md={12}>
					<Card title="Gate 隐藏入口">
						<Typography.Paragraph>
							管理端使用启动时生成的隐藏入口令牌；如需禁用仅能在受控维护窗口以{" "}
							<Typography.Text code>--no-gate</Typography.Text> 重启服务。检查端 WSS 与填报页不要求管理员 Gate Cookie。
						</Typography.Paragraph>
					</Card>
				</Col>
				<Col xs={24} md={12}>
					<Card title="管理员口令">
						<Typography.Paragraph>
							首次启用时通过受 Gate 保护的设置接口创建管理员账号；口令使用 scrypt
							存储。当前无已验收的在线改密接口，请勿在此页面输入或展示口令。
						</Typography.Paragraph>
					</Card>
				</Col>
				<Col xs={24} md={12}>
					<Card title="内网 TLS 与自签 CA">
						<Typography.Paragraph>
							管理端自签证书保存在受保护的 data/tls 目录；启动日志输出 SHA-256 certPin，检查端安装时固定校验。模型和 IM
							通道可分别在上方配置私有化 CA。
						</Typography.Paragraph>
					</Card>
				</Col>
			</Row>
		</Space>
	);

	return (
		<Space orientation="vertical" size="large" style={{ width: "100%" }}>
			<div>
				<Typography.Title level={2} style={{ marginBottom: 0 }}>
					系统设置
				</Typography.Title>
				<Typography.Text type="secondary">本地模型、双通道 IM 与内网安全部署</Typography.Text>
			</div>
			{error && <Alert type="error" showIcon message={error} closable onClose={() => setError("")} />}
			{notice && <Alert type="success" showIcon message={notice} closable onClose={() => setNotice("")} />}
			<Tabs
				activeKey={activeTab}
				onChange={setActiveTab}
				items={[
					{ key: "model", label: "内网模型与四角色", children: modelTab },
					{ key: "notify", label: "IM 通知", children: imTab },
					{ key: "security", label: "安全与离线", children: securityTab },
				]}
			/>
			<Modal
				title={editingModel ? "编辑内网模型" : "新增内网模型"}
				open={modelOpen}
				onCancel={() => setModelOpen(false)}
				onOk={() => void stageModel()}
			>
				<Form form={modelForm} layout="vertical">
					<Form.Item name="id" label="模型 ID" rules={[{ required: true }]}>
						<Input disabled={editingModel !== null} />
					</Form.Item>
					<Form.Item name="name" label="显示名称" rules={[{ required: true }]}>
						<Input maxLength={128} />
					</Form.Item>
					<Form.Item name="baseUrl" label="内网 OpenAI 兼容 baseUrl" rules={[{ required: true, type: "url" }]}>
						<Input placeholder="内网模型服务地址" />
					</Form.Item>
					<Form.Item name="modelId" label="模型标识" rules={[{ required: true }]}>
						<Input maxLength={256} />
					</Form.Item>
					<Form.Item name="timeoutMs" label="超时（毫秒）">
						<InputNumber min={1000} max={120000} style={{ width: "100%" }} />
					</Form.Item>
					<Form.Item name="apiKey" label="API Key（服务端读取时脱敏，覆盖保存须重填）">
						<Input.Password autoComplete="off" />
					</Form.Item>
					<Form.Item name="caCertPem" label="自签 CA PEM（服务端读取时脱敏，覆盖保存须重填）">
						<Input.TextArea rows={4} />
					</Form.Item>
				</Form>
			</Modal>
		</Space>
	);
}
