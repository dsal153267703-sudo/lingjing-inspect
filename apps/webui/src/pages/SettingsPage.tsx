import {
	Alert,
	Button,
	Card,
	Checkbox,
	Col,
	Form,
	Input,
	InputNumber,
	Modal,
	Popconfirm,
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
import { type ConsoleUserSession, hasUserPermission, REMEDIATION_GRANULAR_PERMISSIONS } from "../shell/navigation.js";

type Role = "extractor" | "matcher" | "triage" | "reporter";
type ImChannel = "feishu" | "dingtalk" | "wecom";
type ModelUrlMode = "auto" | "exact";
type AccountRole = "admin" | "user";

interface ModelView {
	id: string;
	name: string;
	baseUrl: string;
	urlMode?: ModelUrlMode | undefined;
	modelId: string;
	authHeader?: string | undefined;
	authPrefix?: string | undefined;
	timeoutMs?: number | undefined;
	hasApiKey: boolean;
	hasCustomCa: boolean;
}

interface ModelDraft extends ModelView {
	apiKey?: string | undefined;
	caCertPem?: string | undefined;
	clearApiKey?: boolean | undefined;
	clearCaCert?: boolean | undefined;
}

interface ModelLibrary {
	version: 1;
	models: ModelView[];
	roles: Record<Role, string | null>;
}

interface ModelTestResult {
	ok: boolean;
	status: number;
	latencyMs: number;
	resolvedUrl: string;
	preview?: string;
	error?: string;
}

interface WebhookTarget {
	id: string;
	channel: ImChannel;
	enabled: boolean;
	webhook: string;
	secret?: string;
	hasSecret?: boolean;
	clearSecret?: boolean;
	keyword?: string;
	apiBaseUrl?: string;
	caCertPem?: string;
	hasCustomCa?: boolean;
	clearCaCert?: boolean;
}

interface AppTarget {
	id: string;
	channel: ImChannel;
	enabled: boolean;
	apiBaseUrl: string;
	caCertPem?: string;
	hasCustomCa?: boolean;
	clearCaCert?: boolean;
	appId?: string;
	appSecret?: string;
	hasAppSecret?: boolean;
	clearAppSecret?: boolean;
	corpId?: string;
	corpSecret?: string;
	hasCorpSecret?: boolean;
	clearCorpSecret?: boolean;
	agentId?: number | undefined;
	alertRecipientId?: string;
}

interface ImConfig {
	webhooks: WebhookTarget[];
	apps: AppTarget[];
}

interface UserAccount {
	id: string;
	username: string;
	displayName: string;
	role: AccountRole;
	permissions: string[];
	assignedSystemIds: string[];
	assignedComponentIds: string[];
	componentScopedSystemIds?: string[];
	enabled: boolean;
	isPrimaryAdmin: boolean;
	createdAt: number;
	updatedAt: number;
	createdBy: string;
}

interface AssignableSystemItem {
	system: { id: string; code: string; name: string; department: string };
	assets: Array<{ id: string; hostIp: string; hostname: string; osType: string }>;
	components: Array<{ id: string; name: string; version: string; ecosystem: string }>;
}

interface UserFormValues {
	username: string;
	displayName?: string;
	password?: string;
	role: AccountRole;
	permissions: string[];
	assignedSystemIds: string[];
	assignedComponentIds: string[];
	clearPrunedComponentScopes?: boolean;
	enabled: boolean;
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

const permissionGroups: Array<{ group: string; items: Array<{ key: string; label: string }> }> = [
	{
		group: "排查工作台（侧边栏菜单与基础权限）",
		items: [
			{ key: "dashboard:view", label: "排查总览：进入页面与查看态势" },
			{ key: "campaigns:manage", label: "排查发起：上传通知、匹配资产与派单" },
			{ key: "inventory:read", label: "资产与组件：查看已分配资产与导出表格" },
			{ key: "inventory:write", label: "资产与组件：新增、编辑与采集组件" },
			{ key: "inventory:delete", label: "资产与组件：删除业务系统 / 主机 / 责任人 / 组件" },
			{ key: "triage:manage", label: "结果甄别：汇总、智能甄别与人工终审" },
		],
	},
	{
		group: "整改跟踪（细粒度操作按钮权限）",
		items: [
			{ key: "remediation:read", label: "操作按钮：日志（查看整改台账与日志）" },
			{ key: "remediation:submit", label: "操作按钮：登记已整改" },
			{ key: "remediation:dispute", label: "操作按钮：提交争议" },
			{ key: "remediation:escalate", label: "操作按钮：升级人工介入" },
			{ key: "remediation:retest", label: "操作按钮：只读复测" },
			{ key: "remediation:finalize", label: "人工终审（仅管理员角色；普通账号勾选不生效）" },
			{ key: "remediation:resolve", label: "人工介入最终处置（仅管理员角色；普通账号勾选不生效）" },
			{ key: "remediation:scan", label: "顶部操作：检查临期与逾期扫描" },
		],
	},
	{
		group: "规则与报告（侧边栏菜单与删除控制）",
		items: [
			{ key: "rules:read", label: "规则库：查看合规检查规则" },
			{ key: "rules:write", label: "规则库：新增、导入与 Word/PDF 同步" },
			{ key: "rules:delete", label: "规则库：删除合规检查规则" },
			{ key: "reports:read", label: "报告中心：查看与导出报告" },
			{ key: "reports:write", label: "报告中心：生成初稿与人工修订" },
		],
	},
	{
		group: "灵镜探针与退出审计（侧边栏菜单）",
		items: [
			{ key: "agents:read", label: "灵镜探针：查看列表与安装包下载" },
			{ key: "agents:manage", label: "灵镜探针：预登记、接入密钥与核查" },
			{ key: "exit_audit:read", label: "退出审计：查看与导出审计日志" },
			{ key: "exit_audit:approve", label: "退出审计：在线审批与离线算号仅管理员角色可用" },
		],
	},
	{
		group: "系统设置（侧边栏菜单）",
		items: [
			{ key: "settings:models", label: "系统设置：模型接口与分工配置" },
			{ key: "settings:im", label: "系统设置：消息通知渠道配置" },
		],
	},
];

const ADMIN_ONLY_PERMISSIONS = new Set(["remediation:finalize", "remediation:resolve", "exit_audit:approve"]);
const allPermissionKeys = permissionGroups.flatMap((group) => group.items.map((item) => item.key));
const nonAdminPermissionKeys = allPermissionKeys.filter((key) => !ADMIN_ONLY_PERMISSIONS.has(key));
const permissionLabelMap = new Map([
	...permissionGroups.flatMap((group) => group.items.map((item) => [item.key, item.label] as const)),
	["remediation:manage", "整改跟踪（全部操作）"],
]);

const permissionPresets: Array<{ name: string; permissions: string[] }> = [
	{
		name: "只读审计员",
		permissions: [
			"dashboard:view",
			"inventory:read",
			"remediation:read",
			"rules:read",
			"reports:read",
			"agents:read",
			"exit_audit:read",
		],
	},
	{
		name: "整改执行人员",
		permissions: [
			"dashboard:view",
			"inventory:read",
			"remediation:read",
			"remediation:submit",
			"remediation:dispute",
			"reports:read",
		],
	},
	{
		name: "排查操作员",
		permissions: [
			"dashboard:view",
			"campaigns:manage",
			"inventory:read",
			"triage:manage",
			"remediation:read",
			"remediation:submit",
			"remediation:dispute",
			"remediation:escalate",
			"remediation:retest",
			"remediation:scan",
			"rules:read",
			"reports:read",
			"reports:write",
		],
	},
	{
		name: "资产与终端管理员",
		permissions: [
			"dashboard:view",
			"inventory:read",
			"inventory:write",
			"agents:read",
			"agents:manage",
			"exit_audit:read",
		],
	},
];

function newId(prefix: string): string {
	return `${prefix}_${crypto.randomUUID().replaceAll("-", "").slice(0, 16)}`;
}

function previewResolvedUrl(baseUrl: string | undefined, urlMode: ModelUrlMode | undefined): string {
	const raw = baseUrl?.trim() ?? "";
	if (!raw) return "输入接口地址后自动预览实际请求路径";
	try {
		const parsed = new URL(raw);
		if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "仅支持 http:// 或 https:// 地址";
		if (urlMode === "exact") return parsed.toString();
		const path = parsed.pathname.replace(/\/+$/, "");
		if (/\/(?:chat\/completions|completions|responses)$/i.test(path)) {
			parsed.pathname = path;
		} else if (!path) {
			parsed.pathname = "/v1/chat/completions";
		} else {
			parsed.pathname = `${path}/chat/completions`;
		}
		return parsed.toString();
	} catch {
		return "地址格式尚未完整";
	}
}

function modelPayload(model: ModelDraft) {
	const nextApiKey = model.apiKey?.trim();
	const nextCa = model.caCertPem?.trim();
	return {
		id: model.id,
		name: model.name.trim(),
		baseUrl: model.baseUrl.trim(),
		...(model.urlMode ? { urlMode: model.urlMode } : {}),
		modelId: model.modelId.trim(),
		...(model.authHeader?.trim() ? { authHeader: model.authHeader.trim() } : {}),
		...(model.authPrefix !== undefined ? { authPrefix: model.authPrefix } : {}),
		...(model.timeoutMs ? { timeoutMs: model.timeoutMs } : {}),
		...(nextApiKey ? { apiKey: nextApiKey } : model.hasApiKey && !model.clearApiKey ? { preserveApiKey: true } : {}),
		...(nextCa ? { caCertPem: nextCa } : model.hasCustomCa && !model.clearCaCert ? { preserveCaCert: true } : {}),
	};
}

export function SettingsPage({ currentUser }: { currentUser?: ConsoleUserSession | undefined }) {
	const canModels = hasUserPermission(currentUser, "settings:models");
	const canIm = hasUserPermission(currentUser, "settings:im");
	const isAdmin = !currentUser || currentUser.role === "admin";
	const defaultTab = canModels ? "model" : canIm ? "notify" : "users";

	const [activeTab, setActiveTab] = useState(defaultTab);
	const [models, setModels] = useState<ModelDraft[]>([]);
	const [modelRoles, setModelRoles] = useState<Record<Role, string | null>>({
		extractor: null,
		matcher: null,
		triage: null,
		reporter: null,
	});
	const [im, setIm] = useState<ImConfig>({ webhooks: [], apps: [] });
	const [users, setUsers] = useState<UserAccount[]>([]);
	const [assignableSystems, setAssignableSystems] = useState<AssignableSystemItem[]>([]);
	const [editingModel, setEditingModel] = useState<string | null>(null);
	const [modelOpen, setModelOpen] = useState(false);
	const [testingModel, setTestingModel] = useState(false);
	const [testResult, setTestResult] = useState<ModelTestResult | null>(null);
	const [userModalOpen, setUserModalOpen] = useState(false);
	const [editingUser, setEditingUser] = useState<UserAccount | null>(null);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [notice, setNotice] = useState("");
	const [modelForm] = Form.useForm<ModelDraft>();
	const [userForm] = Form.useForm<UserFormValues>();

	const watchedBaseUrl = Form.useWatch("baseUrl", modelForm);
	const watchedUrlMode = Form.useWatch("urlMode", modelForm);
	const watchedUserRole = Form.useWatch("role", userForm);
	const watchedAssignedSystems = Form.useWatch("assignedSystemIds", userForm);

	const refresh = useCallback(async () => {
		setBusy(true);
		try {
			const tasks: Promise<void>[] = [];
			if (canModels) {
				tasks.push(
					apiJson<ModelLibrary>("/api/models").then((library) => {
						setModels(library.models);
						setModelRoles(library.roles);
					}),
				);
			}
			if (canIm) {
				tasks.push(apiJson<ImConfig>("/api/settings/im").then((imConfig) => setIm(imConfig)));
			}
			if (isAdmin) {
				tasks.push(apiJson<{ users: UserAccount[] }>("/api/users").then((reply) => setUsers(reply.users)));
				tasks.push(
					apiJson<{ items: AssignableSystemItem[] }>("/api/inventory/assignable")
						.then((reply) => setAssignableSystems(reply.items))
						.catch(() => setAssignableSystems([])),
				);
			}
			await Promise.all(tasks);
			setError("");
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "设置加载失败");
		} finally {
			setBusy(false);
		}
	}, [canIm, canModels, isAdmin]);

	useEffect(() => {
		void refresh();
	}, [refresh]);

	function openModel(model?: ModelDraft) {
		setEditingModel(model?.id ?? null);
		setTestResult(null);
		modelForm.resetFields();
		modelForm.setFieldsValue(
			model
				? {
						...model,
						urlMode: model.urlMode ?? "auto",
						authHeader: model.authHeader ?? "Authorization",
						authPrefix:
							model.authPrefix ??
							((model.authHeader ?? "Authorization").toLowerCase() === "authorization" ? "Bearer" : ""),
						apiKey: model.apiKey ?? "",
						caCertPem: model.caCertPem ?? "",
						clearApiKey: model.clearApiKey ?? false,
						clearCaCert: model.clearCaCert ?? false,
					}
				: {
						id: newId("model"),
						name: "",
						baseUrl: "",
						urlMode: "auto",
						modelId: "",
						authHeader: "Authorization",
						authPrefix: "Bearer",
						apiKey: "",
						caCertPem: "",
						hasApiKey: false,
						hasCustomCa: false,
						clearApiKey: false,
						clearCaCert: false,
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
			urlMode: values.urlMode ?? "auto",
			authHeader: values.authHeader?.trim() || "Authorization",
			authPrefix: values.authPrefix ?? "",
			hasApiKey: values.clearApiKey ? false : Boolean(values.apiKey?.trim() || prior?.hasApiKey),
			hasCustomCa: values.clearCaCert ? false : Boolean(values.caCertPem?.trim() || prior?.hasCustomCa),
		};
		setModels((current) =>
			editingModel ? current.map((model) => (model.id === editingModel ? value : model)) : [...current, value],
		);
		setModelOpen(false);
		setError("");
		setNotice("模型已暂存；请点击「保存模型与角色配置」写入服务端");
	}

	async function testDraftModel() {
		setTestingModel(true);
		setTestResult(null);
		try {
			const values = await modelForm.validateFields();
			const prior = models.find((model) => model.id === editingModel);
			const draft: ModelDraft = {
				...values,
				hasApiKey: values.clearApiKey ? false : Boolean(values.apiKey?.trim() || prior?.hasApiKey),
				hasCustomCa: values.clearCaCert ? false : Boolean(values.caCertPem?.trim() || prior?.hasCustomCa),
			};
			const result = await postJson<ModelTestResult>("/api/models/test", {
				model: modelPayload(draft),
				...(editingModel ? { preserveSecretsFromId: editingModel } : {}),
			});
			setTestResult(result);
		} catch (cause) {
			if (cause && typeof cause === "object" && "errorFields" in cause) return;
			setTestResult({
				ok: false,
				status: 0,
				latencyMs: 0,
				resolvedUrl: previewResolvedUrl(modelForm.getFieldValue("baseUrl"), modelForm.getFieldValue("urlMode")),
				error: cause instanceof Error ? cause.message : "连通性测试失败",
			});
		} finally {
			setTestingModel(false);
		}
	}

	async function testSavedModel(model: ModelDraft) {
		setBusy(true);
		setError("");
		setNotice("");
		try {
			const result = await postJson<ModelTestResult>("/api/models/test", {
				model: modelPayload(model),
				preserveSecretsFromId: model.id,
			});
			if (result.ok) {
				setNotice(
					`模型「${model.name}」连通成功（HTTP ${result.status}，耗时 ${result.latencyMs} ms，请求地址：${result.resolvedUrl}）`,
				);
			} else {
				setError(
					`模型「${model.name}」连通失败（${result.status ? `HTTP ${result.status}，` : ""}${result.latencyMs} ms）：${result.error ?? "请检查 URL、Key 与网络"}`,
				);
			}
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "连通性测试失败");
		} finally {
			setBusy(false);
		}
	}

	async function saveModels() {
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
			setNotice("自定义模型与四大业务角色配置已保存");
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
			const payload = {
				webhooks: im.webhooks.map(({ hasSecret, hasCustomCa, clearSecret, clearCaCert, ...target }) => ({
					...target,
					...(hasSecret && !clearSecret && !target.secret?.trim() ? { preserveSecret: true } : {}),
					...(hasCustomCa && !clearCaCert && !target.caCertPem?.trim() ? { preserveCaCert: true } : {}),
				})),
				apps: im.apps.map(
					({ hasAppSecret, hasCorpSecret, hasCustomCa, clearAppSecret, clearCorpSecret, clearCaCert, ...target }) => ({
						...target,
						...(hasAppSecret && !clearAppSecret && !target.appSecret?.trim() ? { preserveAppSecret: true } : {}),
						...(hasCorpSecret && !clearCorpSecret && !target.corpSecret?.trim() ? { preserveCorpSecret: true } : {}),
						...(hasCustomCa && !clearCaCert && !target.caCertPem?.trim() ? { preserveCaCert: true } : {}),
					}),
				),
			};
			const saved = await postJson<ImConfig & { ok: boolean }>("/api/settings/im", payload, "PUT");
			setIm({ webhooks: saved.webhooks ?? [], apps: saved.apps ?? [] });
			setNotice("双通道 IM 配置已保存；未接通内网网关时派单会进入待处理队列");
			setError("");
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "IM 配置保存失败");
		} finally {
			setBusy(false);
		}
	}

	function openCreateUser() {
		setEditingUser(null);
		userForm.resetFields();
		userForm.setFieldsValue({
			username: "",
			displayName: "",
			password: "",
			role: "user",
			permissions: ["dashboard:view", "inventory:read", "remediation:read", "reports:read"],
			assignedSystemIds: [],
			assignedComponentIds: [],
			clearPrunedComponentScopes: false,
			enabled: true,
		});
		setUserModalOpen(true);
	}

	function openEditUser(user: UserAccount) {
		setEditingUser(user);
		userForm.resetFields();
		const expandedPerms = user.permissions.includes("remediation:manage")
			? [
					...new Set([
						...user.permissions.filter((p) => p !== "remediation:manage"),
						...REMEDIATION_GRANULAR_PERMISSIONS,
					]),
				]
			: user.permissions;
		userForm.setFieldsValue({
			username: user.username,
			displayName: user.displayName,
			password: "",
			role: user.role,
			permissions: user.role === "admin" ? expandedPerms : expandedPerms.filter((p) => !ADMIN_ONLY_PERMISSIONS.has(p)),
			assignedSystemIds: user.assignedSystemIds ?? [],
			assignedComponentIds: user.assignedComponentIds ?? [],
			clearPrunedComponentScopes: false,
			enabled: user.enabled,
		});
		setUserModalOpen(true);
	}

	async function saveUser() {
		const values = await userForm.validateFields();
		setBusy(true);
		setError("");
		setNotice("");
		try {
			const effectivePermissions =
				values.role === "admin"
					? allPermissionKeys
					: (values.permissions ?? []).filter((p) => !ADMIN_ONLY_PERMISSIONS.has(p));
			const nextAssignedSystemIds = values.role === "admin" ? [] : (values.assignedSystemIds ?? []);
			const nextAssignedComponentIds = values.role === "admin" ? [] : (values.assignedComponentIds ?? []);
			if (editingUser) {
				const compOwnerById = new Map<string, string>();
				for (const entry of assignableSystems) {
					for (const comp of entry.components) compOwnerById.set(comp.id, entry.system.id);
				}
				const nextScoped = new Set<string>();
				if (values.role !== "admin") {
					if (!values.clearPrunedComponentScopes) {
						for (const sid of editingUser.componentScopedSystemIds ?? []) {
							if (nextAssignedSystemIds.includes(sid)) nextScoped.add(sid);
						}
					}
					for (const cid of nextAssignedComponentIds) {
						const sid = compOwnerById.get(cid);
						if (sid) nextScoped.add(sid);
					}
				}
				await postJson(
					`/api/users/${encodeURIComponent(editingUser.id)}`,
					{
						displayName: values.displayName?.trim() ?? "",
						role: values.role,
						permissions: effectivePermissions,
						assignedSystemIds: nextAssignedSystemIds,
						assignedComponentIds: nextAssignedComponentIds,
						componentScopedSystemIds: [...nextScoped],
						enabled: values.enabled,
						...(values.password?.trim() ? { password: values.password } : {}),
					},
					"PATCH",
				);
				setNotice(`账号「${editingUser.username}」的权限与资产分配已更新`);
			} else {
				await postJson("/api/users", {
					username: values.username.trim(),
					displayName: values.displayName?.trim() ?? "",
					password: values.password ?? "",
					role: values.role,
					permissions: effectivePermissions,
					assignedSystemIds: nextAssignedSystemIds,
					assignedComponentIds: nextAssignedComponentIds,
					enabled: values.enabled,
				});
				setNotice(`账号「${values.username.trim()}」已创建，可立即登录控制台`);
			}
			setUserModalOpen(false);
			await refresh();
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "保存账号失败");
		} finally {
			setBusy(false);
		}
	}

	async function toggleUserEnabled(user: UserAccount, enabled: boolean) {
		setBusy(true);
		setError("");
		try {
			await postJson(`/api/users/${encodeURIComponent(user.id)}`, { enabled }, "PATCH");
			setNotice(`账号「${user.username}」已${enabled ? "启用" : "停用（已有会话已失效）"}`);
			await refresh();
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "状态切换失败");
		} finally {
			setBusy(false);
		}
	}

	async function removeUser(user: UserAccount) {
		setBusy(true);
		setError("");
		try {
			await apiJson(`/api/users/${encodeURIComponent(user.id)}`, { method: "DELETE" });
			setNotice(`账号「${user.username}」已删除`);
			await refresh();
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "删除账号失败");
		} finally {
			setBusy(false);
		}
	}

	const modelTab = (
		<Space orientation="vertical" size="large" style={{ width: "100%" }}>
			<Alert
				type="info"
				showIcon
				title="自定义模型接入（支持任意地址与密钥格式）"
				description="只要接口可连通、密钥正确即可使用，支持自动补全对话路径或原样使用完整地址，也支持自定义鉴权请求头与前缀；保存前可点击「测试连通」即时验证。"
			/>
			<Card
				title="模型列表"
				extra={
					<Button type="primary" onClick={() => openModel()}>
						添加模型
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
						{
							title: "接口地址",
							dataIndex: "baseUrl",
							ellipsis: true,
							render: (value: string, model: ModelDraft) => (
								<Space size={6}>
									<span>{value}</span>
									<Tag color={model.urlMode === "exact" ? "purple" : "blue"}>
										{model.urlMode === "exact" ? "原样地址" : "自动补全"}
									</Tag>
								</Space>
							),
						},
						{ title: "模型名称", dataIndex: "modelId", ellipsis: true },
						{
							title: "鉴权方式",
							key: "security",
							render: (_value: unknown, model: ModelDraft) => (
								<Space wrap>
									{model.hasApiKey ? (
										<Tag color="green">
											{model.authHeader && model.authHeader !== "Authorization" ? model.authHeader : "密钥鉴权"}
											{model.authPrefix === "" ? "（原样发送）" : ""}
										</Tag>
									) : (
										<Tag>无密钥</Tag>
									)}
									{model.hasCustomCa && <Tag>自签证书</Tag>}
								</Space>
							),
						},
						{
							title: "操作",
							key: "actions",
							render: (_value: unknown, model: ModelDraft) => (
								<Space>
									<Button type="link" disabled={busy} onClick={() => void testSavedModel(model)}>
										测试连通
									</Button>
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
			<Card title="任务分工分配">
				<Row gutter={[16, 16]}>
					{roles.map((role) => (
						<Col xs={24} md={12} key={role}>
							<Typography.Text strong>{roleLabels[role]}</Typography.Text>
							<Select
								allowClear
								placeholder="未分配（该环节不调用模型）"
								style={{ width: "100%", marginTop: 8 }}
								value={modelRoles[role] ?? undefined}
								onChange={(id: string | undefined) => setModelRoles((current) => ({ ...current, [role]: id ?? null }))}
								options={models.map((model) => ({ value: model.id, label: model.name }))}
							/>
						</Col>
					))}
				</Row>
				<Button type="primary" style={{ marginTop: 18 }} loading={busy} onClick={() => void saveModels()}>
					保存模型与分工配置
				</Button>
			</Card>
		</Space>
	);

	const imTab = (
		<Space orientation="vertical" size="large" style={{ width: "100%" }}>
			<Alert
				type="info"
				showIcon
				title="群机器人提醒与企业私信通知"
				description="群机器人可自动 @ 对应责任人；企业应用可直接推送私信卡片。若内网消息网关暂不可达，待发通知会自动排队，不阻断正常排查。"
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
								<span>群机器人 #{index + 1}</span>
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
								<Typography.Text>消息平台</Typography.Text>
								<Select
									style={{ width: "100%" }}
									value={target.channel}
									options={channelOptions}
									onChange={(channel: ImChannel) => updateWebhook(index, { channel })}
								/>
							</Col>
							<Col xs={24} md={16}>
								<Typography.Text>机器人推送地址</Typography.Text>
								<Input
									value={target.webhook}
									onChange={(event) => updateWebhook(index, { webhook: event.target.value })}
									placeholder="粘贴群机器人的推送链接"
								/>
							</Col>
							<Col xs={24} md={12}>
								<Typography.Text>私有化服务地址（可选）</Typography.Text>
								<Input
									value={target.apiBaseUrl}
									onChange={(event) => updateWebhook(index, { apiBaseUrl: event.target.value })}
									placeholder="私有化部署根地址"
								/>
							</Col>
							<Col xs={24} md={12}>
								<Typography.Text>加签密钥 / 安全关键词（可选）</Typography.Text>
								<Input.Password
									value={target.secret}
									onChange={(event) => updateWebhook(index, { secret: event.target.value, clearSecret: false })}
									placeholder={target.hasSecret ? "已保存加签密钥，留空保持不变" : "机器人加签密钥"}
								/>
								{target.hasSecret && (
									<Checkbox
										style={{ marginTop: 6 }}
										checked={Boolean(target.clearSecret)}
										onChange={(event) => updateWebhook(index, { clearSecret: event.target.checked, secret: "" })}
									>
										清除已保存的加签密钥
									</Checkbox>
								)}
								<Input
									value={target.keyword}
									onChange={(event) => updateWebhook(index, { keyword: event.target.value })}
									placeholder="安全关键词"
									style={{ marginTop: 8 }}
								/>
							</Col>
							<Col span={24}>
								<Typography.Text>内网自签证书（可选）</Typography.Text>
								<Input.TextArea
									rows={3}
									value={target.caCertPem}
									placeholder={target.hasCustomCa ? "已保存自签证书，留空保持不变" : "-----BEGIN CERTIFICATE----- ..."}
									onChange={(event) => updateWebhook(index, { caCertPem: event.target.value, clearCaCert: false })}
								/>
								{target.hasCustomCa && (
									<Checkbox
										style={{ marginTop: 6 }}
										checked={Boolean(target.clearCaCert)}
										onChange={(event) => updateWebhook(index, { clearCaCert: event.target.checked, caCertPem: "" })}
									>
										清除已保存的自签证书
									</Checkbox>
								)}
							</Col>
						</Row>
					</Card>
				))}
			</Card>
			<Card
				title="企业应用私信通知"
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
								<span>企业应用 #{index + 1}</span>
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
								<Typography.Text>消息平台</Typography.Text>
								<Select
									style={{ width: "100%" }}
									value={target.channel}
									options={channelOptions}
									onChange={(channel: ImChannel) => updateApp(index, { channel })}
								/>
							</Col>
							<Col xs={24} md={16}>
								<Typography.Text>内网服务地址</Typography.Text>
								<Input
									value={target.apiBaseUrl}
									onChange={(event) => updateApp(index, { apiBaseUrl: event.target.value })}
									placeholder="企业应用接口根地址"
								/>
							</Col>
							{target.channel === "wecom" ? (
								<>
									<Col xs={24} md={12}>
										<Typography.Text>企业编号</Typography.Text>
										<Input
											value={target.corpId}
											onChange={(event) => updateApp(index, { corpId: event.target.value })}
										/>
									</Col>
									<Col xs={24} md={12}>
										<Typography.Text>企业密钥</Typography.Text>
										<Input.Password
											value={target.corpSecret}
											onChange={(event) => updateApp(index, { corpSecret: event.target.value, clearCorpSecret: false })}
											placeholder={target.hasCorpSecret ? "已保存企业密钥，留空保持不变" : "输入企业密钥"}
										/>
										{target.hasCorpSecret && (
											<Checkbox
												style={{ marginTop: 6 }}
												checked={Boolean(target.clearCorpSecret)}
												onChange={(event) =>
													updateApp(index, { clearCorpSecret: event.target.checked, corpSecret: "" })
												}
											>
												清除已保存的企业密钥
											</Checkbox>
										)}
									</Col>
								</>
							) : (
								<>
									<Col xs={24} md={12}>
										<Typography.Text>应用编号</Typography.Text>
										<Input value={target.appId} onChange={(event) => updateApp(index, { appId: event.target.value })} />
									</Col>
									<Col xs={24} md={12}>
										<Typography.Text>应用密钥</Typography.Text>
										<Input.Password
											value={target.appSecret}
											onChange={(event) => updateApp(index, { appSecret: event.target.value, clearAppSecret: false })}
											placeholder={target.hasAppSecret ? "已保存应用密钥，留空保持不变" : "输入应用密钥"}
										/>
										{target.hasAppSecret && (
											<Checkbox
												style={{ marginTop: 6 }}
												checked={Boolean(target.clearAppSecret)}
												onChange={(event) => updateApp(index, { clearAppSecret: event.target.checked, appSecret: "" })}
											>
												清除已保存的应用密钥
											</Checkbox>
										)}
									</Col>
								</>
							)}
							<Col xs={24} md={8}>
								<Typography.Text>应用数字编号（钉钉 / 企业微信）</Typography.Text>
								<InputNumber
									style={{ width: "100%" }}
									min={1}
									precision={0}
									value={target.agentId ?? null}
									onChange={(value) => updateApp(index, { agentId: typeof value === "number" ? value : undefined })}
								/>
							</Col>
							<Col xs={24} md={16}>
								<Typography.Text>告警接收人账号（可选）</Typography.Text>
								<Input
									value={target.alertRecipientId}
									onChange={(event) => updateApp(index, { alertRecipientId: event.target.value })}
								/>
							</Col>
							<Col span={24}>
								<Typography.Text>内网自签证书（可选）</Typography.Text>
								<Input.TextArea
									rows={3}
									value={target.caCertPem}
									placeholder={target.hasCustomCa ? "已保存自签证书，留空保持不变" : "-----BEGIN CERTIFICATE----- ..."}
									onChange={(event) => updateApp(index, { caCertPem: event.target.value, clearCaCert: false })}
								/>
								{target.hasCustomCa && (
									<Checkbox
										style={{ marginTop: 6 }}
										checked={Boolean(target.clearCaCert)}
										onChange={(event) => updateApp(index, { clearCaCert: event.target.checked, caCertPem: "" })}
									>
										清除已保存的自签证书
									</Checkbox>
								)}
							</Col>
						</Row>
					</Card>
				))}
			</Card>
			<Button type="primary" loading={busy} onClick={() => void saveIm()}>
				保存通知配置
			</Button>
		</Space>
	);

	const usersTab = (
		<Space orientation="vertical" size="large" style={{ width: "100%" }}>
			<Alert
				type="info"
				showIcon
				title="多账号与按需权限分配"
				description="支持创建多名管理员或普通用户账号。普通用户可按完整系统范围授予结果终审等细粒度权限；终端退出审批、异常标记核销及整改最终关闭/介入处置仅管理员角色可执行，即使给普通用户勾选相关权限也不生效。"
			/>
			<Card
				title="控制台账号列表"
				extra={
					<Space>
						<Button loading={busy} onClick={() => void refresh()}>
							刷新
						</Button>
						<Button type="primary" onClick={openCreateUser}>
							添加用户
						</Button>
					</Space>
				}
			>
				<Table
					rowKey="id"
					size="small"
					dataSource={users}
					pagination={false}
					columns={[
						{
							title: "用户名",
							dataIndex: "username",
							render: (value: string, row: UserAccount) => (
								<Space size={6}>
									<strong>{value}</strong>
									{row.isPrimaryAdmin && <Tag color="gold">主管理员</Tag>}
								</Space>
							),
						},
						{ title: "姓名", dataIndex: "displayName" },
						{
							title: "角色",
							dataIndex: "role",
							render: (role: AccountRole) => (
								<Tag color={role === "admin" ? "blue" : "cyan"}>{role === "admin" ? "管理员" : "普通用户"}</Tag>
							),
						},
						{
							title: "状态",
							key: "enabled",
							render: (_: unknown, row: UserAccount) =>
								row.isPrimaryAdmin ? (
									<Tag color="green">永久启用</Tag>
								) : (
									<Switch
										checked={row.enabled}
										disabled={busy || row.username === currentUser?.username}
										checkedChildren="启用"
										unCheckedChildren="停用"
										onChange={(checked) => void toggleUserEnabled(row, checked)}
									/>
								),
						},
						{
							title: "已分配权限",
							key: "permissions",
							render: (_: unknown, row: UserAccount) =>
								row.role === "admin" ? (
									<Tag color="blue">全部模块与用户管理权限</Tag>
								) : row.permissions.length === 0 ? (
									<Typography.Text type="secondary">未分配任何权限</Typography.Text>
								) : (
									<Space size={[4, 4]} wrap>
										{row.permissions.slice(0, 3).map((perm) => (
											<Tag key={perm}>{permissionLabelMap.get(perm) ?? perm}</Tag>
										))}
										{row.permissions.length > 3 && <Tag>+{row.permissions.length - 3} 项</Tag>}
									</Space>
								),
						},
						{
							title: "可见资产范围",
							key: "assignedSystems",
							render: (_: unknown, row: UserAccount) => {
								if (row.role === "admin") return <Tag color="geekblue">全部资产与组件</Tag>;
								const sysIds = row.assignedSystemIds ?? [];
								const compIds = row.assignedComponentIds ?? [];
								const scopedIds = row.componentScopedSystemIds ?? [];
								if (sysIds.length === 0 && compIds.length === 0) {
									return <Tag color="default">未分配（不可见）</Tag>;
								}
								const sysNames = sysIds.map(
									(id) => assignableSystems.find((item) => item.system.id === id)?.system.name ?? id,
								);
								return (
									<Space size={[4, 4]} wrap>
										{sysNames.slice(0, 2).map((name) => (
											<Tag color="green" key={name}>
												{name}
											</Tag>
										))}
										{sysNames.length > 2 && <Tag color="green">+{sysNames.length - 2} 套系统</Tag>}
										{compIds.length > 0 && <Tag color="purple">限定 {compIds.length} 个组件</Tag>}
										{compIds.length === 0 && scopedIds.length > 0 && (
											<Tag color="orange">组件限定已清空（{scopedIds.length} 套受限）</Tag>
										)}
									</Space>
								);
							},
						},
						{
							title: "操作",
							key: "actions",
							render: (_: unknown, row: UserAccount) =>
								row.isPrimaryAdmin ? (
									<Typography.Text type="secondary">受保护</Typography.Text>
								) : (
									<Space>
										<Button type="link" size="small" onClick={() => openEditUser(row)}>
											编辑权限
										</Button>
										<Popconfirm
											title={`确认删除账号「${row.username}」？删除后该账号所有会话立即失效。`}
											onConfirm={() => void removeUser(row)}
										>
											<Button danger type="link" size="small" disabled={row.username === currentUser?.username}>
												删除
											</Button>
										</Popconfirm>
									</Space>
								),
						},
					]}
				/>
			</Card>
		</Space>
	);

	const tabItems = [
		...(canModels ? [{ key: "model", label: "模型配置", children: modelTab }] : []),
		...(canIm ? [{ key: "notify", label: "消息通知", children: imTab }] : []),
		...(isAdmin ? [{ key: "users", label: "用户与权限", children: usersTab }] : []),
	];

	return (
		<Space orientation="vertical" size="large" style={{ width: "100%" }}>
			<div>
				<Typography.Title level={2} style={{ marginBottom: 0 }}>
					系统设置
				</Typography.Title>
				<Typography.Text type="secondary">管理智能模型接口、消息通知渠道与人员权限</Typography.Text>
			</div>
			{error && <Alert type="error" showIcon title={error} closable onClose={() => setError("")} />}
			{notice && <Alert type="success" showIcon title={notice} closable onClose={() => setNotice("")} />}
			<Tabs activeKey={activeTab} onChange={setActiveTab} items={tabItems} />

			<Modal
				title={editingModel ? "编辑模型接口" : "新增模型接口"}
				open={modelOpen}
				width={640}
				onCancel={() => setModelOpen(false)}
				footer={[
					<Button key="test" loading={testingModel} onClick={() => void testDraftModel()}>
						测试连通
					</Button>,
					<Button key="cancel" onClick={() => setModelOpen(false)}>
						取消
					</Button>,
					<Button key="ok" type="primary" onClick={() => void stageModel()}>
						确认暂存
					</Button>,
				]}
			>
				{testResult && (
					<Alert
						style={{ marginBottom: 16 }}
						type={testResult.ok ? "success" : "error"}
						showIcon
						title={
							testResult.ok
								? `连通成功（状态码 ${testResult.status} · 耗时 ${testResult.latencyMs} 毫秒）`
								: `连通失败（${testResult.status ? `状态码 ${testResult.status} · ` : ""}${testResult.latencyMs} 毫秒）`
						}
						description={
							<div>
								<div>实际地址：{testResult.resolvedUrl}</div>
								{testResult.preview && <div>返回内容：{testResult.preview}</div>}
								{testResult.error && <div>失败原因：{testResult.error}</div>}
							</div>
						}
					/>
				)}
				<Form form={modelForm} layout="vertical">
					<Row gutter={12}>
						<Col span={12}>
							<Form.Item name="id" label="配置编号" rules={[{ required: true }]}>
								<Input disabled={editingModel !== null} />
							</Form.Item>
						</Col>
						<Col span={12}>
							<Form.Item name="name" label="显示名称" rules={[{ required: true }]}>
								<Input maxLength={128} placeholder="如：内网大模型网关 / 通用对话模型" />
							</Form.Item>
						</Col>
					</Row>
					<Form.Item
						name="baseUrl"
						label="接口地址（支持任意可连通的 HTTP / HTTPS 地址）"
						rules={[{ required: true, type: "url", message: "请输入有效的 http:// 或 https:// 地址" }]}
						extra={`实际请求地址预览：${previewResolvedUrl(watchedBaseUrl, watchedUrlMode)}`}
					>
						<Input placeholder="例如 https://模型网关地址/v1 或完整对话接口地址" />
					</Form.Item>
					<Row gutter={12}>
						<Col span={12}>
							<Form.Item name="urlMode" label="地址模式">
								<Select
									options={[
										{ value: "auto", label: "自动补全（按需补齐对话接口后缀）" },
										{ value: "exact", label: "原样地址（严格按上方完整地址请求）" },
									]}
								/>
							</Form.Item>
						</Col>
						<Col span={12}>
							<Form.Item name="modelId" label="模型名称" rules={[{ required: true }]}>
								<Input maxLength={256} placeholder="如 qwen2.5-72b / deepseek-chat" />
							</Form.Item>
						</Col>
					</Row>
					<Row gutter={12}>
						<Col span={12}>
							<Form.Item
								name="authHeader"
								label="鉴权请求头"
								extra="默认 Authorization；如网关另有要求可填 api-key、X-API-Key 等"
							>
								<Input placeholder="Authorization" maxLength={64} />
							</Form.Item>
						</Col>
						<Col span={12}>
							<Form.Item
								name="authPrefix"
								label="密钥前缀（留空表示原样发送）"
								extra="默认 Bearer；若密钥本身无需前缀，直接清空即可"
							>
								<Input placeholder="Bearer（留空即不加前缀）" maxLength={64} />
							</Form.Item>
						</Col>
					</Row>
					<Form.Item name="apiKey" label="访问密钥（不限格式，无鉴权接口可留空；编辑留空保留原密钥）">
						<Input.Password autoComplete="off" placeholder="粘贴任意格式的接口密钥" />
					</Form.Item>
					{editingModel && models.find((m) => m.id === editingModel)?.hasApiKey && (
						<Form.Item name="clearApiKey" valuePropName="checked" style={{ marginTop: -12 }}>
							<Checkbox>清除已保存的访问密钥（切换为无鉴权调用）</Checkbox>
						</Form.Item>
					)}
					<Row gutter={12}>
						<Col span={12}>
							<Form.Item name="timeoutMs" label="请求超时（毫秒）">
								<InputNumber min={1000} max={120000} style={{ width: "100%" }} placeholder="默认 30000" />
							</Form.Item>
						</Col>
					</Row>
					<Form.Item name="caCertPem" label="自签证书（可选；编辑留空保留原证书）">
						<Input.TextArea rows={3} placeholder="-----BEGIN CERTIFICATE----- ..." />
					</Form.Item>
					{editingModel && models.find((m) => m.id === editingModel)?.hasCustomCa && (
						<Form.Item name="clearCaCert" valuePropName="checked" style={{ marginTop: -12 }}>
							<Checkbox>清除已保存的自签证书</Checkbox>
						</Form.Item>
					)}
				</Form>
			</Modal>

			<Modal
				title={editingUser ? `编辑账号与权限 · ${editingUser.username}` : "新增管理员 / 普通用户账号"}
				open={userModalOpen}
				width={760}
				onCancel={() => setUserModalOpen(false)}
				onOk={() => void saveUser()}
				okText={editingUser ? "保存修改" : "创建账号"}
				confirmLoading={busy}
			>
				<Form form={userForm} layout="vertical">
					<Row gutter={12}>
						<Col span={12}>
							<Form.Item
								name="username"
								label="登录用户名"
								rules={[
									{ required: true, message: "请输入用户名" },
									{ pattern: /^[A-Za-z0-9_.-]{1,40}$/, message: "仅支持 1–40 位字母、数字、_ . -" },
								]}
							>
								<Input disabled={editingUser !== null} placeholder="如 sec_ops_01" />
							</Form.Item>
						</Col>
						<Col span={12}>
							<Form.Item name="displayName" label="人员姓名 / 显示名称">
								<Input maxLength={80} placeholder="如 张三（安全运维）" />
							</Form.Item>
						</Col>
					</Row>
					<Row gutter={12}>
						<Col span={12}>
							<Form.Item
								name="password"
								label={editingUser ? "重置口令（留空则不修改，至少 12 位）" : "初始口令（至少 12 位）"}
								rules={
									editingUser
										? [{ min: 12, message: "新口令至少 12 位" }]
										: [
												{ required: true, message: "请输入至少 12 位口令" },
												{ min: 12, message: "口令长度不能少于 12 位" },
											]
								}
							>
								<Input.Password autoComplete="new-password" placeholder="至少 12 位高强度口令" />
							</Form.Item>
						</Col>
						<Col span={12}>
							<Form.Item name="role" label="账号角色" rules={[{ required: true }]}>
								<Select
									options={[
										{ value: "user", label: "普通用户（按需勾选下方功能权限）" },
										{ value: "admin", label: "管理员（拥有全部业务与用户管理权限）" },
									]}
								/>
							</Form.Item>
						</Col>
					</Row>
					<Form.Item name="enabled" label="账号启用状态" valuePropName="checked">
						<Switch checkedChildren="启用" unCheckedChildren="停用" />
					</Form.Item>

					{watchedUserRole === "admin" ? (
						<Alert
							type="info"
							showIcon
							title="管理员角色自动拥有全部菜单、操作按钮、删除控制、全部资产与组件可见性以及「用户与权限」管理能力。"
						/>
					) : (
						<Space orientation="vertical" size="middle" style={{ width: "100%" }}>
							<div>
								<Space wrap style={{ marginBottom: 12 }}>
									<Typography.Text strong>功能菜单与按钮分权：</Typography.Text>
									{permissionPresets.map((preset) => (
										<Button
											key={preset.name}
											size="small"
											onClick={() => userForm.setFieldValue("permissions", preset.permissions)}
										>
											套用「{preset.name}」
										</Button>
									))}
									<Button size="small" onClick={() => userForm.setFieldValue("permissions", nonAdminPermissionKeys)}>
										全选可用项
									</Button>
									<Button size="small" onClick={() => userForm.setFieldValue("permissions", [])}>
										清空
									</Button>
								</Space>
								<Form.Item name="permissions" style={{ marginBottom: 0 }}>
									<Checkbox.Group style={{ width: "100%" }}>
										<Space orientation="vertical" size="small" style={{ width: "100%" }}>
											{permissionGroups.map((group) => (
												<Card key={group.group} size="small" title={group.group}>
													<Row gutter={[8, 8]}>
														{group.items.map((item) => (
															<Col xs={24} sm={12} key={item.key}>
																<Checkbox value={item.key} disabled={ADMIN_ONLY_PERMISSIONS.has(item.key)}>
																	{item.label}
																</Checkbox>
															</Col>
														))}
													</Row>
												</Card>
											))}
										</Space>
									</Checkbox.Group>
								</Form.Item>
							</div>
							<Card size="small" title="分配可见资产与组件（数据范围隔离）">
								<Typography.Text type="secondary" style={{ display: "block", marginBottom: 12, fontSize: 12 }}>
									普通用户只能看到管理员显式分配的业务系统、主机资产及软件组件；不分配则无法查看任何资产明细。
								</Typography.Text>
								<Form.Item name="assignedSystemIds" label="分配可见业务系统与主机资产">
									<Select
										mode="multiple"
										allowClear
										placeholder="选择允许该用户查看的业务系统（支持多选）"
										options={assignableSystems.map((entry) => {
											const ips = entry.assets
												.map((a) => a.hostIp)
												.filter(Boolean)
												.join(", ");
											return {
												value: entry.system.id,
												label: `${entry.system.name}（${entry.system.code}${entry.system.department ? ` · ${entry.system.department}` : ""}${ips ? ` · IP: ${ips}` : ""}）`,
											};
										})}
									/>
								</Form.Item>
								<Form.Item
									name="assignedComponentIds"
									label="限定可见软件组件（可选；留空则可见所选系统的全部组件）"
									style={{ marginBottom: editingUser?.componentScopedSystemIds?.length ? 8 : 0 }}
								>
									<Select
										mode="multiple"
										allowClear
										placeholder="按需勾选具体软件组件（留空代表不限制所选系统下的组件）"
										options={assignableSystems
											.filter(
												(entry) => !watchedAssignedSystems?.length || watchedAssignedSystems.includes(entry.system.id),
											)
											.flatMap((entry) =>
												entry.components.map((comp) => ({
													value: comp.id,
													label: `[${entry.system.name}] ${comp.name}@${comp.version} (${comp.ecosystem})`,
												})),
											)}
									/>
								</Form.Item>
								{Boolean(editingUser?.componentScopedSystemIds?.length) && (
									<Form.Item name="clearPrunedComponentScopes" valuePropName="checked" style={{ marginBottom: 0 }}>
										<Checkbox>
											解除已保留的组件级限定（当前有 {editingUser?.componentScopedSystemIds?.length}{" "}
											套系统曾限定到组件；默认保持组件级受限以防组件删除后自动扩大为整系统访问）
										</Checkbox>
									</Form.Item>
								)}
							</Card>
						</Space>
					)}
				</Form>
			</Modal>
		</Space>
	);
}
