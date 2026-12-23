import { CloudDownloadOutlined, EditOutlined, TeamOutlined } from "@ant-design/icons";
import {
	Alert,
	Button,
	Card,
	Checkbox,
	Divider,
	Input,
	Modal,
	Popconfirm,
	Select,
	Space,
	Switch,
	Table,
	Tag,
	Typography,
} from "antd";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { DownloadActionCard, UploadDropzone } from "../components/FileTransferUI.js";
import { ApiError, apiBinary, apiJson, apiPages, downloadBlob, postJson } from "../lib/api.js";
import {
	ALL_SBOM_SCOPES,
	ALL_SCOPE_OPTIONS,
	criticalityMeta,
	ecosystemLabel,
	envLabel,
	imChannelLabel,
	ownerRoleLabel,
	SYSTEM_CRITICALITY_OPTIONS,
	SYSTEM_ENV_OPTIONS,
} from "../lib/labels.js";
import {
	type ConsoleUserSession,
	hasUserPermission,
	isComponentRestricted as isSystemComponentRestricted,
} from "../shell/navigation.js";
import { createInventoryChildrenLoader } from "./inventory-children.js";

interface BusinessSystem {
	id: string;
	code: string;
	name: string;
	department: string;
	criticality: "core" | "important" | "normal";
	env: "prod" | "staging" | "test";
	techStack: string[];
	remark: string;
}
interface Owner {
	id: string;
	systemId: string;
	name: string;
	role: string;
	imChannel: string;
	imUserId: string;
	email: string;
	phone: string;
}
interface Asset {
	id: string;
	systemId: string;
	agentId: string | null;
	hostIp: string;
	hostname: string;
	osType: string;
	osArch: string;
}
interface Component {
	id: string;
	name: string;
	version: string;
	ecosystem: string;
	purl: string;
	installPath?: string;
	source: string;
	agentId: string | null;
	collectedAt: number;
}
interface AgentStatus {
	id: string;
	online: boolean;
}
interface PendingInventorySbomJob {
	reqId: string;
	systemId: string;
	agentId: string;
	storageKey: string;
}
interface InventorySbomJobDetail {
	job: { id: string; status: string; errorMessage: string | null };
	businessCommitted: boolean;
}
export function inventorySbomJobOutcome(
	detail: InventorySbomJobDetail,
): "pending" | "completed" | "unproven" | "failed" {
	if (detail.job.status === "completed") return detail.businessCommitted ? "completed" : "unproven";
	if (detail.job.status === "failed" || detail.job.status === "cancelled_revoked") return "failed";
	return "pending";
}
interface CampaignOption {
	id: string;
	title: string;
}
interface InventoryIssueFinding {
	systemId: string;
	noticeFilename: string;
	noticeFormat: string;
	campaignId: string | null;
	campaignTitle: string;
	riskType: string;
	componentId: string | null;
	componentName: string;
	componentVersion: string;
	versionRule: string;
	basis: string;
	matchMode: string;
	confidence: number | null;
	decisionStatus: string;
	remediationStatus: string;
}
interface SystemIssueSummary {
	system: BusinessSystem;
	findings: InventoryIssueFinding[];
	hasIssues: boolean;
	issueAppsText: string;
	noticeSourcesText: string;
	basisSummary: string;
}
interface InventoryIssueReport {
	systems: SystemIssueSummary[];
	findings: InventoryIssueFinding[];
}
interface SystemUserAssignment {
	userId: string;
	username: string;
	displayName: string;
	enabled: boolean;
	assigned: boolean;
	componentIds: string[];
}

const scopes = ALL_SCOPE_OPTIONS;

export function InventoryPage({ currentUser }: { currentUser?: ConsoleUserSession | undefined }) {
	const isAdmin = !currentUser || currentUser.role === "admin";
	const canWrite = hasUserPermission(currentUser, "inventory:write");
	const canDelete = hasUserPermission(currentUser, "inventory:delete");
	const isComponentRestricted = (systemId: string): boolean => isSystemComponentRestricted(currentUser, systemId);
	const [systems, setSystems] = useState<BusinessSystem[]>([]);
	const [campaigns, setCampaigns] = useState<CampaignOption[]>([]);
	const [campaignFilter, setCampaignFilter] = useState<string>("");
	const [issueReport, setIssueReport] = useState<InventoryIssueReport>({ systems: [], findings: [] });
	const [selected, setSelected] = useState("");
	const [owners, setOwners] = useState<Owner[]>([]);
	const [assets, setAssets] = useState<Asset[]>([]);
	const [components, setComponents] = useState<Component[]>([]);
	const [agents, setAgents] = useState<AgentStatus[]>([]);
	const [systemDraft, setSystemDraft] = useState<{
		code: string;
		name: string;
		department: string;
		criticality: "core" | "important" | "normal";
		env: "prod" | "staging" | "test";
		techStack: string;
	}>({ code: "", name: "", department: "", criticality: "important", env: "prod", techStack: "" });
	const [editingSystem, setEditingSystem] = useState<BusinessSystem | null>(null);
	const [editDraft, setEditDraft] = useState<{
		name: string;
		department: string;
		criticality: "core" | "important" | "normal";
		env: "prod" | "staging" | "test";
		techStack: string;
		remark: string;
	}>({ name: "", department: "", criticality: "important", env: "prod", techStack: "", remark: "" });
	const [ownerDraft, setOwnerDraft] = useState({ name: "", role: "primary", imChannel: "feishu", imUserId: "" });
	const [assetDraft, setAssetDraft] = useState({ hostname: "", hostIp: "", agentId: "" });
	const [collectAgent, setCollectAgent] = useState("");
	const [collectScopes, setCollectScopes] = useState<string[]>([...ALL_SBOM_SCOPES]);
	const [pendingSbomJob, setPendingSbomJob] = useState<PendingInventorySbomJob | null>(null);
	const [lastSbomFile, setLastSbomFile] = useState<{ name: string; size: number } | null>(null);
	const [assignSystem, setAssignSystem] = useState<BusinessSystem | null>(null);
	const [assignComponents, setAssignComponents] = useState<Component[]>([]);
	const [assignUsers, setAssignUsers] = useState<SystemUserAssignment[]>([]);
	const [assignBusy, setAssignBusy] = useState(false);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [info, setInfo] = useState("");
	const refreshGeneration = useRef(0);
	const issueGeneration = useRef(0);
	const childrenLoader = useRef<{
		load(systemId: string, componentsOnly: boolean): Promise<void>;
		clear(): void;
	} | null>(null);
	if (!childrenLoader.current) {
		childrenLoader.current = createInventoryChildrenLoader<Owner, Asset, Component>(
			apiPages,
			(rows) => {
				setOwners(rows.owners);
				setAssets(rows.assets);
				setComponents(rows.components);
			},
			(cause) => setError(cause instanceof Error ? cause.message : "资产明细加载失败"),
		);
	}

	const loadChildren = useCallback(
		async (systemId: string): Promise<void> => {
			await childrenLoader.current?.load(systemId, isSystemComponentRestricted(currentUser, systemId));
		},
		[currentUser],
	);

	const loadIssues = useCallback(async (selectedCampaign: string): Promise<void> => {
		const requestId = ++issueGeneration.current;
		const query = selectedCampaign ? `?campaignId=${encodeURIComponent(selectedCampaign)}` : "";
		const report = await apiJson<InventoryIssueReport>(`/api/inventory/issues${query}`);
		if (requestId === issueGeneration.current) setIssueReport(report);
	}, []);

	const refresh = useCallback(
		async (preferred: string, activeCampaign = campaignFilter): Promise<void> => {
			const requestId = ++refreshGeneration.current;
			const [reply, agentReply, campaignReply] = await Promise.all([
				apiPages<BusinessSystem>("/api/inventory/systems", "systems"),
				apiPages<AgentStatus>("/api/agents", "agents").catch(() => [] as AgentStatus[]),
				apiJson<{ campaigns: CampaignOption[] }>("/api/campaigns?limit=200").catch(() => ({ campaigns: [] })),
			]);
			if (requestId !== refreshGeneration.current) return;
			setSystems(reply);
			setAgents(agentReply);
			setCampaigns(campaignReply.campaigns);
			await loadIssues(activeCampaign);
			if (requestId !== refreshGeneration.current) return;
			const next = preferred && reply.some((item) => item.id === preferred) ? preferred : (reply[0]?.id ?? "");
			setSelected(next);
			setCollectAgent("");
			if (next) await loadChildren(next);
			else {
				childrenLoader.current?.clear();
			}
		},
		[campaignFilter, loadChildren, loadIssues],
	);

	useEffect(() => {
		void refresh("").catch((cause: unknown) => setError(cause instanceof Error ? cause.message : "资产台账加载失败"));
	}, [refresh]);

	useEffect(() => {
		if (!selected || typeof window === "undefined") return;
		const storageKey = `inventory-sbom-pending:${currentUser?.username ?? "admin"}:${selected}`;
		try {
			const saved = window.sessionStorage.getItem(storageKey);
			if (!saved) {
				setPendingSbomJob(null);
				return;
			}
			const parsed: unknown = JSON.parse(saved);
			if (
				parsed &&
				typeof parsed === "object" &&
				"reqId" in parsed &&
				typeof parsed.reqId === "string" &&
				/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(parsed.reqId) &&
				"agentId" in parsed &&
				typeof parsed.agentId === "string"
			) {
				setPendingSbomJob({ reqId: parsed.reqId, systemId: selected, agentId: parsed.agentId, storageKey });
			}
		} catch {
			// Private browsing may disable session storage; the server-side task ledger remains authoritative.
		}
	}, [selected, currentUser?.username]);

	useEffect(() => {
		if (!pendingSbomJob) return;
		let active = true;
		let timer: ReturnType<typeof setTimeout> | undefined;
		let missingCount = 0;
		let errorCount = 0;
		const clearStoredRequest = () => {
			try {
				window.sessionStorage.removeItem(pendingSbomJob.storageKey);
			} catch {
				// The task status is still visible in the server-side job ledger.
			}
		};
		const poll = async () => {
			try {
				const detail = await apiJson<InventorySbomJobDetail>(`/api/agent-jobs/${pendingSbomJob.reqId}`);
				if (!active) return;
				missingCount = 0;
				errorCount = 0;
				const outcome = inventorySbomJobOutcome(detail);
				if (outcome === "completed") {
					clearStoredRequest();
					setPendingSbomJob(null);
					if (selected === pendingSbomJob.systemId) {
						await loadChildren(pendingSbomJob.systemId);
						await loadIssues(campaignFilter);
					}
					if (active) setInfo(`检查端组件采集已完成，库存已刷新；任务号 ${pendingSbomJob.reqId}`);
					return;
				}
				if (outcome === "unproven") {
					setPendingSbomJob(null);
					setError(`任务 ${pendingSbomJob.reqId} 的业务提交尚未证实，请管理员对账，不能视为采集成功`);
					return;
				}
				if (outcome === "failed") {
					clearStoredRequest();
					setPendingSbomJob(null);
					setError(
						`检查端组件采集未完成（${detail.job.status}）：${detail.job.errorMessage ?? "请查看任务审计"}；任务号 ${pendingSbomJob.reqId}`,
					);
					return;
				}
			} catch (cause) {
				if (!active) return;
				if (cause instanceof ApiError && (cause.status === 401 || cause.status === 403)) {
					clearStoredRequest();
					setPendingSbomJob(null);
					setError("当前账号已无权查看该采集任务，请联系管理员");
					return;
				}
				if (cause instanceof ApiError && cause.status === 404) {
					missingCount += 1;
					if (missingCount >= 5) {
						setPendingSbomJob(null);
						setError(`任务 ${pendingSbomJob.reqId} 尚未确认入队，请用原参数重试；不会生成新任务号`);
						return;
					}
				} else {
					errorCount += 1;
					if (errorCount === 5) setError(`任务 ${pendingSbomJob.reqId} 查询暂时断联，后台任务仍保留`);
				}
			}
			timer = setTimeout(poll, 2_000);
		};
		timer = setTimeout(poll, 400);
		return () => {
			active = false;
			if (timer) clearTimeout(timer);
		};
	}, [pendingSbomJob, selected, campaignFilter, loadChildren, loadIssues]);

	const summaryBySystem = useMemo(
		() => new Map(issueReport.systems.map((entry) => [entry.system.id, entry])),
		[issueReport.systems],
	);

	async function act(action: () => Promise<void>): Promise<void> {
		setBusy(true);
		setError("");
		setInfo("");
		try {
			await action();
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "操作失败");
		} finally {
			setBusy(false);
		}
	}

	async function exportExcel(scopeSystemId?: string): Promise<void> {
		await act(async () => {
			const params = new URLSearchParams();
			if (campaignFilter) params.set("campaignId", campaignFilter);
			if (scopeSystemId) params.set("systemId", scopeSystemId);
			const query = params.toString() ? `?${params.toString()}` : "";
			const blob = await apiBinary(`/api/inventory/export${query}`);
			const filename = scopeSystemId
				? `asset-sbom-issues-${scopeSystemId}.xlsx`
				: campaignFilter
					? `asset-sbom-issues-${campaignFilter}.xlsx`
					: "lingjing-asset-sbom-issues.xlsx";
			downloadBlob(blob, filename);
			setInfo(
				`已导出资产与 Word/PDF 问题明细表格（${filename}），包含「资产问题总览」「问题应用与版本明细」「全部组件明细」三个工作表`,
			);
		});
	}

	async function createSystem(): Promise<void> {
		await act(async () => {
			const created = await postJson<BusinessSystem>("/api/inventory/systems", {
				code: systemDraft.code.trim(),
				name: systemDraft.name.trim(),
				department: systemDraft.department.trim(),
				criticality: systemDraft.criticality,
				env: systemDraft.env,
				techStack: systemDraft.techStack
					.split(/[，,\n]/)
					.map((part) => part.trim())
					.filter(Boolean),
			});
			setSystemDraft({ code: "", name: "", department: "", criticality: "important", env: "prod", techStack: "" });
			await refresh(created.id);
			setInfo(`业务系统已保存（${criticalityMeta(created.criticality).label}）`);
		});
	}
	function openEditSystemModal(row: BusinessSystem): void {
		setEditingSystem(row);
		setEditDraft({
			name: row.name,
			department: row.department,
			criticality: row.criticality,
			env: row.env,
			techStack: row.techStack.join(", "),
			remark: row.remark ?? "",
		});
	}
	async function saveEditSystem(): Promise<void> {
		if (!editingSystem) return;
		await act(async () => {
			const updated = await postJson<BusinessSystem>(
				`/api/inventory/systems/${encodeURIComponent(editingSystem.id)}`,
				{
					name: editDraft.name.trim(),
					department: editDraft.department.trim(),
					criticality: editDraft.criticality,
					env: editDraft.env,
					techStack: editDraft.techStack
						.split(/[，,\n]/)
						.map((part) => part.trim())
						.filter(Boolean),
					remark: editDraft.remark,
				},
				"PATCH",
			);
			setEditingSystem(null);
			await refresh(updated.id);
			setInfo(`已更新「${updated.name}」（${criticalityMeta(updated.criticality).label} · ${envLabel(updated.env)}）`);
		});
	}
	async function createOwner(): Promise<void> {
		if (!selected) return;
		await act(async () => {
			await postJson(`/api/inventory/systems/${encodeURIComponent(selected)}/owners`, ownerDraft);
			await loadChildren(selected);
			setOwnerDraft({ name: "", role: "primary", imChannel: "feishu", imUserId: "" });
			setInfo("责任人 IM 账号已绑定");
		});
	}
	async function createAsset(): Promise<void> {
		if (!selected) return;
		await act(async () => {
			await postJson(`/api/inventory/systems/${encodeURIComponent(selected)}/assets`, {
				hostname: assetDraft.hostname.trim(),
				hostIp: assetDraft.hostIp.trim(),
				agentId: assetDraft.agentId.trim() || null,
			});
			await loadChildren(selected);
			setAssetDraft({ hostname: "", hostIp: "", agentId: "" });
			setInfo("主机映射已保存");
		});
	}
	async function remove(path: string, message: string): Promise<void> {
		await act(async () => {
			await apiJson(path, { method: "DELETE" });
			await refresh(selected);
			setInfo(message);
		});
	}
	async function downloadSbomTemplate(): Promise<void> {
		await act(async () => {
			const blob = await apiBinary("/api/inventory/sbom-template");
			downloadBlob(blob, "软件组件清单导入模板.xlsx");
			setInfo(
				"已下载标准 Excel 导入模板（软件组件清单导入模板.xlsx），按表头填写组件、中间件、框架与版本后可直接上传导入",
			);
		});
	}
	async function importSbom(file: File): Promise<void> {
		if (!selected) return;
		await act(async () => {
			if (!/\.(?:xlsx|csv|json)$/i.test(file.name) || file.size > 32 * 1024 * 1024)
				throw new Error("请选择不超过 32 MB 的 Excel (.xlsx)、CSV (.csv) 表格或标准组件清单 (.json) 文件");
			const targetUrl = `/api/inventory/systems/${encodeURIComponent(selected)}/sbom`;
			let result: { components: Component[] };
			if (/\.json$/i.test(file.name)) {
				const parsed: unknown = JSON.parse(await file.text());
				result = await postJson<{ components: Component[] }>(targetUrl, parsed);
			} else {
				const contentType = /\.csv$/i.test(file.name)
					? "text/csv; charset=utf-8"
					: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
				result = await apiJson<{ components: Component[] }>(targetUrl, {
					method: "POST",
					headers: {
						"Content-Type": contentType,
						"X-Filename": encodeURIComponent(file.name),
					},
					body: file,
				});
			}
			setLastSbomFile({ name: file.name, size: file.size });
			await loadChildren(selected);
			await loadIssues(campaignFilter);
			setInfo(`已成功导入 ${result.components.length} 条组件/中间件清单记录`);
		});
	}
	async function collectSbom(): Promise<void> {
		if (!selected) return;
		await act(async () => {
			if (!collectAgent) throw new Error("请先选择已关联的检查端");
			if (!collectScopes.length) throw new Error("至少选择一个采集范围");
			if (!globalThis.crypto?.randomUUID) throw new Error("浏览器安全随机数不可用，无法保证任务重试幂等");
			const storageKey = `inventory-sbom-pending:${currentUser?.username ?? "admin"}:${selected}`;
			const payload = JSON.stringify({ systemId: selected, agentId: collectAgent, scopes: collectScopes });
			let requestId: string = globalThis.crypto.randomUUID();
			try {
				const prior = window.sessionStorage.getItem(storageKey);
				if (prior) {
					const saved: unknown = JSON.parse(prior);
					if (
						saved &&
						typeof saved === "object" &&
						"payload" in saved &&
						saved.payload === payload &&
						"reqId" in saved &&
						typeof saved.reqId === "string" &&
						/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(saved.reqId)
					)
						requestId = saved.reqId;
				}
				window.sessionStorage.setItem(storageKey, JSON.stringify({ payload, agentId: collectAgent, reqId: requestId }));
			} catch {
				// Without browser storage, this tab still uses one requestId and the server enforces payload identity.
			}
			const result = await postJson<{ reqId: string; status: string; queued: boolean; jobUrl: string }>(
				`/api/inventory/systems/${encodeURIComponent(selected)}/sbom/collect`,
				{
					agentId: collectAgent,
					scopes: collectScopes,
					requestId,
				},
			);
			if (result.reqId !== requestId || result.jobUrl !== `/api/agent-jobs/${requestId}`)
				throw new Error("管理端返回的采集任务标识不一致，不能确认已入队");
			setPendingSbomJob({ reqId: requestId, systemId: selected, agentId: collectAgent, storageKey });
			setInfo("");
		});
	}
	async function openAssignModal(system: BusinessSystem): Promise<void> {
		setAssignSystem(system);
		setAssignBusy(true);
		setError("");
		try {
			const reply = await apiJson<{
				systemId: string;
				components: Component[];
				users: SystemUserAssignment[];
			}>(`/api/inventory/systems/${encodeURIComponent(system.id)}/assignments`);
			setAssignComponents(reply.components);
			setAssignUsers(reply.users);
		} catch (cause) {
			setAssignSystem(null);
			setError(cause instanceof Error ? cause.message : "加载资产分配信息失败");
		} finally {
			setAssignBusy(false);
		}
	}
	async function saveAssignments(): Promise<void> {
		if (!assignSystem) return;
		setAssignBusy(true);
		setError("");
		try {
			await postJson(
				`/api/inventory/systems/${encodeURIComponent(assignSystem.id)}/assignments`,
				{
					assignments: assignUsers
						.filter((u) => u.assigned)
						.map((u) => ({
							userId: u.userId,
							componentIds: u.componentIds,
						})),
				},
				"PUT",
			);
			setInfo(`已更新「${assignSystem.name}」的普通用户可见资产与组件分配`);
			setAssignSystem(null);
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "保存资产分配失败");
		} finally {
			setAssignBusy(false);
		}
	}

	const current = systems.find((system) => system.id === selected);
	const currentSummary = current ? summaryBySystem.get(current.id) : undefined;
	const currentFindings = currentSummary?.findings ?? [];

	return (
		<Space orientation="vertical" size="large" style={{ width: "100%" }}>
			<div>
				<Typography.Title level={2} style={{ marginBottom: 4 }}>
					业务系统与组件资产台账
				</Typography.Title>
				<Typography.Text type="secondary">
					统一维护业务系统、责任人、主机与软件组件，并支持导出 Word / PDF 问题标注表格。
				</Typography.Text>
			</div>
			{error ? <Alert type="error" showIcon title={error} /> : null}
			{info ? <Alert type="success" showIcon title={info} /> : null}

			<DownloadActionCard
				kind="excel"
				title="导出资产与 Word / PDF 问题明细表格"
				description="自动标注来源通知（Word / PDF）、识别依据、存在问题的应用名称与版本号、组件标识及整改状态。"
				badges={[
					`已纳管系统 ${systems.length} 套`,
					`识别问题 ${issueReport.findings.length} 项`,
					"Excel 表格 (.xlsx · 3 个工作表)",
				]}
				buttonLabel="导出全部明细"
				loading={busy}
				onDownload={() => void exportExcel()}
				extra={
					<>
						<Select
							aria-label="按排查专项筛选导出"
							allowClear
							style={{ minWidth: 220 }}
							placeholder="全部 Word / PDF 专项"
							value={campaignFilter || undefined}
							options={campaigns.map((item) => ({ label: item.title, value: item.id }))}
							onChange={(value: string | undefined) => {
								const next = value ?? "";
								setCampaignFilter(next);
								void loadIssues(next).catch((cause: unknown) =>
									setError(cause instanceof Error ? cause.message : "加载问题标注失败"),
								);
							}}
						/>
						{current && (
							<Button icon={<CloudDownloadOutlined />} loading={busy} onClick={() => void exportExcel(current.id)}>
								仅导出当前系统
							</Button>
						)}
					</>
				}
			/>

			{canWrite && (
				<Card
					title="新增业务系统"
					extra={
						<Button onClick={() => void refresh(selected)} loading={busy}>
							刷新
						</Button>
					}
				>
					<Space wrap>
						<Input
							aria-label="系统编码"
							placeholder="系统编码"
							value={systemDraft.code}
							onChange={(event) => setSystemDraft((draft) => ({ ...draft, code: event.target.value }))}
						/>
						<Input
							aria-label="系统名称"
							placeholder="系统名称"
							value={systemDraft.name}
							onChange={(event) => setSystemDraft((draft) => ({ ...draft, name: event.target.value }))}
						/>
						<Input
							aria-label="所属部门"
							placeholder="所属部门"
							value={systemDraft.department}
							onChange={(event) => setSystemDraft((draft) => ({ ...draft, department: event.target.value }))}
						/>
						<Select
							aria-label="系统级别"
							style={{ width: 132 }}
							value={systemDraft.criticality}
							options={[...SYSTEM_CRITICALITY_OPTIONS]}
							onChange={(value: "core" | "important" | "normal") =>
								setSystemDraft((draft) => ({ ...draft, criticality: value }))
							}
						/>
						<Select
							aria-label="部署环境"
							style={{ width: 120 }}
							value={systemDraft.env}
							options={[...SYSTEM_ENV_OPTIONS]}
							onChange={(value: "prod" | "staging" | "test") => setSystemDraft((draft) => ({ ...draft, env: value }))}
						/>
						<Input
							aria-label="技术栈"
							placeholder="技术栈，逗号分隔"
							value={systemDraft.techStack}
							onChange={(event) => setSystemDraft((draft) => ({ ...draft, techStack: event.target.value }))}
						/>
						<Button type="primary" loading={busy} onClick={() => void createSystem()}>
							保存系统
						</Button>
					</Space>
				</Card>
			)}

			{!isAdmin && systems.length === 0 && (
				<Alert
					type="info"
					showIcon
					title="当前账号暂未分配可见资产与组件"
					description="请联系管理员在「资产与组件」或「系统设置 → 用户与权限」中将对应业务系统与软件组件分配给您后即可查看。"
				/>
			)}
			<Card
				title="系统台账"
				extra={
					!canWrite && (
						<Button onClick={() => void refresh(selected)} loading={busy}>
							刷新
						</Button>
					)
				}
			>
				<Table
					rowKey="id"
					size="small"
					pagination={false}
					dataSource={systems}
					columns={[
						{
							title: "系统",
							render: (_: unknown, row: BusinessSystem) => (
								<Button
									type="link"
									onClick={() => {
										refreshGeneration.current += 1;
										setSelected(row.id);
										setCollectAgent("");
										void loadChildren(row.id);
									}}
								>
									{row.name}
								</Button>
							),
						},
						{ title: "编码", dataIndex: "code" },
						{ title: "部门", dataIndex: "department" },
						{
							title: "级别（核心 / 重要 / 非核心）",
							dataIndex: "criticality",
							width: 170,
							render: (value: "core" | "important" | "normal") => {
								const meta = criticalityMeta(value);
								return <Tag color={meta.color}>{meta.label}</Tag>;
							},
						},
						{ title: "环境", dataIndex: "env", render: (value: string) => envLabel(value) },
						{
							title: "识别问题与问题版本",
							key: "issues",
							render: (_: unknown, row: BusinessSystem) => {
								const summary = summaryBySystem.get(row.id);
								if (!summary?.hasIssues) return <Tag color="green">未发现问题</Tag>;
								return (
									<Space orientation="vertical" size={2}>
										<Tag color="red">识别出 {summary.findings.length} 项问题</Tag>
										<Typography.Text type="secondary" style={{ fontSize: 12 }}>
											{summary.issueAppsText}
										</Typography.Text>
									</Space>
								);
							},
						},
						...(isAdmin || canWrite || canDelete
							? [
									{
										title: "操作",
										render: (_: unknown, row: BusinessSystem) => (
											<Space wrap>
												{canWrite && !isComponentRestricted(row.id) && (
													<Button size="small" icon={<EditOutlined />} onClick={() => openEditSystemModal(row)}>
														编辑
													</Button>
												)}
												{isAdmin && (
													<Button size="small" icon={<TeamOutlined />} onClick={() => void openAssignModal(row)}>
														分配用户
													</Button>
												)}
												{canDelete && !isComponentRestricted(row.id) && (
													<Popconfirm
														title="删除业务系统将同时删除其责任人、主机与组件清单，确认继续？"
														onConfirm={() =>
															void remove(`/api/inventory/systems/${encodeURIComponent(row.id)}`, "业务系统已删除")
														}
													>
														<Button danger size="small">
															删除
														</Button>
													</Popconfirm>
												)}
											</Space>
										),
									},
								]
							: []),
					]}
				/>
			</Card>

			{current ? (
				<>
					{currentFindings.length > 0 && (
						<Card
							title={`${current.name} · 根据 Word / PDF 识别出的问题、依据与问题版本号`}
							extra={<Tag color="red">{currentFindings.length} 项</Tag>}
						>
							<Table
								rowKey={(row) =>
									`${row.campaignId ?? row.noticeFilename}-${row.componentName}-${row.componentVersion}-${row.matchMode}`
								}
								size="small"
								pagination={false}
								dataSource={currentFindings}
								columns={[
									{
										title: "来源文档 / 专项",
										key: "source",
										render: (_: unknown, row: InventoryIssueFinding) => (
											<div>
												<div>
													{row.noticeFormat && <Tag color="blue">{row.noticeFormat.toUpperCase()}</Tag>}
													{row.noticeFilename}
												</div>
												<Typography.Text type="secondary" style={{ fontSize: 12 }}>
													{row.campaignTitle}
												</Typography.Text>
											</div>
										),
									},
									{
										title: "问题应用与版本号",
										key: "component",
										render: (_: unknown, row: InventoryIssueFinding) => (
											<Space size={4} wrap>
												<strong>{row.componentName}</strong>
												<Tag color="red">{row.componentVersion}</Tag>
												{row.versionRule && <Tag color="orange">规则: {row.versionRule}</Tag>}
											</Space>
										),
									},
									{ title: "识别依据", dataIndex: "basis" },
									{
										title: "确认 / 整改状态",
										key: "status",
										render: (_: unknown, row: InventoryIssueFinding) => (
											<div>
												<Tag color="volcano">{row.decisionStatus}</Tag>
												<div style={{ fontSize: 12, color: "#64748b", marginTop: 4 }}>{row.remediationStatus}</div>
											</div>
										),
									},
								]}
							/>
						</Card>
					)}

					{!isComponentRestricted(current.id) && (
						<>
							<Card title={`${current.name} · 责任人与通知账号`}>
								{canWrite && (
									<>
										<Space wrap>
											<Input
												aria-label="责任人姓名"
												placeholder="姓名"
												value={ownerDraft.name}
												onChange={(event) => setOwnerDraft((draft) => ({ ...draft, name: event.target.value }))}
											/>
											<Select
												aria-label="责任人角色"
												style={{ width: 130 }}
												value={ownerDraft.role}
												onChange={(value: string) => setOwnerDraft((draft) => ({ ...draft, role: value }))}
												options={[
													{ label: "运维负责人", value: "primary" },
													{ label: "备用负责人", value: "backup" },
													{ label: "安全接口人", value: "sec_liaison" },
													{ label: "主负责人", value: "owner" },
												]}
											/>
											<Select
												aria-label="通知渠道"
												style={{ width: 120 }}
												value={ownerDraft.imChannel}
												onChange={(value: string) => setOwnerDraft((draft) => ({ ...draft, imChannel: value }))}
												options={[
													{ label: "飞书", value: "feishu" },
													{ label: "钉钉", value: "dingtalk" },
													{ label: "企业微信", value: "wecom" },
													{ label: "邮箱", value: "email" },
												]}
											/>
											<Input
												aria-label="通知账号标识"
												placeholder="接收人账号标识"
												value={ownerDraft.imUserId}
												onChange={(event) => setOwnerDraft((draft) => ({ ...draft, imUserId: event.target.value }))}
											/>
											<Button loading={busy} onClick={() => void createOwner()}>
												绑定责任人
											</Button>
										</Space>
										<Divider />
									</>
								)}
								<Table
									rowKey="id"
									size="small"
									pagination={false}
									dataSource={owners}
									columns={[
										{ title: "姓名", dataIndex: "name" },
										{ title: "角色", dataIndex: "role", render: (value: string) => ownerRoleLabel(value) },
										{
											title: "通知渠道与账号",
											render: (_: unknown, row: Owner) => `${imChannelLabel(row.imChannel)} · ${row.imUserId}`,
										},
										...(canDelete
											? [
													{
														title: "操作",
														render: (_: unknown, row: Owner) => (
															<Popconfirm
																title="确认解绑？"
																onConfirm={() =>
																	void remove(`/api/inventory/owners/${encodeURIComponent(row.id)}`, "责任人已解绑")
																}
															>
																<Button danger size="small">
																	解绑
																</Button>
															</Popconfirm>
														),
													},
												]
											: []),
									]}
								/>
							</Card>
							<Card title="主机与灵镜探针映射">
								{canWrite && (
									<>
										<Space wrap>
											<Input
												aria-label="主机名"
												placeholder="主机名"
												value={assetDraft.hostname}
												onChange={(event) => setAssetDraft((draft) => ({ ...draft, hostname: event.target.value }))}
											/>
											<Input
												aria-label="主机 IP"
												placeholder="内网 IP"
												value={assetDraft.hostIp}
												onChange={(event) => setAssetDraft((draft) => ({ ...draft, hostIp: event.target.value }))}
											/>
											<Input
												aria-label="灵镜探针 ID"
												placeholder="已登记灵镜探针 ID（可选）"
												value={assetDraft.agentId}
												onChange={(event) => setAssetDraft((draft) => ({ ...draft, agentId: event.target.value }))}
											/>
											<Button loading={busy} onClick={() => void createAsset()}>
												添加主机
											</Button>
										</Space>
										<Divider />
									</>
								)}
								<Table
									rowKey="id"
									size="small"
									pagination={false}
									dataSource={assets}
									columns={[
										{ title: "主机", dataIndex: "hostname" },
										{ title: "IP", dataIndex: "hostIp" },
										{ title: "灵镜探针", dataIndex: "agentId", render: (value: string | null) => value ?? "未绑定" },
										...(canDelete
											? [
													{
														title: "操作",
														render: (_: unknown, row: Asset) => (
															<Popconfirm
																title="确认删除该主机映射？"
																onConfirm={() =>
																	void remove(`/api/inventory/assets/${encodeURIComponent(row.id)}`, "主机映射已删除")
																}
															>
																<Button danger size="small">
																	删除
																</Button>
															</Popconfirm>
														),
													},
												]
											: []),
									]}
								/>
							</Card>
						</>
					)}
					<Card
						title="软件组件清单导入与实时采集"
						extra={
							<Button icon={<CloudDownloadOutlined />} loading={busy} onClick={() => void downloadSbomTemplate()}>
								下载表格导入模板 (.xlsx)
							</Button>
						}
					>
						<Space orientation="vertical" style={{ width: "100%" }}>
							{canWrite && !isComponentRestricted(current.id) && (
								<>
									<UploadDropzone
										compact
										title="拖拽 Excel / CSV 组件清单表格到此导入，或点击选择文件"
										subtitle="支持按模板填写的 Excel (.xlsx) 或 CSV (.csv) 表格批量导入中间件、框架、组件与补丁清单（同时兼容 CycloneDX / SPDX .json）"
										formats={["Excel 表格 (.xlsx)", "CSV 表格 (.csv)", "兼容 JSON (.json)"]}
										accept=".xlsx,.csv,.json,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet,text/csv,application/json"
										maxSizeLabel="最大 32 MB"
										inputAriaLabel="导入组件清单"
										loading={busy}
										selectedFileName={lastSbomFile?.name}
										selectedFileSize={lastSbomFile?.size}
										onSelectFile={(file) => void importSbom(file)}
									/>
									<Space wrap>
										<Select
											aria-label="采集终端"
											style={{ minWidth: 230 }}
											placeholder="选择已绑定终端（离线可排队）"
											value={collectAgent || null}
											onChange={(value: string) => setCollectAgent(value)}
											options={assets
												.filter((asset) => asset.agentId)
												.map((asset) => ({
													value: asset.agentId ?? "",
													label: `${asset.hostname || asset.hostIp} · ${asset.agentId}${agents.some((agent) => agent.id === asset.agentId && agent.online) ? "" : " · 离线待排队"}`,
												}))}
										/>
										<Checkbox.Group
											aria-label="组件采集范围"
											value={collectScopes}
											onChange={(values) => setCollectScopes(values.map(String))}
											options={scopes}
										/>
										<Button
											type="primary"
											ghost
											loading={busy}
											disabled={pendingSbomJob !== null}
											onClick={() => void collectSbom()}
										>
											实时采集组件
										</Button>
									</Space>
									{pendingSbomJob && pendingSbomJob.systemId === current.id ? (
										<Alert
											type="info"
											showIcon
											title={`检查端采集已入队或执行中；任务号 ${pendingSbomJob.reqId}。仅收到库存提交确认后才显示成功。`}
										/>
									) : null}
								</>
							)}
							<Table
								rowKey="id"
								size="small"
								pagination={{ pageSize: 10 }}
								dataSource={components}
								columns={[
									{ title: "组件名称", dataIndex: "name" },
									{ title: "版本号", dataIndex: "version", width: 130 },
									{
										title: "类型",
										dataIndex: "ecosystem",
										width: 145,
										render: (value: string) => <Tag color="blue">{ecosystemLabel(value)}</Tag>,
									},
									{
										title: "部署/安装路径",
										dataIndex: "installPath",
										ellipsis: true,
										render: (value: string | undefined) => value || "—",
									},
									{
										title: "采集方式",
										dataIndex: "source",
										width: 115,
										render: (value: string) =>
											value === "import_excel"
												? "Excel 表格导入"
												: value === "import_csv"
													? "CSV 表格导入"
													: value === "agent" || value.startsWith("agent_")
														? "终端采集"
														: value === "import" || value.startsWith("import_")
															? "清单导入"
															: value,
									},
									{ title: "组件标识", dataIndex: "purl", ellipsis: true },
									{
										title: "Word / PDF 问题标注",
										key: "issue",
										render: (_: unknown, comp: Component) => {
											const matched = currentFindings.filter(
												(f) =>
													f.componentId === comp.id ||
													(f.componentName.toLowerCase() === comp.name.toLowerCase() &&
														f.componentVersion.toLowerCase() === comp.version.toLowerCase()),
											);
											if (!matched.length) return <Tag color="green">正常</Tag>;
											return (
												<Space orientation="vertical" size={2}>
													<Tag color="red">命中问题（{matched[0]?.versionRule || matched[0]?.campaignTitle}）</Tag>
													<Typography.Text type="secondary" style={{ fontSize: 12 }}>
														{matched[0]?.basis}
													</Typography.Text>
												</Space>
											);
										},
									},
									{
										title: "采集时间",
										dataIndex: "collectedAt",
										render: (value: number) => new Date(value).toLocaleString("zh-CN"),
									},
									...(canDelete && !isComponentRestricted(current.id)
										? [
												{
													title: "操作",
													key: "action",
													width: 80,
													render: (_: unknown, comp: Component) => (
														<Popconfirm
															title={`确认删除组件「${comp.name}@${comp.version}」？`}
															onConfirm={() =>
																void remove(
																	`/api/inventory/components/${encodeURIComponent(comp.id)}`,
																	`组件「${comp.name}」已删除`,
																)
															}
														>
															<Button danger size="small">
																删除
															</Button>
														</Popconfirm>
													),
												},
											]
										: []),
								]}
							/>
						</Space>
					</Card>
				</>
			) : null}

			<Modal
				title={`编辑业务系统 · ${editingSystem?.name ?? ""}`}
				open={editingSystem !== null}
				width={560}
				onCancel={() => setEditingSystem(null)}
				onOk={() => void saveEditSystem()}
				confirmLoading={busy}
				okText="保存修改"
			>
				<Space orientation="vertical" size="middle" style={{ width: "100%" }}>
					<div>
						<Typography.Text type="secondary">系统名称</Typography.Text>
						<Input
							aria-label="编辑系统名称"
							style={{ marginTop: 4 }}
							value={editDraft.name}
							onChange={(event) => setEditDraft((draft) => ({ ...draft, name: event.target.value }))}
						/>
					</div>
					<div>
						<Typography.Text type="secondary">所属部门</Typography.Text>
						<Input
							aria-label="编辑所属部门"
							style={{ marginTop: 4 }}
							value={editDraft.department}
							onChange={(event) => setEditDraft((draft) => ({ ...draft, department: event.target.value }))}
						/>
					</div>
					<Space size="middle" wrap>
						<div>
							<Typography.Text type="secondary" style={{ display: "block", marginBottom: 4 }}>
								系统级别（核心 / 重要 / 非核心）
							</Typography.Text>
							<Select
								aria-label="编辑系统级别"
								style={{ width: 180 }}
								value={editDraft.criticality}
								options={[...SYSTEM_CRITICALITY_OPTIONS]}
								onChange={(value: "core" | "important" | "normal") =>
									setEditDraft((draft) => ({ ...draft, criticality: value }))
								}
							/>
						</div>
						<div>
							<Typography.Text type="secondary" style={{ display: "block", marginBottom: 4 }}>
								部署环境
							</Typography.Text>
							<Select
								aria-label="编辑部署环境"
								style={{ width: 160 }}
								value={editDraft.env}
								options={[...SYSTEM_ENV_OPTIONS]}
								onChange={(value: "prod" | "staging" | "test") => setEditDraft((draft) => ({ ...draft, env: value }))}
							/>
						</div>
					</Space>
					<div>
						<Typography.Text type="secondary">技术栈（逗号分隔）</Typography.Text>
						<Input
							aria-label="编辑技术栈"
							style={{ marginTop: 4 }}
							value={editDraft.techStack}
							onChange={(event) => setEditDraft((draft) => ({ ...draft, techStack: event.target.value }))}
						/>
					</div>
					<div>
						<Typography.Text type="secondary">备注</Typography.Text>
						<Input.TextArea
							aria-label="编辑备注"
							rows={2}
							style={{ marginTop: 4 }}
							value={editDraft.remark}
							onChange={(event) => setEditDraft((draft) => ({ ...draft, remark: event.target.value }))}
						/>
					</div>
				</Space>
			</Modal>
			<Modal
				title={`分配可见资产与组件 · ${assignSystem?.name ?? ""}`}
				open={assignSystem !== null}
				width={720}
				onCancel={() => setAssignSystem(null)}
				onOk={() => void saveAssignments()}
				confirmLoading={assignBusy}
				okText="保存分配"
			>
				<Space orientation="vertical" size="middle" style={{ width: "100%" }}>
					<Alert
						type="info"
						showIcon
						title="普通用户仅能查看管理员显式分配的业务系统与软件组件"
						description="勾选启用某位普通用户后，若下方「限定可见组件」留空，表示可见该系统全部组件；若勾选具体组件，则该用户仅可见所选组件及其问题明细。"
					/>
					{assignUsers.length === 0 ? (
						<Typography.Text type="secondary">
							当前暂无普通用户账号，请先在「系统设置 → 用户与权限」中添加普通用户。
						</Typography.Text>
					) : (
						<Table
							rowKey="userId"
							size="small"
							pagination={false}
							loading={assignBusy}
							dataSource={assignUsers}
							columns={[
								{
									title: "普通用户",
									key: "user",
									width: 180,
									render: (_: unknown, row: SystemUserAssignment) => (
										<Space orientation="vertical" size={0}>
											<strong>{row.displayName}</strong>
											<Typography.Text type="secondary" style={{ fontSize: 12 }}>
												{row.username}
												{!row.enabled ? "（已停用）" : ""}
											</Typography.Text>
										</Space>
									),
								},
								{
									title: "可见该资产",
									key: "assigned",
									width: 110,
									render: (_: unknown, row: SystemUserAssignment) => (
										<Switch
											checked={row.assigned}
											checkedChildren="可见"
											unCheckedChildren="不可见"
											onChange={(checked) =>
												setAssignUsers((list) =>
													list.map((item) =>
														item.userId === row.userId
															? { ...item, assigned: checked, componentIds: checked ? item.componentIds : [] }
															: item,
													),
												)
											}
										/>
									),
								},
								{
									title: "限定可见组件（留空表示该系统全部组件）",
									key: "components",
									render: (_: unknown, row: SystemUserAssignment) => (
										<Select
											mode="multiple"
											allowClear
											disabled={!row.assigned}
											style={{ width: "100%" }}
											placeholder={assignComponents.length ? "留空则可见该系统全部组件" : "该系统暂无已采集组件"}
											value={row.componentIds}
											onChange={(values: string[]) =>
												setAssignUsers((list) =>
													list.map((item) => (item.userId === row.userId ? { ...item, componentIds: values } : item)),
												)
											}
											options={assignComponents.map((comp) => ({
												value: comp.id,
												label: `${comp.name}@${comp.version} (${comp.ecosystem})`,
											}))}
										/>
									),
								},
							]}
						/>
					)}
				</Space>
			</Modal>
		</Space>
	);
}
