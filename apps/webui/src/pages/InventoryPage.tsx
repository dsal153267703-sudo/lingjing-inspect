import { Alert, Button, Card, Checkbox, Divider, Input, Popconfirm, Select, Space, Table, Tag, Typography } from "antd";
import { useCallback, useEffect, useState } from "react";
import { apiJson, apiPages, postJson } from "../lib/api.js";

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
	source: string;
	agentId: string | null;
	collectedAt: number;
}
interface AgentStatus {
	id: string;
	online: boolean;
}
const scopes = [
	{ value: "os_pkg", label: "系统软件包" },
	{ value: "java_jar", label: "JAR" },
	{ value: "python_pip", label: "Python" },
	{ value: "node_npm", label: "Node" },
	{ value: "ports_procs", label: "监听端口/进程" },
];

export function InventoryPage() {
	const [systems, setSystems] = useState<BusinessSystem[]>([]);
	const [selected, setSelected] = useState("");
	const [owners, setOwners] = useState<Owner[]>([]);
	const [assets, setAssets] = useState<Asset[]>([]);
	const [components, setComponents] = useState<Component[]>([]);
	const [agents, setAgents] = useState<AgentStatus[]>([]);
	const [systemDraft, setSystemDraft] = useState({ code: "", name: "", department: "", techStack: "" });
	const [ownerDraft, setOwnerDraft] = useState({ name: "", role: "primary", imChannel: "feishu", imUserId: "" });
	const [assetDraft, setAssetDraft] = useState({ hostname: "", hostIp: "", agentId: "" });
	const [collectAgent, setCollectAgent] = useState("");
	const [collectScopes, setCollectScopes] = useState<string[]>([
		"os_pkg",
		"java_jar",
		"python_pip",
		"node_npm",
		"ports_procs",
	]);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [info, setInfo] = useState("");

	const loadChildren = useCallback(async (systemId: string): Promise<void> => {
		const safe = encodeURIComponent(systemId);
		const [ownerReply, assetReply, componentReply] = await Promise.all([
			apiJson<{ owners: Owner[] }>(`/api/inventory/systems/${safe}/owners?limit=200`),
			apiJson<{ assets: Asset[] }>(`/api/inventory/systems/${safe}/assets?limit=200`),
			apiJson<{ components: Component[] }>(`/api/inventory/systems/${safe}/sbom?limit=200`),
		]);
		setOwners(ownerReply.owners);
		setAssets(assetReply.assets);
		setComponents(componentReply.components);
	}, []);
	const refresh = useCallback(
		async (preferred: string): Promise<void> => {
			const [reply, agentReply] = await Promise.all([
				apiPages<BusinessSystem>("/api/inventory/systems", "systems"),
				apiPages<AgentStatus>("/api/agents", "agents"),
			]);
			setSystems(reply);
			setAgents(agentReply);
			const next = preferred && reply.some((item) => item.id === preferred) ? preferred : (reply[0]?.id ?? "");
			setSelected(next);
			setCollectAgent("");
			if (next) await loadChildren(next);
			else {
				setOwners([]);
				setAssets([]);
				setComponents([]);
			}
		},
		[loadChildren],
	);
	useEffect(() => {
		void refresh("").catch((cause: unknown) => setError(cause instanceof Error ? cause.message : "资产台账加载失败"));
	}, [refresh]);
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
	async function createSystem(): Promise<void> {
		await act(async () => {
			const created = await postJson<BusinessSystem>("/api/inventory/systems", {
				code: systemDraft.code.trim(),
				name: systemDraft.name.trim(),
				department: systemDraft.department.trim(),
				techStack: systemDraft.techStack
					.split(/[，,\n]/)
					.map((part) => part.trim())
					.filter(Boolean),
			});
			setSystemDraft({ code: "", name: "", department: "", techStack: "" });
			await refresh(created.id);
			setInfo("业务系统已保存");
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
	async function importSbom(file: File): Promise<void> {
		if (!selected) return;
		await act(async () => {
			if (!/\.json$/i.test(file.name) || file.size > 32 * 1024 * 1024)
				throw new Error("请选择不超过 32 MiB 的 CycloneDX/SPDX JSON 文件");
			const parsed: unknown = JSON.parse(await file.text());
			const result = await postJson<{ components: Component[] }>(
				`/api/inventory/systems/${encodeURIComponent(selected)}/sbom`,
				parsed,
			);
			await loadChildren(selected);
			setInfo(`导入 ${result.components.length} 个 SBOM 组件`);
		});
	}
	async function collectSbom(): Promise<void> {
		if (!selected) return;
		await act(async () => {
			if (!collectAgent) throw new Error("请先选择已关联的在线检查端");
			if (!agents.some((agent) => agent.id === collectAgent && agent.online)) throw new Error("该检查端当前不在线");
			if (!collectScopes.length) throw new Error("至少选择一个采集范围");
			const result = await postJson<{ components: Component[] }>(
				`/api/inventory/systems/${encodeURIComponent(selected)}/sbom/collect`,
				{
					agentId: collectAgent,
					scopes: collectScopes,
				},
			);
			await loadChildren(selected);
			setInfo(`已从检查端采集 ${result.components.length} 个组件`);
		});
	}
	const current = systems.find((system) => system.id === selected);
	return (
		<Space orientation="vertical" size="large" style={{ width: "100%" }}>
			<Typography.Title level={2}>业务系统与 SBOM 资产台账</Typography.Title>
			{error ? <Alert type="error" showIcon title={error} /> : null}
			{info ? <Alert type="success" showIcon title={info} /> : null}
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
			<Card title="系统台账">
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
						{ title: "级别", dataIndex: "criticality", render: (value: string) => <Tag>{value}</Tag> },
						{ title: "环境", dataIndex: "env" },
						{
							title: "操作",
							render: (_: unknown, row: BusinessSystem) => (
								<Popconfirm
									title="删除业务系统将级联删除责任人、主机与 SBOM，确认？"
									onConfirm={() =>
										void remove(`/api/inventory/systems/${encodeURIComponent(row.id)}`, "业务系统已删除")
									}
								>
									<Button danger size="small">
										删除
									</Button>
								</Popconfirm>
							),
						},
					]}
				/>
			</Card>
			{current ? (
				<>
					<Card title={`${current.name} · 多责任人 IM 绑定`}>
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
									{ label: "主责", value: "primary" },
									{ label: "备份", value: "backup" },
									{ label: "安全接口人", value: "sec_liaison" },
									{ label: "责任人", value: "owner" },
								]}
							/>
							<Select
								aria-label="IM 渠道"
								style={{ width: 120 }}
								value={ownerDraft.imChannel}
								onChange={(value: string) => setOwnerDraft((draft) => ({ ...draft, imChannel: value }))}
								options={[
									{ label: "飞书", value: "feishu" },
									{ label: "钉钉", value: "dingtalk" },
									{ label: "企业微信", value: "wecom" },
									{ label: "邮件", value: "email" },
								]}
							/>
							<Input
								aria-label="IM 用户 ID"
								placeholder="open_id / userId"
								value={ownerDraft.imUserId}
								onChange={(event) => setOwnerDraft((draft) => ({ ...draft, imUserId: event.target.value }))}
							/>
							<Button loading={busy} onClick={() => void createOwner()}>
								绑定责任人
							</Button>
						</Space>
						<Divider />
						<Table
							rowKey="id"
							size="small"
							pagination={false}
							dataSource={owners}
							columns={[
								{ title: "姓名", dataIndex: "name" },
								{ title: "角色", dataIndex: "role" },
								{ title: "IM", render: (_: unknown, row: Owner) => `${row.imChannel}:${row.imUserId}` },
								{
									title: "操作",
									render: (_: unknown, row: Owner) => (
										<Popconfirm
											title="确认解绑？"
											onConfirm={() =>
												void remove(`/api/inventory/owners/${encodeURIComponent(row.id)}`, "责任人已解绑")
											}
										>
											<Button size="small">解绑</Button>
										</Popconfirm>
									),
								},
							]}
						/>
					</Card>
					<Card title="主机与检查端映射">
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
								aria-label="检查端 ID"
								placeholder="已登记检查端 ID（可选）"
								value={assetDraft.agentId}
								onChange={(event) => setAssetDraft((draft) => ({ ...draft, agentId: event.target.value }))}
							/>
							<Button loading={busy} onClick={() => void createAsset()}>
								添加主机
							</Button>
						</Space>
						<Divider />
						<Table
							rowKey="id"
							size="small"
							pagination={false}
							dataSource={assets}
							columns={[
								{ title: "主机", dataIndex: "hostname" },
								{ title: "IP", dataIndex: "hostIp" },
								{ title: "检查端", dataIndex: "agentId", render: (value: string | null) => value ?? "未绑定" },
								{
									title: "操作",
									render: (_: unknown, row: Asset) => (
										<Popconfirm
											title="确认删除该主机映射？"
											onConfirm={() =>
												void remove(`/api/inventory/assets/${encodeURIComponent(row.id)}`, "主机映射已删除")
											}
										>
											<Button size="small">删除</Button>
										</Popconfirm>
									),
								},
							]}
						/>
					</Card>
					<Card title="CycloneDX / SPDX 导入与实时 SBOM 采集">
						<Space orientation="vertical" style={{ width: "100%" }}>
							<input
								aria-label="导入 SBOM JSON"
								type="file"
								accept=".json,application/json"
								disabled={busy}
								onChange={(event) => {
									const file = event.currentTarget.files?.[0];
									if (file) void importSbom(file);
								}}
							/>
							<Space wrap>
								<Select
									aria-label="采集检查端"
									style={{ minWidth: 230 }}
									placeholder="已绑定检查端"
									value={collectAgent || null}
									onChange={(value: string) => setCollectAgent(value)}
									options={assets
										.filter((asset) => asset.agentId)
										.map((asset) => ({
											value: asset.agentId ?? "",
											label: `${asset.hostname || asset.hostIp} · ${asset.agentId}`,
											disabled: !agents.some((agent) => agent.id === asset.agentId && agent.online),
										}))}
								/>
								<Checkbox.Group
									aria-label="SBOM 采集范围"
									value={collectScopes}
									onChange={(values) => setCollectScopes(values.map(String))}
									options={scopes}
								/>
								<Button loading={busy} onClick={() => void collectSbom()}>
									实时采集
								</Button>
							</Space>
							<Table
								rowKey="id"
								size="small"
								pagination={{ pageSize: 10 }}
								dataSource={components}
								columns={[
									{ title: "组件", dataIndex: "name" },
									{ title: "版本", dataIndex: "version" },
									{ title: "生态", dataIndex: "ecosystem" },
									{ title: "来源", dataIndex: "source" },
									{ title: "PURL", dataIndex: "purl", ellipsis: true },
									{
										title: "采集时间",
										dataIndex: "collectedAt",
										render: (value: number) => new Date(value).toLocaleString(),
									},
								]}
							/>
						</Space>
					</Card>
				</>
			) : null}
		</Space>
	);
}
