import { SyncOutlined } from "@ant-design/icons";
import { Alert, Button, Card, Form, Input, Modal, Select, Space, Table, Tag, Typography } from "antd";
import dayjs from "dayjs";
import { useCallback, useEffect, useState } from "react";
import { UploadDropzone } from "../components/FileTransferUI.js";
import { apiJson, postJson } from "../lib/api.js";
import { ALL_PROBE_OPTIONS, probeKeyLabel, type ReadOnlyProbeKey } from "../lib/labels.js";
import { type ConsoleUserSession, hasUserPermission } from "../shell/navigation.js";

type ProbeKey = ReadOnlyProbeKey;

interface Rule {
	id: string;
	category: string;
	title: string;
	description: string;
	probe_key: ProbeKey | null;
	tags: string;
	source_notice_id?: string;
	source_filename?: string;
	source_uploaded_at?: number;
	created_at: number;
}

interface RuleForm {
	category: string;
	title: string;
	description: string;
	probeKey?: ProbeKey;
	tags?: string;
}

function tags(raw: string): string[] {
	try {
		const parsed: unknown = JSON.parse(raw);
		return Array.isArray(parsed) ? parsed.filter((value): value is string => typeof value === "string") : [];
	} catch {
		return [];
	}
}

export function RulesPage({ currentUser }: { currentUser?: ConsoleUserSession | undefined } = {}) {
	const canWrite = hasUserPermission(currentUser, "rules:write");
	const canDelete = hasUserPermission(currentUser, "rules:delete");
	const [rules, setRules] = useState<Rule[]>([]);
	const [loading, setLoading] = useState(true);
	const [error, setError] = useState("");
	const [notice, setNotice] = useState("");
	const [search, setSearch] = useState("");
	const [creating, setCreating] = useState(false);
	const [saving, setSaving] = useState(false);
	const [lastBundle, setLastBundle] = useState<{ name: string; size: number } | null>(null);
	const [form] = Form.useForm<RuleForm>();

	const refresh = useCallback(async () => {
		setLoading(true);
		try {
			const rows: Rule[] = [];
			for (let offset = 0; ; offset += 200) {
				const response = await apiJson<{ rules: Rule[] }>(`/api/rules?limit=200&offset=${offset}`);
				rows.push(...response.rules);
				if (response.rules.length < 200) break;
			}
			setRules(rows);
			setError("");
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "规则库加载失败");
		} finally {
			setLoading(false);
		}
	}, []);

	useEffect(() => {
		void refresh();
	}, [refresh]);

	async function createRule() {
		const values = await form.validateFields();
		setSaving(true);
		try {
			await postJson<Rule>("/api/rules", {
				category: values.category.trim(),
				title: values.title.trim(),
				description: values.description.trim(),
				probeKey: values.probeKey ?? null,
				tags: (values.tags ?? "")
					.split(/[,，]/)
					.map((value) => value.trim())
					.filter(Boolean),
			});
			setCreating(false);
			form.resetFields();
			setNotice("规则已创建");
			await refresh();
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "规则创建失败");
		} finally {
			setSaving(false);
		}
	}

	async function removeRule(rule: Rule) {
		setSaving(true);
		try {
			await apiJson<{ deleted: boolean }>(`/api/rules/${encodeURIComponent(rule.id)}`, { method: "DELETE" });
			setNotice(`已删除规则：${rule.title}`);
			await refresh();
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "规则删除失败");
		} finally {
			setSaving(false);
		}
	}

	async function syncFromNotices() {
		setSaving(true);
		setError("");
		try {
			const result = await postJson<{
				syncedNotices: number;
				createdCount: number;
				updatedCount: number;
				skippedOlderCount?: number;
			}>("/api/rules/sync-from-notices", {});
			const skippedPart =
				result.skippedOlderCount && result.skippedOlderCount > 0
					? `，跳过 ${result.skippedOlderCount} 条旧文件冲突规则（保留较新文件规则）`
					: "";
			setNotice(
				result.syncedNotices === 0
					? "当前暂无已导入的 Word / PDF 通知可供同步"
					: `已按上传先后同步 ${result.syncedNotices} 份 Word / PDF 通知：新增 ${result.createdCount} 条，更新 ${result.updatedCount} 条${skippedPart}`,
			);
			await refresh();
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "规则自动同步失败");
		} finally {
			setSaving(false);
		}
	}

	async function importBundle(file: File) {
		if (!file.name.toLowerCase().endsWith(".zip")) {
			setError("请选择包含 rules.json 的规则压缩包 (.zip)");
			return;
		}
		if (file.size > 16 * 1024 * 1024) {
			setError("规则压缩包不得超过 16 MB");
			return;
		}
		setSaving(true);
		try {
			const result = await apiJson<{ sha256: string; count: number; duplicate: boolean }>("/api/rules/import-bundle", {
				method: "POST",
				headers: { "content-type": "application/zip" },
				body: file,
			});
			setLastBundle({ name: file.name, size: file.size });
			setError("");
			setNotice(
				result.duplicate
					? "该规则包已导入过，未重复写入"
					: `成功导入 ${result.count} 条规则（校验值 ${result.sha256.slice(0, 12)}…）`,
			);
			await refresh();
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "规则包导入失败");
		} finally {
			setSaving(false);
		}
	}

	const needle = search.trim().toLowerCase();
	const filtered = rules.filter((rule) =>
		`${rule.category} ${rule.title} ${rule.description} ${rule.tags} ${rule.source_filename ?? ""}`
			.toLowerCase()
			.includes(needle),
	);
	return (
		<Space orientation="vertical" size="large" style={{ width: "100%" }}>
			<div>
				<Typography.Title level={2} style={{ marginBottom: 4 }}>
					合规检查规则库
				</Typography.Title>
				<Typography.Text type="secondary">
					按文件上传先后自适应合并规则：最新上传文件与旧文件规则冲突时优先采用新文件规则，旧文件中未被覆盖的规则完整保留；同时支持手工维护与离线规则包导入。
				</Typography.Text>
			</div>
			{error && <Alert type="error" showIcon title={error} closable onClose={() => setError("")} />}
			{notice && <Alert type="success" showIcon title={notice} closable onClose={() => setNotice("")} />}

			{canWrite && (
				<UploadDropzone
					compact
					title="拖拽规则包到此处批量导入，或点击选择压缩包"
					subtitle="支持内网离线规则压缩包（根目录含 rules.json），系统会自动去重与校验完整性"
					formats={["离线规则包 (.zip)"]}
					accept=".zip,application/zip"
					maxSizeLabel="最大 16 MB"
					inputAriaLabel="导入离线规则包"
					loading={saving}
					selectedFileName={lastBundle?.name}
					selectedFileSize={lastBundle?.size}
					onSelectFile={(file) => void importBundle(file)}
				/>
			)}

			<Card>
				<Space wrap style={{ marginBottom: 16, width: "100%", justifyContent: "space-between" }}>
					<Input.Search
						placeholder="按类别、标题、来源文档或标签搜索"
						value={search}
						onChange={(event) => setSearch(event.target.value)}
						style={{ width: 320 }}
						allowClear
					/>
					<Space wrap>
						{canWrite && (
							<>
								<Button icon={<SyncOutlined />} loading={saving} onClick={() => void syncFromNotices()}>
									按 Word/PDF 识别结果同步规则
								</Button>
								<Button type="primary" onClick={() => setCreating(true)}>
									新增规则
								</Button>
							</>
						)}
						<Button onClick={() => void refresh()} loading={loading}>
							刷新
						</Button>
					</Space>
				</Space>
				<Table
					rowKey="id"
					loading={loading}
					dataSource={filtered}
					pagination={{ pageSize: 10 }}
					columns={[
						{ title: "类别", dataIndex: "category", width: 130 },
						{
							title: "规则名称与检查要求",
							dataIndex: "title",
							render: (value: string, rule: Rule) => {
								const ruleTags = tags(rule.tags);
								const isAiSynced = ruleTags.includes("AI自动调整") || ruleTags.includes("AI自动生成");
								const sourceFile =
									rule.source_filename?.trim() || ruleTags.find((tag) => tag.startsWith("来源:"))?.slice(3) || "";
								const sourceTime =
									rule.source_uploaded_at && rule.source_uploaded_at > 0
										? dayjs(rule.source_uploaded_at).format("YYYY-MM-DD HH:mm")
										: "";
								return (
									<Space orientation="vertical" size={3}>
										<Space wrap size={6}>
											<strong>{value}</strong>
											{isAiSynced && <Tag color="purple">AI 自动调整</Tag>}
											{sourceFile && (
												<Tag color="cyan">
													最新来源：{sourceFile}
													{sourceTime ? ` · ${sourceTime}` : ""}
												</Tag>
											)}
										</Space>
										<Typography.Text type="secondary" style={{ fontSize: 12, whiteSpace: "pre-line" }}>
											{rule.description}
										</Typography.Text>
									</Space>
								);
							},
						},
						{
							title: "自动核查项",
							dataIndex: "probe_key",
							width: 140,
							render: (value: string | null) =>
								value ? <Tag color="blue">{probeKeyLabel(value)}</Tag> : <Tag>人工核查</Tag>,
						},
						{
							title: "标签",
							dataIndex: "tags",
							width: 220,
							render: (value: string) =>
								tags(value)
									.filter((tag) => tag !== "AI自动调整" && tag !== "AI自动生成" && !tag.startsWith("来源:"))
									.map((tag) => <Tag key={tag}>{tag}</Tag>),
						},
						...(canDelete
							? [
									{
										title: "操作",
										key: "actions",
										width: 90,
										render: (_value: unknown, rule: Rule) => (
											<Button
												danger
												type="link"
												disabled={saving}
												onClick={() =>
													Modal.confirm({
														title: "确认删除这条规则？",
														content: rule.title,
														okType: "danger",
														onOk: () => removeRule(rule),
													})
												}
											>
												删除
											</Button>
										),
									},
								]
							: []),
					]}
				/>
			</Card>
			<Modal
				title="新增只读检查规则"
				open={creating}
				onCancel={() => setCreating(false)}
				onOk={() => void createRule()}
				okButtonProps={{ loading: saving }}
			>
				<Form form={form} layout="vertical">
					<Form.Item name="category" label="类别" rules={[{ required: true }]}>
						<Input maxLength={120} />
					</Form.Item>
					<Form.Item name="title" label="规则名称" rules={[{ required: true }]}>
						<Input maxLength={240} />
					</Form.Item>
					<Form.Item name="description" label="检查说明" rules={[{ required: true }]}>
						<Input.TextArea rows={4} maxLength={4000} />
					</Form.Item>
					<Form.Item name="probeKey" label="终端自动核查方式">
						<Select allowClear placeholder="不选则仅人工自查" options={ALL_PROBE_OPTIONS} />
					</Form.Item>
					<Form.Item name="tags" label="标签（逗号分隔）">
						<Input />
					</Form.Item>
				</Form>
			</Modal>
		</Space>
	);
}
