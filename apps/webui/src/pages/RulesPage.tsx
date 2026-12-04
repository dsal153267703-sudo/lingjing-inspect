import { Alert, Button, Card, Form, Input, Modal, Select, Space, Table, Tag, Typography, Upload } from "antd";
import { useCallback, useEffect, useState } from "react";
import { apiJson, postJson } from "../lib/api.js";

type ProbeKey = "process_cmdlines" | "service_version" | "config_grep" | "port_listen_check";

interface Rule {
	id: string;
	category: string;
	title: string;
	description: string;
	probe_key: ProbeKey | null;
	tags: string;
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

export function RulesPage() {
	const [rules, setRules] = useState<Rule[]>([]);
	const [loading, setLoading] = useState(true);
	const [error, setError] = useState("");
	const [notice, setNotice] = useState("");
	const [search, setSearch] = useState("");
	const [creating, setCreating] = useState(false);
	const [saving, setSaving] = useState(false);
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

	async function importBundle(file: File) {
		if (!file.name.toLowerCase().endsWith(".zip")) {
			setError("请选择包含根目录 rules.json 的 ZIP 规则包");
			return;
		}
		if (file.size > 16 * 1024 * 1024) {
			setError("规则包不得超过 16 MiB");
			return;
		}
		setSaving(true);
		try {
			const result = await apiJson<{ sha256: string; count: number; duplicate: boolean }>("/api/rules/import-bundle", {
				method: "POST",
				headers: { "content-type": "application/zip" },
				body: file,
			});
			setError("");
			setNotice(
				result.duplicate ? "该规则包已导入，无重复写入" : `成功导入 ${result.count} 条规则；SHA-256 ${result.sha256}`,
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
		`${rule.category} ${rule.title} ${rule.description} ${rule.tags}`.toLowerCase().includes(needle),
	);
	return (
		<Space orientation="vertical" size="large" style={{ width: "100%" }}>
			<div>
				<Typography.Title level={2} style={{ marginBottom: 0 }}>
					合规检查规则库
				</Typography.Title>
				<Typography.Text type="secondary">规则仅映射检查端硬编码只读探针；支持完全离线 ZIP 导入</Typography.Text>
			</div>
			{error && <Alert type="error" showIcon message={error} closable onClose={() => setError("")} />}
			{notice && <Alert type="success" showIcon message={notice} closable onClose={() => setNotice("")} />}
			<Card>
				<Space wrap style={{ marginBottom: 16, width: "100%", justifyContent: "space-between" }}>
					<Input.Search
						placeholder="按类别、标题或标签搜索"
						value={search}
						onChange={(event) => setSearch(event.target.value)}
						style={{ width: 300 }}
						allowClear
					/>
					<Space>
						<Upload
							accept=".zip,application/zip"
							showUploadList={false}
							beforeUpload={(file) => {
								void importBundle(file);
								return false;
							}}
						>
							<Button loading={saving}>导入离线规则包</Button>
						</Upload>
						<Button type="primary" onClick={() => setCreating(true)}>
							新增规则
						</Button>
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
						{ title: "类别", dataIndex: "category", width: 140 },
						{ title: "规则", dataIndex: "title", ellipsis: true },
						{
							title: "只读探针",
							dataIndex: "probe_key",
							render: (value: string | null) => (value ? <Tag color="blue">{value}</Tag> : <Tag>人工核查</Tag>),
						},
						{
							title: "标签",
							dataIndex: "tags",
							render: (value: string) => tags(value).map((tag) => <Tag key={tag}>{tag}</Tag>),
						},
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
											title: "删除规则？",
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
					<Form.Item name="title" label="规则标题" rules={[{ required: true }]}>
						<Input maxLength={240} />
					</Form.Item>
					<Form.Item name="description" label="检查说明" rules={[{ required: true }]}>
						<Input.TextArea rows={4} maxLength={4000} />
					</Form.Item>
					<Form.Item name="probeKey" label="检查端只读探针">
						<Select
							allowClear
							options={[
								{ value: "process_cmdlines", label: "进程命令行" },
								{ value: "service_version", label: "服务版本" },
								{ value: "config_grep", label: "配置只读检索" },
								{ value: "port_listen_check", label: "监听端口检查" },
							]}
						/>
					</Form.Item>
					<Form.Item name="tags" label="标签（逗号分隔）">
						<Input />
					</Form.Item>
				</Form>
			</Modal>
		</Space>
	);
}
