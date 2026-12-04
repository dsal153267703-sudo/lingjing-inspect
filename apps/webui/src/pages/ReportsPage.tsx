import { Alert, Button, Card, Col, Input, Row, Select, Space, Table, Typography } from "antd";
import { useCallback, useEffect, useState } from "react";
import { apiJson, postJson } from "../lib/api.js";

interface Report {
	id: string;
	campaign_id: string;
	title: string;
	markdown_content: string;
	html_content: string;
	created_by: string;
	created_at: number;
}

interface Campaign {
	id: string;
	title: string;
}

function filename(value: string): string {
	return (
		value
			.replace(/[\\/:*?"<>|]/g, "_")
			.split("")
			.filter((char) => char.charCodeAt(0) >= 32)
			.join("")
			.slice(0, 100) || "inspection-report"
	);
}

async function allRows<T>(path: string, key: string): Promise<T[]> {
	const result: T[] = [];
	for (let offset = 0; ; offset += 200) {
		const page = await apiJson<Record<string, T[]>>(`${path}?limit=200&offset=${offset}`);
		const rows = page[key] ?? [];
		result.push(...rows);
		if (rows.length < 200) return result;
	}
}

function saveMarkdown(report: Report): void {
	const blob = new Blob([report.markdown_content], { type: "text/markdown;charset=utf-8" });
	const url = URL.createObjectURL(blob);
	const link = document.createElement("a");
	link.href = url;
	link.download = `${filename(report.title)}.md`;
	link.click();
	setTimeout(() => URL.revokeObjectURL(url), 0);
}

export function ReportsPage() {
	const [reports, setReports] = useState<Report[]>([]);
	const [campaigns, setCampaigns] = useState<Campaign[]>([]);
	const [selected, setSelected] = useState<Report | null>(null);
	const [campaignId, setCampaignId] = useState<string>();
	const [title, setTitle] = useState("");
	const [markdown, setMarkdown] = useState("");
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [notice, setNotice] = useState("");

	const refresh = useCallback(async () => {
		setBusy(true);
		try {
			const [reportRows, campaignRows] = await Promise.all([
				allRows<Report>("/api/reports", "reports"),
				allRows<Campaign>("/api/campaigns", "campaigns"),
			]);
			setReports(reportRows);
			setCampaigns(campaignRows);
			setError("");
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "报告中心加载失败");
		} finally {
			setBusy(false);
		}
	}, []);

	useEffect(() => {
		void refresh();
	}, [refresh]);

	async function selectReport(id: string) {
		setBusy(true);
		try {
			const report = await apiJson<Report>(`/api/reports/${encodeURIComponent(id)}`);
			setSelected(report);
			setTitle(report.title);
			setMarkdown(report.markdown_content);
			setError("");
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "报告详情加载失败");
		} finally {
			setBusy(false);
		}
	}

	async function createReport() {
		if (!campaignId) return;
		setBusy(true);
		try {
			const report = await apiJson<Report>(`/api/campaigns/${encodeURIComponent(campaignId)}/report`, {
				method: "POST",
			});
			setNotice("报告初稿已生成并归档，可继续人工微调");
			await refresh();
			await selectReport(report.id);
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "报告初稿生成失败");
		} finally {
			setBusy(false);
		}
	}

	async function saveReport() {
		if (!selected || !title.trim() || !markdown.trim()) {
			setError("报告标题与 Markdown 正文不能为空");
			return;
		}
		setBusy(true);
		try {
			const report = await postJson<Report>(
				`/api/reports/${encodeURIComponent(selected.id)}`,
				{
					title: title.trim(),
					markdown_content: markdown,
				},
				"PATCH",
			);
			setSelected(report);
			setTitle(report.title);
			setMarkdown(report.markdown_content);
			setNotice("人工修订已归档");
			setError("");
			await refresh();
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "报告修订未能保存");
		} finally {
			setBusy(false);
		}
	}

	const draftChanged = selected !== null && (title !== selected.title || markdown !== selected.markdown_content);
	return (
		<Space orientation="vertical" size="large" style={{ width: "100%" }}>
			<div>
				<Typography.Title level={2} style={{ marginBottom: 0 }}>
					排查报告中心
				</Typography.Title>
				<Typography.Text type="secondary">生成 AI 初稿、人工复核并将修订归档至统一数据库</Typography.Text>
			</div>
			{error && <Alert type="error" showIcon message={error} closable onClose={() => setError("")} />}
			{notice && <Alert type="success" showIcon message={notice} closable onClose={() => setNotice("")} />}
			<Card title="生成排查报告初稿">
				<Space wrap>
					<Select
						placeholder="选择排查专项"
						style={{ minWidth: 260 }}
						value={campaignId}
						onChange={setCampaignId}
						options={campaigns.map((campaign) => ({ label: campaign.title, value: campaign.id }))}
					/>
					<Button type="primary" loading={busy} disabled={!campaignId} onClick={() => void createReport()}>
						生成并归档
					</Button>
				</Space>
			</Card>
			<Row gutter={[16, 16]}>
				<Col xs={24} xl={9}>
					<Card
						title="已归档报告"
						extra={
							<Button onClick={() => void refresh()} loading={busy}>
								刷新
							</Button>
						}
					>
						<Table
							rowKey="id"
							size="small"
							loading={busy}
							dataSource={reports}
							pagination={{ pageSize: 8 }}
							columns={[
								{
									title: "标题",
									dataIndex: "title",
									ellipsis: true,
									render: (value: string, report: Report) => (
										<Button type="link" onClick={() => void selectReport(report.id)}>
											{value}
										</Button>
									),
								},
								{ title: "创建者", dataIndex: "created_by", width: 100 },
							]}
						/>
					</Card>
				</Col>
				<Col xs={24} xl={15}>
					<Card
						title="报告预览与人工微调"
						extra={
							selected && (
								<Space>
									<Button onClick={() => saveMarkdown({ ...selected, title, markdown_content: markdown })}>
										导出 Markdown
									</Button>
									<Button type="primary" disabled={!draftChanged} loading={busy} onClick={() => void saveReport()}>
										保存修订
									</Button>
								</Space>
							)
						}
					>
						{selected ? (
							<Space orientation="vertical" style={{ width: "100%" }}>
								<Typography.Text type="secondary">
									报告 ID：{selected.id}；修改后须点击「保存修订」才会归档。
								</Typography.Text>
								<Input
									aria-label="报告标题"
									value={title}
									maxLength={240}
									onChange={(event) => setTitle(event.target.value)}
								/>
								<Input.TextArea
									aria-label="报告 Markdown 正文"
									value={markdown}
									onChange={(event) => setMarkdown(event.target.value)}
									rows={18}
								/>
								<Typography.Title level={5}>纯文本安全预览</Typography.Title>
								<pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", maxHeight: 400, overflow: "auto" }}>
									{markdown}
								</pre>
							</Space>
						) : (
							<Typography.Text type="secondary">从左侧选择报告，或先生成专项报告初稿。</Typography.Text>
						)}
					</Card>
				</Col>
			</Row>
		</Space>
	);
}
