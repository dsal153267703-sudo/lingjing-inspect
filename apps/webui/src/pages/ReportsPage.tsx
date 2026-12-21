import { FileExcelOutlined, FileWordOutlined } from "@ant-design/icons";
import { Alert, Button, Card, Col, Input, Row, Select, Space, Table, Typography } from "antd";
import { type ReactNode, useCallback, useEffect, useState } from "react";
import { DownloadActionCard } from "../components/FileTransferUI.js";
import { apiBinary, apiJson, apiPages, downloadBlob, postJson } from "../lib/api.js";
import { type ConsoleUserSession, hasUserPermission } from "../shell/navigation.js";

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

function decodeSafeEntities(text: string): string {
	return text.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
}

function splitMarkdownCells(line: string): string[] {
	return line
		.trim()
		.replace(/^\|/, "")
		.replace(/\|$/, "")
		.split(/(?<!\\)\|/)
		.map((cell) => decodeSafeEntities(cell.trim().replace(/\\\|/g, "|")));
}

function SafeMarkdownPreview({ markdown }: { markdown: string }) {
	const lines = markdown.split(/\r?\n/);
	const blocks: ReactNode[] = [];
	let i = 0;
	while (i < lines.length) {
		const raw = lines[i] ?? "";
		const trimmed = raw.trim();
		if (!trimmed) {
			i++;
			continue;
		}
		if (trimmed.startsWith("|")) {
			const tableLines: string[] = [];
			while (i < lines.length && (lines[i] ?? "").trim().startsWith("|")) {
				tableLines.push((lines[i] ?? "").trim());
				i++;
			}
			const rows = tableLines
				.filter((line) => !/^\|\s*:?-{2,}/.test(line))
				.map((line, lineOffset) => ({
					id: `row-${i - tableLines.length + lineOffset}`,
					cells: splitMarkdownCells(line).map((text, colOffset) => ({
						id: `col-${colOffset}-${text.slice(0, 16)}`,
						text,
					})),
				}));
			if (rows.length > 0) {
				const [header, ...body] = rows;
				blocks.push(
					<div key={`tbl-${i}`} className="sentinel-report-table-wrap">
						<table className="sentinel-report-table">
							{header && (
								<thead>
									<tr>
										{header.cells.map((cell) => (
											<th key={cell.id}>{cell.text}</th>
										))}
									</tr>
								</thead>
							)}
							<tbody>
								{body.map((row) => (
									<tr key={row.id}>
										{row.cells.map((cell) => (
											<td key={`${row.id}-${cell.id}`}>{cell.text}</td>
										))}
									</tr>
								))}
							</tbody>
						</table>
					</div>,
				);
			}
			continue;
		}
		if (trimmed.startsWith("### ")) {
			blocks.push(
				<h4 key={`h3-${i}`} className="sentinel-report-h3">
					{trimmed.slice(4)}
				</h4>,
			);
			i++;
			continue;
		}
		if (trimmed.startsWith("## ")) {
			blocks.push(
				<h3 key={`h2-${i}`} className="sentinel-report-h2">
					{trimmed.slice(3)}
				</h3>,
			);
			i++;
			continue;
		}
		if (trimmed.startsWith("# ")) {
			blocks.push(
				<h2 key={`h1-${i}`} className="sentinel-report-h1">
					{trimmed.slice(2)}
				</h2>,
			);
			i++;
			continue;
		}
		if (trimmed.startsWith("- ")) {
			const listItems: Array<{ id: string; text: string }> = [];
			while (i < lines.length && (lines[i] ?? "").trim().startsWith("- ")) {
				listItems.push({ id: `li-${i}`, text: (lines[i] ?? "").trim().slice(2) });
				i++;
			}
			blocks.push(
				<ul key={`ul-${i}`} className="sentinel-report-list">
					{listItems.map((item) => (
						<li key={item.id}>{item.text}</li>
					))}
				</ul>,
			);
			continue;
		}
		blocks.push(
			<p key={`p-${i}`} className="sentinel-report-p">
				{trimmed}
			</p>,
		);
		i++;
	}
	return <div className="sentinel-report-preview">{blocks}</div>;
}

export function ReportsPage({ currentUser }: { currentUser?: ConsoleUserSession | undefined } = {}) {
	const canWrite = hasUserPermission(currentUser, "reports:write");
	const [reports, setReports] = useState<Report[]>([]);
	const [campaigns, setCampaigns] = useState<Campaign[]>([]);
	const [selected, setSelected] = useState<Report | null>(null);
	const canEditSelected =
		canWrite && (!currentUser || currentUser.role === "admin" || selected?.created_by === currentUser.username);
	const [campaignId, setCampaignId] = useState<string>();
	const [title, setTitle] = useState("");
	const [markdown, setMarkdown] = useState("");
	const [busy, setBusy] = useState(false);
	const [exportingFormat, setExportingFormat] = useState<"docx" | "xlsx" | null>(null);
	const [error, setError] = useState("");
	const [notice, setNotice] = useState("");

	const refresh = useCallback(async () => {
		setBusy(true);
		try {
			const [reportRows, campaignRows] = await Promise.all([
				apiPages<Report>("/api/reports", "reports"),
				canWrite
					? apiPages<Campaign>("/api/campaigns", "campaigns").catch(() => [] as Campaign[])
					: Promise.resolve([]),
			]);
			setReports(reportRows);
			setCampaigns(campaignRows);
			setError("");
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "报告中心加载失败");
		} finally {
			setBusy(false);
		}
	}, [canWrite]);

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
			setError("报告标题与正文内容不能为空");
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

	async function exportReport(format: "docx" | "xlsx") {
		if (!selected) return;
		const exportTitle = title.trim() || selected.title;
		setExportingFormat(format);
		setError("");
		try {
			const blob = await apiBinary(`/api/reports/${encodeURIComponent(selected.id)}/export`, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					format,
					...(canEditSelected ? { title: exportTitle, markdown_content: markdown } : {}),
				}),
			});
			downloadBlob(blob, `${filename(exportTitle)}.${format}`);
			setNotice(format === "docx" ? "已导出 Word 报告文档（.docx）" : "已导出 Excel 报告表格（.xlsx）");
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "报告导出失败");
		} finally {
			setExportingFormat(null);
		}
	}

	const draftChanged = selected !== null && (title !== selected.title || markdown !== selected.markdown_content);
	return (
		<Space orientation="vertical" size="large" style={{ width: "100%" }}>
			<div>
				<Typography.Title level={2} style={{ marginBottom: 4 }}>
					排查报告中心
				</Typography.Title>
				<Typography.Text type="secondary">
					生成专项报告初稿、在线修订，并支持导出 Word 文档（.docx）或 Excel 表格（.xlsx）存档
				</Typography.Text>
			</div>
			{error && <Alert type="error" showIcon title={error} closable onClose={() => setError("")} />}
			{notice && <Alert type="success" showIcon title={notice} closable onClose={() => setNotice("")} />}
			{canWrite && (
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
			)}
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
									title: "报告标题",
									dataIndex: "title",
									ellipsis: true,
									render: (value: string, report: Report) => (
										<Button type="link" onClick={() => void selectReport(report.id)}>
											{value}
										</Button>
									),
								},
								{ title: "创建人", dataIndex: "created_by", width: 100 },
							]}
						/>
					</Card>
				</Col>
				<Col xs={24} xl={15}>
					<Card
						title="报告预览与人工修订"
						extra={
							selected && (
								<Space wrap>
									<Button
										icon={<FileWordOutlined />}
										loading={exportingFormat === "docx"}
										disabled={exportingFormat !== null}
										onClick={() => void exportReport("docx")}
									>
										导出 Word (.docx)
									</Button>
									<Button
										icon={<FileExcelOutlined />}
										loading={exportingFormat === "xlsx"}
										disabled={exportingFormat !== null}
										onClick={() => void exportReport("xlsx")}
									>
										导出 Excel (.xlsx)
									</Button>
									{canEditSelected && (
										<Button type="primary" disabled={!draftChanged} loading={busy} onClick={() => void saveReport()}>
											保存修订
										</Button>
									)}
								</Space>
							)
						}
					>
						{selected ? (
							<Space orientation="vertical" style={{ width: "100%" }}>
								<DownloadActionCard
									kind="doc"
									title={title || selected.title}
									description={`归档编号：${selected.id} · 创建人：${selected.created_by}`}
									badges={["Word 文档 (.docx)", "Excel 表格 (.xlsx)", draftChanged ? "含未保存修订" : "已归档"]}
									buttonLabel="导出 Word (.docx)"
									loading={exportingFormat === "docx"}
									disabled={exportingFormat !== null}
									onDownload={() => exportReport("docx")}
									extra={
										<Button
											icon={<FileExcelOutlined />}
											loading={exportingFormat === "xlsx"}
											disabled={exportingFormat !== null}
											onClick={() => void exportReport("xlsx")}
										>
											导出 Excel (.xlsx)
										</Button>
									}
								/>
								<Input
									aria-label="报告标题"
									value={title}
									maxLength={240}
									disabled={!canEditSelected}
									onChange={(event) => setTitle(event.target.value)}
								/>
								<Input.TextArea
									aria-label="报告正文内容"
									value={markdown}
									disabled={!canEditSelected}
									onChange={(event) => setMarkdown(event.target.value)}
									rows={16}
								/>
								<Typography.Title level={5} style={{ marginTop: 8, marginBottom: 4 }}>
									正文安全预览（含 IP 地址、操作系统、受影响应用/中间件与问题版本明细）
								</Typography.Title>
								<SafeMarkdownPreview markdown={markdown} />
							</Space>
						) : (
							<Typography.Text type="secondary">请从左侧选择一份报告查看或下载，或先生成专项报告初稿。</Typography.Text>
						)}
					</Card>
				</Col>
			</Row>
		</Space>
	);
}
