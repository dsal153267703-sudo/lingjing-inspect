import { Alert, Button, Card, Modal, Select, Space, Table, Tag, Typography } from "antd";
import { useCallback, useEffect, useState } from "react";
import { DownloadActionCard, FileDownloadChip } from "../components/FileTransferUI.js";
import { apiBinary, apiJson, downloadBlob, postJson } from "../lib/api.js";
import { sourceTypeLabel, verdictMeta } from "../lib/labels.js";
import { type ConsoleUserSession, hasUserPermission } from "../shell/navigation.js";

interface Campaign {
	id: string;
	title: string;
	status: string;
}
interface System {
	id: string;
	name: string;
}
interface ChecklistItem {
	id: string;
	title: string;
}
interface Dispatch {
	id: string;
	system_id: string;
	fill_status: string;
	im_error: string | null;
}
interface Result {
	id: string;
	campaign_id: string;
	dispatch_id: string;
	system_id: string;
	checklist_item_id: string;
	source_type: "agent_auto" | "owner_manual" | "merged";
	verdict: string;
	evidence_text: string;
	evidence_files: string;
	ai_triage_flag: string;
	ai_triage_reason: string;
	ai_triage_confidence: number;
	human_verdict: string | null;
	human_reviewer: string | null;
}
type Verdict = "hit" | "clear" | "na" | "error";
function isVerdict(value: string | null): value is Verdict {
	return value === "hit" || value === "clear" || value === "na" || value === "error";
}
const flagLabel: Record<string, string> = {
	pending: "待甄别",
	verified: "未见冲突",
	suspected_fp: "疑似误报",
	suspected_fn: "疑似漏报",
	error: "甄别失败",
};
function safeEvidenceFiles(value: string): string[] {
	try {
		const parsed: unknown = JSON.parse(value);
		return Array.isArray(parsed) && parsed.every((item: unknown) => typeof item === "string")
			? (parsed as string[])
			: [];
	} catch {
		return [];
	}
}
export function isTriageAttention(result: Pick<Result, "ai_triage_flag">): boolean {
	return result.ai_triage_flag === "suspected_fp" || result.ai_triage_flag === "suspected_fn";
}

export function TriagePage({ currentUser }: { currentUser?: ConsoleUserSession | undefined } = {}) {
	const canCreateReport = hasUserPermission(currentUser, "reports:write");
	const [campaigns, setCampaigns] = useState<Campaign[]>([]);
	const [systems, setSystems] = useState<System[]>([]);
	const [selected, setSelected] = useState("");
	const [items, setItems] = useState<ChecklistItem[]>([]);
	const [results, setResults] = useState<Result[]>([]);
	const [dispatches, setDispatches] = useState<Dispatch[]>([]);
	const [review, setReview] = useState<Result | null>(null);
	const [reviewVerdict, setReviewVerdict] = useState<Verdict | null>(null);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [info, setInfo] = useState("");
	const refresh = useCallback(async (id: string): Promise<void> => {
		const [campaignReply, systemsReply] = await Promise.all([
			apiJson<{ campaigns: Campaign[] }>("/api/campaigns?limit=200"),
			apiJson<{ systems: System[] }>("/api/inventory/systems?limit=200"),
		]);
		setCampaigns(campaignReply.campaigns);
		setSystems(systemsReply.systems);
		const current = id || campaignReply.campaigns[0]?.id || "";
		setSelected(current);
		if (!current) return;
		const base = `/api/campaigns/${encodeURIComponent(current)}`;
		const [detail, resultReply, dispatchReply] = await Promise.all([
			apiJson<{ checklistItems: ChecklistItem[] }>(base),
			apiJson<{ results: Result[] }>(`${base}/results?limit=200`),
			apiJson<{ dispatches: Dispatch[] }>(`${base}/dispatches?limit=200`),
		]);
		setItems(detail.checklistItems);
		setResults(resultReply.results);
		setDispatches(dispatchReply.dispatches);
	}, []);
	useEffect(() => {
		void refresh("").catch((cause: unknown) => setError(cause instanceof Error ? cause.message : "汇总页加载失败"));
	}, [refresh]);
	async function act(operation: () => Promise<void>): Promise<void> {
		setBusy(true);
		setError("");
		setInfo("");
		try {
			await operation();
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "操作失败");
		} finally {
			setBusy(false);
		}
	}
	async function triage(): Promise<void> {
		if (!selected) return;
		await act(async () => {
			await postJson(`/api/campaigns/${encodeURIComponent(selected)}/triage`, {});
			await refresh(selected);
			setInfo("已汇总自查与检查端原始证据；疑似问题仍须人工复核");
		});
	}
	async function finalize(): Promise<void> {
		if (!review) return;
		if (!reviewVerdict) {
			setError("请先明确选择人工终审结论");
			return;
		}
		await act(async () => {
			await postJson(`/api/results/${encodeURIComponent(review.id)}/finalize`, { verdict: reviewVerdict });
			setReview(null);
			await refresh(selected);
			setInfo("人工终审已保存；确认命中时已建立整改工单");
		});
	}
	async function ledger(): Promise<void> {
		if (!selected) return;
		await act(async () => {
			const blob = await apiBinary(`/api/campaigns/${encodeURIComponent(selected)}/ledger`);
			downloadBlob(blob, `inspection-${selected}.xlsx`);
			setInfo("四工作表台账已生成");
		});
	}
	async function report(): Promise<void> {
		if (!selected) return;
		await act(async () => {
			const created = await postJson<{ id: string }>(`/api/campaigns/${encodeURIComponent(selected)}/report`, {});
			setInfo(`报告初稿已归档：${created.id}；请到报告中心复核。`);
		});
	}
	const systemName = new Map(systems.map((system) => [system.id, system.name]));
	const itemName = new Map(items.map((item) => [item.id, item.title]));
	const merged = results.filter((item) => item.source_type === "merged");
	const attention = merged.filter(isTriageAttention).length;
	const returned = dispatches.filter((item) => item.fill_status === "returned");
	return (
		<Space orientation="vertical" size="large" style={{ width: "100%" }}>
			<div>
				<Typography.Title level={2} style={{ marginBottom: 4 }}>
					排查结果汇总与智能甄别
				</Typography.Title>
				<Typography.Text type="secondary">
					交叉比对终端机检与负责人自查结果，快速识别疑似误报和漏报，并由人工完成终审。
				</Typography.Text>
			</div>
			{error ? <Alert type="error" showIcon title={error} /> : null}
			{info ? <Alert type="success" showIcon title={info} /> : null}

			<Card title="排查专项与复核操作">
				<Space wrap>
					<Select
						aria-label="选择专项"
						style={{ minWidth: 280 }}
						value={selected || null}
						placeholder="选择排查专项"
						options={campaigns.map((item) => ({ label: item.title, value: item.id }))}
						onChange={(value: string) => void refresh(value)}
					/>
					<Button loading={busy} disabled={!selected} onClick={() => void triage()}>
						汇总并智能筛查疑点
					</Button>
					{canCreateReport && (
						<Button type="primary" loading={busy} disabled={!selected} onClick={() => void report()}>
							生成排查报告初稿
						</Button>
					)}
				</Space>
				<Space style={{ marginTop: 14 }} wrap>
					<Tag>汇总条目 {merged.length}</Tag>
					<Tag color="red">疑似误报 / 漏报 {attention}</Tag>
					<Tag color="orange">责任人争议 {returned.length}</Tag>
				</Space>
			</Card>

			<DownloadActionCard
				kind="excel"
				title="下载专项排查台账表格"
				description="一键导出该专项的完整排查台账，包含「概览统计」「系统及整改明细」「误报漏报复核」「终端异常退出审计」四个工作表。"
				badges={["Excel 表格 (.xlsx)", "4 个工作表", "含离线原因审计"]}
				buttonLabel="导出排查台账"
				loading={busy}
				disabled={!selected}
				onDownload={() => void ledger()}
			/>
			{returned.length ? (
				<Card title="责任人争议与退回（不得视为已清除）">
					{returned.map((row) => (
						<Alert
							key={row.id}
							type="warning"
							showIcon
							title={`${systemName.get(row.system_id) ?? row.system_id} · 待人工介入`}
							description={row.im_error ?? "未填写说明"}
							style={{ marginBottom: 8 }}
						/>
					))}
				</Card>
			) : null}
			<Card title="人工终审清单">
				<Table
					rowKey="id"
					size="small"
					pagination={{ pageSize: 10 }}
					dataSource={merged}
					rowClassName={(row: Result) => (isTriageAttention(row) ? "triage-attention" : "")}
					columns={[
						{ title: "系统", dataIndex: "system_id", render: (value: string) => systemName.get(value) ?? value },
						{
							title: "检查项",
							dataIndex: "checklist_item_id",
							render: (value: string) => itemName.get(value) ?? value,
						},
						{
							title: "AI 疑点",
							render: (_: unknown, row: Result) => (
								<Tag color={isTriageAttention(row) ? "red" : "default"}>
									{flagLabel[row.ai_triage_flag] ?? row.ai_triage_flag}
								</Tag>
							),
						},
						{ title: "原因", dataIndex: "ai_triage_reason", ellipsis: true },
						{
							title: "人工结论",
							dataIndex: "human_verdict",
							render: (value: string | null) => {
								const meta = verdictMeta(value);
								return <Tag color={meta.color}>{meta.label}</Tag>;
							},
						},
						{
							title: "操作",
							render: (_: unknown, row: Result) => (
								<Button
									size="small"
									type={isTriageAttention(row) ? "primary" : "default"}
									onClick={() => {
										setReview(row);
										setReviewVerdict(isVerdict(row.human_verdict) ? row.human_verdict : null);
									}}
								>
									核验 / 覆写
								</Button>
							),
						},
					]}
				/>
			</Card>
			<Card title="原始机检与责任人自查证据">
				<Table
					rowKey="id"
					size="small"
					pagination={{ pageSize: 10 }}
					dataSource={results.filter((item) => item.source_type !== "merged")}
					expandable={{
						expandedRowRender: (row: Result) => (
							<Space orientation="vertical">
								<Typography.Paragraph style={{ whiteSpace: "pre-wrap" }}>
									{row.evidence_text || "无文字证据"}
								</Typography.Paragraph>
								<Space wrap>
									{safeEvidenceFiles(row.evidence_files).map((fileId, idx) => (
										<FileDownloadChip
											key={fileId}
											href={`/api/dispatches/${encodeURIComponent(row.dispatch_id)}/evidence/${encodeURIComponent(fileId)}`}
											label={`证据附件 #${idx + 1}`}
											title={`下载证据附件（${fileId}）`}
										/>
									))}
								</Space>
							</Space>
						),
					}}
					columns={[
						{ title: "系统", dataIndex: "system_id", render: (value: string) => systemName.get(value) ?? value },
						{
							title: "来源",
							dataIndex: "source_type",
							render: (value: string) => <Tag>{sourceTypeLabel(value)}</Tag>,
						},
						{
							title: "自述结论",
							dataIndex: "verdict",
							render: (value: string) => {
								const meta = verdictMeta(value);
								return <Tag color={meta.color}>{meta.label}</Tag>;
							},
						},
						{
							title: "检查项",
							dataIndex: "checklist_item_id",
							render: (value: string) => itemName.get(value) ?? value,
						},
					]}
				/>
			</Card>
			<Modal
				title="人工终审（AI 仅提供疑点）"
				open={review !== null}
				onCancel={() => setReview(null)}
				onOk={() => void finalize()}
				confirmLoading={busy}
				okButtonProps={{ disabled: reviewVerdict === null }}
				okText="保存终审"
			>
				<Typography.Paragraph>{review?.ai_triage_reason}</Typography.Paragraph>
				<Select
					aria-label="人工最终结论"
					style={{ width: "100%" }}
					placeholder="请选择终审结论（不会默认命中）"
					value={reviewVerdict}
					onChange={(value: Verdict) => setReviewVerdict(value)}
					options={[
						{ label: "确认命中", value: "hit" },
						{ label: "未发现风险", value: "clear" },
						{ label: "不适用", value: "na" },
						{ label: "证据不足/错误", value: "error" },
					]}
				/>
			</Modal>
		</Space>
	);
}
