/** Public, capability-scoped owner form. It never imports the administrator shell. */
import { useEffect, useState } from "react";
import { apiJson } from "../lib/api.js";
import "./FillPage.css";

interface FillItem {
	id: string;
	seq: number;
	category: string;
	title: string;
	requirement: string;
	fill_guide: string;
	required_evidence: "text" | "screenshot" | "command_output" | "file";
}
interface FillView {
	campaign: { id: string; title: string; scopeSummary: string; deadlineAt: number };
	system: { id: string; name: string };
	dispatch: { id: string; fillStatus: string; deadlineAt: number };
	items: FillItem[];
}
interface Draft {
	verdict: "" | "hit" | "clear" | "na";
	evidenceText: string;
	files: File[];
}
interface EvidenceUpload {
	id: string;
	mediaType: string;
	bytes: number;
	sha256: string;
}
const blank = (): Draft => ({ verdict: "", evidenceText: "", files: [] });
const tokenPattern = /^[A-Za-z0-9_-]{43}$/;
const media = new Set(["image/png", "image/jpeg", "text/plain", "application/pdf"]);
const evidenceRequirementLabels: Record<FillItem["required_evidence"], string> = {
	text: "需填写文字说明",
	screenshot: "需上传截图图片",
	command_output: "需填写或上传命令输出",
	file: "需上传佐证附件",
};
function formatFileSize(bytes: number): string {
	if (bytes < 1024) return `${bytes} B`;
	if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
	return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
const publicRequest = {
	credentials: "omit" as const,
	cache: "no-store" as const,
	referrerPolicy: "no-referrer" as const,
};

export function FillPage({ token }: { token: string }) {
	const [view, setView] = useState<FillView | null>(null);
	const [drafts, setDrafts] = useState<Record<string, Draft>>({});
	const [error, setError] = useState("");
	const [busy, setBusy] = useState(false);
	const [done, setDone] = useState(false);
	const [disputeOpen, setDisputeOpen] = useState(false);
	const [disputeReason, setDisputeReason] = useState("");
	const [dragItemId, setDragItemId] = useState<string | null>(null);
	const base = `/api/fill/${token}`;

	useEffect(() => {
		if (!tokenPattern.test(token)) {
			setError("填报链接无效");
			return;
		}
		const controller = new AbortController();
		void apiJson<FillView>(base, { ...publicRequest, signal: controller.signal })
			.then((value) => {
				if (controller.signal.aborted) return;
				setView(value);
				setDone(value.dispatch.fillStatus !== "pending");
				setDrafts(Object.fromEntries(value.items.map((item) => [item.id, blank()])));
			})
			.catch((cause: unknown) => {
				if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : "加载失败");
			});
		return () => controller.abort();
	}, [base, token]);

	const edit = (itemId: string, changes: Partial<Draft>): void =>
		setDrafts((current) => ({
			...current,
			[itemId]: { ...(current[itemId] ?? blank()), ...changes },
		}));
	const submit = async (): Promise<void> => {
		if (!view || busy || done) return;
		setBusy(true);
		setError("");
		try {
			if (Date.now() > view.dispatch.deadlineAt) throw new Error("填报已超过截止时间");
			let totalFiles = 0;
			let totalBytes = 0;
			for (const item of view.items) {
				const draft = drafts[item.id] ?? blank();
				if (!draft.verdict) throw new Error(`请填写「${item.title}」的排查结论`);
				if (draft.files.length > 16) throw new Error("单项最多上传 16 个附件");
				totalFiles += draft.files.length;
				totalBytes += draft.files.reduce((size, file) => size + file.size, 0);
				if (totalFiles > 32 || totalBytes > 64 * 1024 * 1024) throw new Error("本次填报附件超过配额");
				if (item.required_evidence === "text" && !draft.evidenceText.trim())
					throw new Error(`「${item.title}」需填写文字证据`);
				if (item.required_evidence === "screenshot" && !draft.files.some((file) => file.type.startsWith("image/")))
					throw new Error(`「${item.title}」需上传截图`);
				if (item.required_evidence === "file" && draft.files.length === 0)
					throw new Error(`「${item.title}」需上传附件`);
				if (item.required_evidence === "command_output" && !draft.evidenceText.trim() && draft.files.length === 0)
					throw new Error(`「${item.title}」需提供命令输出证据`);
				for (const file of draft.files) {
					if (!media.has(file.type) || file.size < 1 || file.size > 8 * 1024 * 1024)
						throw new Error("附件类型或大小无效（单件上限 8 MiB）");
				}
			}
			const answers: Array<{
				checklistItemId: string;
				verdict: "hit" | "clear" | "na";
				evidenceText: string;
				evidenceFiles: string[];
			}> = [];
			for (const item of view.items) {
				const draft = drafts[item.id] ?? blank();
				if (!draft.verdict) throw new Error(`请填写「${item.title}」的排查结论`);
				const evidenceFiles: string[] = [];
				for (const file of draft.files) {
					const uploaded = await apiJson<EvidenceUpload>(`${base}/evidence`, {
						...publicRequest,
						method: "POST",
						headers: { "content-type": file.type },
						body: file,
					});
					evidenceFiles.push(uploaded.id);
				}
				answers.push({
					checklistItemId: item.id,
					verdict: draft.verdict,
					evidenceText: draft.evidenceText,
					evidenceFiles,
				});
			}
			await apiJson(`${base}`, {
				...publicRequest,
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ answers }),
			});
			setDone(true);
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "提交失败");
		} finally {
			setBusy(false);
		}
	};
	const dispute = async (): Promise<void> => {
		if (busy || done) return;
		const reason = disputeReason.trim();
		if (!reason || reason.length > 2048) {
			setError("争议说明需为 1–2048 字");
			return;
		}
		setBusy(true);
		setError("");
		try {
			await apiJson(`${base}/dispute`, {
				...publicRequest,
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ reason }),
			});
			setDone(true);
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "申诉失败");
		} finally {
			setBusy(false);
		}
	};

	return (
		<main className="fill-page">
			<header className="fill-header">
				<strong>灵镜智查</strong>
				<span>责任人排查填报</span>
			</header>
			{error && (
				<p className="fill-error" role="alert">
					{error}
				</p>
			)}
			{done ? (
				<section className="fill-card" aria-live="polite">
					<h1>{disputeOpen ? "争议申诉已提交" : "排查结果已提交"}</h1>
					<p>本链接已完成填报，请勿重复提交或转发。</p>
				</section>
			) : view ? (
				<>
					<section className="fill-card">
						<h1>{view.campaign.title}</h1>
						<p>{view.campaign.scopeSummary}</p>
						<dl>
							<div>
								<dt>责任系统</dt>
								<dd>{view.system.name}</dd>
							</div>
							<div>
								<dt>截止时间</dt>
								<dd>{new Date(view.dispatch.deadlineAt).toLocaleString("zh-CN")}</dd>
							</div>
						</dl>
						<p className="fill-note">仅可填报上述系统；全部条目完成后统一提交。请勿转发此链接。</p>
					</section>
					{disputeOpen ? (
						<section className="fill-card">
							<h2>发起争议申诉</h2>
							<label htmlFor="fill-dispute">争议说明</label>
							<textarea
								id="fill-dispute"
								maxLength={2048}
								value={disputeReason}
								onChange={(event) => setDisputeReason(event.target.value)}
							/>
							<div className="fill-actions">
								<button type="button" onClick={() => setDisputeOpen(false)}>
									返回填报
								</button>
								<button type="button" disabled={busy} onClick={() => void dispute()}>
									提交争议
								</button>
							</div>
						</section>
					) : (
						<>
							{view.items.map((item) => (
								<section className="fill-card" key={item.id}>
									<h2>
										{item.seq}. {item.title}
									</h2>
									<p className="fill-category">{item.category}</p>
									<p>{item.requirement}</p>
									<p className="fill-note">填报指引：{item.fill_guide}</p>
									<label htmlFor={`verdict-${item.id}`}>排查结论</label>
									<select
										id={`verdict-${item.id}`}
										value={drafts[item.id]?.verdict ?? ""}
										onChange={(event) => edit(item.id, { verdict: event.target.value as Draft["verdict"] })}
									>
										<option value="">请选择</option>
										<option value="hit">命中风险</option>
										<option value="clear">未命中</option>
										<option value="na">不适用</option>
									</select>
									<label htmlFor={`evidence-${item.id}`}>证据说明</label>
									<textarea
										id={`evidence-${item.id}`}
										maxLength={16384}
										value={drafts[item.id]?.evidenceText ?? ""}
										onChange={(event) => edit(item.id, { evidenceText: event.target.value })}
									/>
									<label htmlFor={`files-${item.id}`}>上传截图或日志附件（单个不超过 8 MB）</label>
									<fieldset
										aria-label="证据附件上传区"
										className={`fill-dropzone${dragItemId === item.id ? " is-dragging" : ""}`}
										onDragEnter={(event) => {
											event.preventDefault();
											setDragItemId(item.id);
										}}
										onDragOver={(event) => {
											event.preventDefault();
											setDragItemId(item.id);
										}}
										onDragLeave={(event) => {
											event.preventDefault();
											setDragItemId(null);
										}}
										onDrop={(event) => {
											event.preventDefault();
											setDragItemId(null);
											const dropped = Array.from(event.dataTransfer.files ?? []);
											if (dropped.length > 0) {
												const existing = drafts[item.id]?.files ?? [];
												edit(item.id, { files: [...existing, ...dropped].slice(0, 16) });
											}
										}}
									>
										<input
											id={`files-${item.id}`}
											className="fill-file-input"
											type="file"
											multiple
											accept="image/png,image/jpeg,text/plain,application/pdf"
											onChange={(event) => {
												const picked = Array.from(event.target.files ?? []);
												if (picked.length > 0) {
													const existing = drafts[item.id]?.files ?? [];
													edit(item.id, { files: [...existing, ...picked].slice(0, 16) });
												}
											}}
										/>
										<label htmlFor={`files-${item.id}`} className="fill-dropzone-trigger">
											<span className="fill-dropzone-icon" aria-hidden="true">
												↑
											</span>
											<span className="fill-dropzone-copy">
												<strong>拖拽附件到此区域，或点击选择文件</strong>
												<span>支持 PNG / JPG 截图、TXT 日志与 PDF 文档</span>
											</span>
											<span className="fill-dropzone-btn">选择附件</span>
										</label>
										{(drafts[item.id]?.files.length ?? 0) > 0 && (
											<ul className="fill-file-list">
												{(drafts[item.id]?.files ?? []).map((file, fileIndex) => (
													<li key={`${file.name}-${fileIndex}`} className="fill-file-chip">
														<span className="fill-file-name" title={file.name}>
															{file.name}
														</span>
														<span className="fill-file-size">{formatFileSize(file.size)}</span>
														<button
															type="button"
															className="fill-file-remove"
															aria-label={`移除附件 ${file.name}`}
															onClick={() =>
																edit(item.id, {
																	files: (drafts[item.id]?.files ?? []).filter((_, idx) => idx !== fileIndex),
																})
															}
														>
															×
														</button>
													</li>
												))}
											</ul>
										)}
									</fieldset>
									<small>材料要求：{evidenceRequirementLabels[item.required_evidence]}</small>
								</section>
							))}
							<div className="fill-actions">
								<button className="fill-secondary" type="button" disabled={busy} onClick={() => setDisputeOpen(true)}>
									发起争议
								</button>
								<button type="button" disabled={busy} onClick={() => void submit()}>
									{busy ? "提交中…" : "提交排查结论"}
								</button>
							</div>
						</>
					)}
				</>
			) : !error ? (
				<output>正在加载排查任务…</output>
			) : null}
		</main>
	);
}
