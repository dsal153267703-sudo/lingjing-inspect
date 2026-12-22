/** Export business assets & SBOM inventory with Word/PDF notice issue annotations, basis, and exact versions. */
import ExcelJS from "exceljs";
import type {
	createInspectionStore,
	InspectionCampaign,
	InspectionNotice,
	InspectionResult,
	RemediationTask,
} from "../inspection-store.js";
import type {
	BusinessSystem,
	createInventoryStore,
	SbomComponent,
	SystemAsset,
	SystemOwner,
} from "../inventory-store.js";
import { collectAllPages } from "../lib/pagination.js";
import { safeSpreadsheetCell } from "../lib/text-sanitize.js";
import { remediationStatusLabel, styleWorksheetHeader } from "./export-shared.js";
import { parseNoticeAffectedProducts } from "./notice-extractor.js";
import { type AffectedProduct, canonicalProductKey, componentMatchConfidence } from "./sbom-matcher.js";

type InventoryStore = ReturnType<typeof createInventoryStore>;
type InspectionStore = ReturnType<typeof createInspectionStore>;

interface MatchedComponentRef {
	id?: string;
	name?: string;
	version?: string;
	purl?: string;
	source?: string;
	installPath?: string;
	agentId?: string | null;
}

export interface InventoryIssueFinding {
	systemId: string;
	systemName: string;
	systemCode: string;
	department: string;
	ownersText: string;
	hostsText: string;
	noticeFilename: string;
	noticeFormat: string;
	campaignId: string | null;
	campaignTitle: string;
	riskType: string;
	componentId: string | null;
	componentName: string;
	componentVersion: string;
	versionRule: string;
	ecosystem: string;
	purl: string;
	cpe: string;
	installPath: string;
	source: string;
	agentId: string;
	basis: string;
	matchMode: string;
	confidence: number | null;
	decisionStatus: string;
	remediationStatus: string;
	remediationDue: string;
}

export interface SystemInventorySummary {
	system: BusinessSystem;
	owners: SystemOwner[];
	assets: SystemAsset[];
	components: SbomComponent[];
	findings: InventoryIssueFinding[];
	hasIssues: boolean;
	issueAppsText: string;
	noticeSourcesText: string;
	basisSummary: string;
	matchModesText: string;
	statusSummary: string;
	remediationSummary: string;
}

export interface InventoryIssueReport {
	generatedAt: number;
	campaignFilter: string | null;
	systemFilter: string | null;
	systems: SystemInventorySummary[];
	findings: InventoryIssueFinding[];
}

const allRows = collectAllPages;
const safeText = safeSpreadsheetCell;
const configure = styleWorksheetHeader;
const parseAffectedProducts = parseNoticeAffectedProducts;

function parseMatchedComponents(raw: string): MatchedComponentRef[] {
	try {
		const parsed = JSON.parse(raw) as unknown;
		if (!Array.isArray(parsed)) return [];
		return parsed.filter((item): item is MatchedComponentRef => item !== null && typeof item === "object");
	} catch {
		return [];
	}
}

function decisionLabel(decision: string): string {
	switch (decision) {
		case "confirmed_in":
			return "已确认纳入排查";
		case "confirmed_out":
			return "管理员已排除";
		case "pending":
			return "待管理员确认";
		default:
			return decision || "待确认";
	}
}

const remediationLabel = (status: string): string => remediationStatusLabel(status, "未建工单");

function formatDate(ts: number | null | undefined): string {
	return ts ? new Date(ts).toISOString().replace("T", " ").slice(0, 19) : "";
}

function formatOwners(owners: SystemOwner[]): string {
	return owners.map((o) => `${o.name}(${o.role}/${o.imChannel}:${o.imUserId})`).join("；");
}

function formatHosts(assets: SystemAsset[]): string {
	return assets
		.map((a) => {
			const parts = [a.hostname, a.hostIp].filter(Boolean).join("/");
			return a.agentId ? `${parts || "未命名主机"} [${a.agentId}]` : parts || "未命名主机";
		})
		.join("；");
}

export interface EffectiveNoticeProduct {
	notice: InspectionNotice;
	product: AffectedProduct;
	canonicalKey: string;
	supersededNotices: string[];
}

/**
 * Resolve standalone notice affected-product rules chronologically:
 * when a newer uploaded notice covers the same canonical product, its version constraint
 * supersedes conflicting older notices; products not covered by newer notices stay active.
 */
export function resolveEffectiveNoticeProducts(notices: readonly InspectionNotice[]): EffectiveNoticeProduct[] {
	const newestFirst = [...notices].sort((a, b) => b.created_at - a.created_at || b.id.localeCompare(a.id));
	const byProduct = new Map<string, { winnerNoticeId: string; entries: EffectiveNoticeProduct[] }>();
	for (const notice of newestFirst) {
		for (const product of parseAffectedProducts(notice)) {
			const key = canonicalProductKey(product.name);
			if (!key) continue;
			const bucket = byProduct.get(key);
			if (bucket) {
				if (bucket.winnerNoticeId === notice.id) {
					bucket.entries.push({ notice, product, canonicalKey: key, supersededNotices: [] });
				} else {
					for (const entry of bucket.entries) {
						if (!entry.supersededNotices.includes(notice.source_filename)) {
							entry.supersededNotices.push(notice.source_filename);
						}
					}
				}
				continue;
			}
			byProduct.set(key, {
				winnerNoticeId: notice.id,
				entries: [{ notice, product, canonicalKey: key, supersededNotices: [] }],
			});
		}
	}
	return [...byProduct.values()].flatMap((bucket) => bucket.entries);
}

function matchProductConstraint(
	component: SbomComponent,
	products: readonly AffectedProduct[],
): AffectedProduct | null {
	let best: AffectedProduct | null = null;
	let bestScore = -1;
	for (const product of products) {
		const score = componentMatchConfidence(component, product);
		if (score !== null && score > bestScore) {
			bestScore = score;
			best = product;
		}
	}
	return best;
}

function summarizeResults(results: InspectionResult[], inspection: InspectionStore): string {
	const hits = results.filter((r) => r.human_verdict === "hit");
	const fn = results.filter((r) => r.ai_triage_flag === "suspected_fn" && !r.human_verdict);
	const fp = results.filter((r) => r.ai_triage_flag === "suspected_fp" && !r.human_verdict);
	const parts: string[] = [];
	if (hits.length) {
		const titles = hits.map((r) => inspection.checklistItems.get(r.checklist_item_id)?.title ?? r.checklist_item_id);
		parts.push(`人工终审确认命中 ${hits.length} 项（${titles.slice(0, 3).join("、")}）`);
	}
	if (fn.length) parts.push(`AI 标出疑似漏报 ${fn.length} 项（待复核）`);
	if (fp.length) parts.push(`AI 标出疑似误报 ${fp.length} 项（待复核）`);
	return parts.join("；");
}

function summarizeRemediation(tasks: RemediationTask[]): { status: string; due: string } {
	if (!tasks.length) return { status: "未生成整改工单", due: "" };
	const status = tasks.map((t) => `${t.title}[${remediationLabel(t.status)}]`).join("；");
	const earliest = Math.min(...tasks.map((t) => t.due_at));
	return { status, due: formatDate(earliest) };
}

export function collectInventoryAssetIssues(options: {
	inventory: InventoryStore;
	inspection: InspectionStore;
	campaignId?: string;
	systemId?: string;
	allowedSystemIds?: ReadonlySet<string> | null;
	allowedComponentIds?: ReadonlySet<string> | null;
	componentScopedSystemIds?: ReadonlySet<string> | null;
	allowedNoticeIds?: ReadonlySet<string> | null;
	allowedCampaignIds?: ReadonlySet<string> | null;
}): InventoryIssueReport {
	const rawSystems: BusinessSystem[] = options.systemId
		? (() => {
				const found = options.inventory.getSystem(options.systemId);
				return found ? [found] : [];
			})()
		: allRows((offset) => options.inventory.listSystems({ limit: 200, offset }));
	const systems =
		options.allowedSystemIds !== undefined && options.allowedSystemIds !== null
			? rawSystems.filter((item) => options.allowedSystemIds?.has(item.id))
			: rawSystems;

	const allNotices = allRows((offset) => options.inspection.notices.list({ limit: 200, offset }));
	const noticeById = new Map(allNotices.map((n) => [n.id, n]));
	const rawCampaigns: InspectionCampaign[] = options.campaignId
		? (() => {
				const found = options.inspection.campaigns.get(options.campaignId);
				return found ? [found] : [];
			})()
		: allRows((offset) => options.inspection.campaigns.list({ limit: 200, offset }));
	const campaigns =
		options.allowedCampaignIds !== undefined && options.allowedCampaignIds !== null
			? rawCampaigns.filter((c) => options.allowedCampaignIds?.has(c.id))
			: rawCampaigns;

	const linkedNoticeIds = new Set(
		campaigns.map((c) => c.notice_id).filter((id): id is string => typeof id === "string" && id.length > 0),
	);
	const standaloneNotices = options.campaignId
		? []
		: allNotices.filter(
				(n) => !linkedNoticeIds.has(n.id) && (!options.allowedNoticeIds || options.allowedNoticeIds.has(n.id)),
			);
	const effectiveStandalone = resolveEffectiveNoticeProducts(standaloneNotices);

	// Preload campaign matches, merged results, and remediation tasks.
	const campaignData = campaigns.map((campaign) => {
		const notice = campaign.notice_id ? noticeById.get(campaign.notice_id) : undefined;
		const products = parseAffectedProducts(notice);
		const matches = allRows((offset) => options.inspection.listImpactMatches(campaign.id, { limit: 200, offset }));
		const results = allRows((offset) => options.inspection.listResults(campaign.id, { limit: 200, offset })).filter(
			(r) => r.source_type === "merged",
		);
		const tasks = allRows((offset) => options.inspection.listRemediationTasks(campaign.id, { limit: 200, offset }));
		return { campaign, notice, products, matches, results, tasks };
	});

	const allFindings: InventoryIssueFinding[] = [];
	const summaries: SystemInventorySummary[] = [];

	for (const rawSystem of systems) {
		const rawComponents = allRows((offset) => options.inventory.listComponents(rawSystem.id, { limit: 200, offset }));
		const scopedCompSubset =
			options.allowedComponentIds !== undefined && options.allowedComponentIds !== null
				? rawComponents.filter((comp) => options.allowedComponentIds?.has(comp.id))
				: [];
		const hasComponentRestriction =
			Boolean(options.componentScopedSystemIds?.has(rawSystem.id)) || scopedCompSubset.length > 0;
		const system = hasComponentRestriction ? { ...rawSystem, techStack: [], remark: "" } : rawSystem;
		const owners = hasComponentRestriction
			? []
			: allRows((offset) => options.inventory.listOwners(system.id, { limit: 200, offset }));
		const assets = hasComponentRestriction
			? []
			: allRows((offset) => options.inventory.listAssets(system.id, { limit: 200, offset }));
		const components = hasComponentRestriction ? scopedCompSubset : rawComponents;
		const componentById = new Map(components.map((c) => [c.id, c]));
		const ownersText = formatOwners(owners);
		const hostsText = formatHosts(assets);
		const systemFindings: InventoryIssueFinding[] = [];
		const seenFindingKeys = new Set<string>();

		const pushFinding = (finding: InventoryIssueFinding): void => {
			if (hasComponentRestriction) {
				const matchesAllowed =
					finding.componentId !== null
						? componentById.has(finding.componentId)
						: components.some(
								(c) =>
									c.name.toLowerCase() === finding.componentName.toLowerCase() &&
									c.version.toLowerCase() === finding.componentVersion.toLowerCase(),
							);
				if (!matchesAllowed) return;
			}
			const scopeKey = finding.componentId ?? finding.installPath.toLowerCase();
			const dedupKey = `${finding.systemId}|${finding.campaignId ?? finding.noticeFilename}|${finding.componentName.toLowerCase()}|${finding.componentVersion.toLowerCase()}|${scopeKey}`;
			if (seenFindingKeys.has(dedupKey)) return;
			seenFindingKeys.add(dedupKey);
			systemFindings.push(finding);
			allFindings.push(finding);
		};

		for (const { campaign, notice, products, matches, results, tasks } of campaignData) {
			const sysMatches = matches.filter(
				(m) =>
					m.system_id === system.id && m.operator_decision !== "confirmed_out" && m.operator_decision !== "excluded",
			);
			const sysResults = hasComponentRestriction ? [] : results.filter((r) => r.system_id === system.id);
			const sysTasks = hasComponentRestriction ? [] : tasks.filter((t) => t.system_id === system.id);
			const noticeFilename = notice?.source_filename ?? "未关联通知原文";
			const noticeFormat = notice?.file_type ?? "";
			const rem = summarizeRemediation(sysTasks);
			const resultNote = summarizeResults(sysResults, options.inspection);
			const hasFinalHit = sysResults.some((r) => r.human_verdict === "hit");
			const hasSuspectedFn = sysResults.some((r) => r.ai_triage_flag === "suspected_fn");

			let addedComponentFindingForCampaign = false;

			// 1. Persisted impact matches (deterministic SBOM or AI semantic).
			for (const match of sysMatches) {
				const parsedRefs = parseMatchedComponents(match.matched_components);
				const modeLabel =
					match.match_mode === "deterministic_sbom"
						? "SBOM/技术栈确定性匹配"
						: match.match_mode === "ai_semantic"
							? "AI 语义画像初筛"
							: match.match_mode;
				const baseStatus = hasFinalHit
					? `${decisionLabel(match.operator_decision)} / 人工终审命中(hit)`
					: hasSuspectedFn
						? `${decisionLabel(match.operator_decision)} / 疑似漏报待复核`
						: decisionLabel(match.operator_decision);

				if (parsedRefs.length > 0) {
					for (const ref of parsedRefs) {
						const liveComp =
							(ref.id ? componentById.get(ref.id) : undefined) ??
							components.find(
								(c) =>
									c.name.toLowerCase() === (ref.name ?? "").toLowerCase() &&
									(!ref.version || c.version === ref.version),
							);
						const compName = liveComp?.name ?? ref.name ?? "未知组件";
						const compVersion = liveComp?.version ?? ref.version ?? "未采集版本";
						const matchedRule = liveComp
							? matchProductConstraint(liveComp, products)
							: (products.find((p) => p.name.toLowerCase().includes(compName.toLowerCase())) ?? null);
						const versionRule = matchedRule?.versionConstraint ?? (matchedRule ? "按组件名命中（无限定区间）" : "");
						const basisParts = [
							notice ? `来源文件《${notice.source_filename}》(${notice.file_type})` : `专项《${campaign.title}》`,
							matchedRule
								? `受影响产品规则：${matchedRule.name}${matchedRule.versionConstraint ? ` ${matchedRule.versionConstraint}` : ""}`
								: "",
							`当前检出版本：${compName} ${compVersion}`,
							hasComponentRestriction ? "匹配依据：已分配组件命中" : match.reason ? `匹配依据：${match.reason}` : "",
							resultNote,
						].filter(Boolean);
						pushFinding({
							systemId: system.id,
							systemName: system.name,
							systemCode: system.code,
							department: system.department,
							ownersText,
							hostsText,
							noticeFilename,
							noticeFormat,
							campaignId: campaign.id,
							campaignTitle: campaign.title,
							riskType: campaign.risk_type,
							componentId: liveComp?.id ?? ref.id ?? null,
							componentName: compName,
							componentVersion: compVersion,
							versionRule,
							ecosystem: liveComp?.ecosystem ?? "",
							purl: liveComp?.purl ?? ref.purl ?? "",
							cpe: liveComp?.cpe ?? "",
							installPath: liveComp?.installPath ?? ref.installPath ?? "",
							source: liveComp?.source ?? ref.source ?? "impact_match",
							agentId: liveComp?.agentId ?? ref.agentId ?? "",
							basis: basisParts.join("；"),
							matchMode: modeLabel,
							confidence: match.confidence,
							decisionStatus: baseStatus,
							remediationStatus: rem.status,
							remediationDue: rem.due,
						});
						addedComponentFindingForCampaign = true;
					}
				} else {
					// Check if live SBOM components match the linked notice's affectedProducts!
					const liveHits: Array<{ component: SbomComponent; product: AffectedProduct; score: number }> = [];
					for (const component of components) {
						const prod = matchProductConstraint(component, products);
						if (prod) {
							const score = componentMatchConfidence(component, prod) ?? match.confidence;
							liveHits.push({ component, product: prod, score });
						}
					}
					if (liveHits.length > 0) {
						for (const hit of liveHits) {
							const basisParts = [
								notice ? `来源文件《${notice.source_filename}》(${notice.file_type})` : `专项《${campaign.title}》`,
								`受影响产品规则：${hit.product.name}${hit.product.versionConstraint ? ` ${hit.product.versionConstraint}` : ""}`,
								`实时 SBOM 检出版本：${hit.component.name} ${hit.component.version}`,
								hasComponentRestriction
									? "专项匹配依据：已分配组件命中"
									: match.reason
										? `专项匹配依据：${match.reason}`
										: "",
								resultNote,
							].filter(Boolean);
							pushFinding({
								systemId: system.id,
								systemName: system.name,
								systemCode: system.code,
								department: system.department,
								ownersText,
								hostsText,
								noticeFilename,
								noticeFormat,
								campaignId: campaign.id,
								campaignTitle: campaign.title,
								riskType: campaign.risk_type,
								componentId: hit.component.id,
								componentName: hit.component.name,
								componentVersion: hit.component.version,
								versionRule: hit.product.versionConstraint ?? "按组件名命中",
								ecosystem: hit.component.ecosystem,
								purl: hit.component.purl,
								cpe: hit.component.cpe,
								installPath: hit.component.installPath,
								source: hit.component.source,
								agentId: hit.component.agentId ?? "",
								basis: basisParts.join("；"),
								matchMode: modeLabel,
								confidence: Math.max(match.confidence, hit.score),
								decisionStatus: baseStatus,
								remediationStatus: rem.status,
								remediationDue: rem.due,
							});
							addedComponentFindingForCampaign = true;
						}
					} else {
						// System-level semantic or manual match without pinned SBOM component coordinate.
						const basisParts = [
							notice ? `来源文件《${notice.source_filename}》(${notice.file_type})` : `专项《${campaign.title}》`,
							hasComponentRestriction ? "" : match.reason ? `研判依据：${match.reason}` : "",
							system.techStack.length ? `系统技术栈：${system.techStack.join(", ")}` : "",
							resultNote,
						].filter(Boolean);
						pushFinding({
							systemId: system.id,
							systemName: system.name,
							systemCode: system.code,
							department: system.department,
							ownersText,
							hostsText,
							noticeFilename,
							noticeFormat,
							campaignId: campaign.id,
							campaignTitle: campaign.title,
							riskType: campaign.risk_type,
							componentId: null,
							componentName: products.map((p) => p.name).join(" / ") || "系统级排查命中",
							componentVersion: "详见技术栈或人工证据",
							versionRule: products
								.map((p) => (p.versionConstraint ? `${p.name} ${p.versionConstraint}` : p.name))
								.join("；"),
							ecosystem: "",
							purl: "",
							cpe: "",
							installPath: "",
							source: match.match_mode,
							agentId: "",
							basis: basisParts.join("；"),
							matchMode: modeLabel,
							confidence: match.confidence,
							decisionStatus: baseStatus,
							remediationStatus: rem.status,
							remediationDue: rem.due,
						});
						addedComponentFindingForCampaign = true;
					}
				}
			}

			// 2. Also surface live SBOM matches against every affected product in the campaign notice (pushFinding deduplicates).
			if (products.length > 0) {
				const excluded = matches.some(
					(m) =>
						m.system_id === system.id &&
						(m.operator_decision === "confirmed_out" || m.operator_decision === "excluded"),
				);
				if (!excluded) {
					for (const component of components) {
						const prod = matchProductConstraint(component, products);
						if (!prod) continue;
						const score = componentMatchConfidence(component, prod) ?? 0.93;
						const basisParts = [
							notice ? `来源文件《${notice.source_filename}》(${notice.file_type})` : `专项《${campaign.title}》`,
							`受影响产品规则：${prod.name}${prod.versionConstraint ? ` ${prod.versionConstraint}` : ""}`,
							`SBOM 实时对照命中当前版本 ${component.version}（待管理员确认，静态组件命中不等于漏洞已证实）`,
							resultNote,
						].filter(Boolean);
						pushFinding({
							systemId: system.id,
							systemName: system.name,
							systemCode: system.code,
							department: system.department,
							ownersText,
							hostsText,
							noticeFilename,
							noticeFormat,
							campaignId: campaign.id,
							campaignTitle: campaign.title,
							riskType: campaign.risk_type,
							componentId: component.id,
							componentName: component.name,
							componentVersion: component.version,
							versionRule: prod.versionConstraint ?? "按组件名命中",
							ecosystem: component.ecosystem,
							purl: component.purl,
							cpe: component.cpe,
							installPath: component.installPath,
							source: component.source,
							agentId: component.agentId ?? "",
							basis: basisParts.join("；"),
							matchMode: "SBOM 实时对照通知规则",
							confidence: score,
							decisionStatus: hasFinalHit ? "人工终审命中(hit)" : "待管理员确认(静态预匹配)",
							remediationStatus: rem.status,
							remediationDue: rem.due,
						});
						addedComponentFindingForCampaign = true;
					}
				}
			}

			// 3. Surface confirmed human_verdict='hit' or suspected_fn results even when no impact_match existed.
			if (!addedComponentFindingForCampaign && (hasFinalHit || hasSuspectedFn)) {
				const flagged = sysResults.filter((r) => r.human_verdict === "hit" || r.ai_triage_flag === "suspected_fn");
				for (const row of flagged) {
					const item = options.inspection.checklistItems.get(row.checklist_item_id);
					const basisParts = [
						notice ? `来源文件《${notice.source_filename}》(${notice.file_type})` : `专项《${campaign.title}》`,
						item ? `检查项：${item.title}` : "",
						row.ai_triage_reason ? `甄别依据：${row.ai_triage_reason}` : "",
						row.evidence_text ? `证据摘要：${row.evidence_text.slice(0, 240)}` : "",
					].filter(Boolean);
					pushFinding({
						systemId: system.id,
						systemName: system.name,
						systemCode: system.code,
						department: system.department,
						ownersText,
						hostsText,
						noticeFilename,
						noticeFormat,
						campaignId: campaign.id,
						campaignTitle: campaign.title,
						riskType: campaign.risk_type,
						componentId: null,
						componentName: item?.title ?? "排查检查项命中",
						componentVersion: "见核查证据",
						versionRule: item?.requirement.slice(0, 120) ?? "",
						ecosystem: "",
						purl: "",
						cpe: "",
						installPath: "",
						source: row.source_type,
						agentId: "",
						basis: basisParts.join("；"),
						matchMode: row.human_verdict === "hit" ? "排查人工终审命中" : "AI 交叉甄别疑似漏报",
						confidence: row.ai_triage_confidence || null,
						decisionStatus: row.human_verdict === "hit" ? "人工终审命中(hit)" : "疑似漏报待人工复核",
						remediationStatus: rem.status,
						remediationDue: rem.due,
					});
				}
			}
		}

		// 4. Standalone parsed Word/PDF notices (chronological latest-file-wins per canonical product;
		// older notices' uncovered products remain active).
		for (const component of components) {
			let bestEntry: EffectiveNoticeProduct | null = null;
			let bestScore = -1;
			for (const entry of effectiveStandalone) {
				const score = componentMatchConfidence(component, entry.product);
				if (score !== null && score > bestScore) {
					bestScore = score;
					bestEntry = entry;
				}
			}
			if (!bestEntry) continue;
			const { notice, product: prod, supersededNotices } = bestEntry;
			const supersededNote =
				supersededNotices.length > 0
					? `（按上传先后优先采用最新文件，已覆盖旧文件《${supersededNotices.join("》《")}》冲突规则）`
					: "";
			pushFinding({
				systemId: system.id,
				systemName: system.name,
				systemCode: system.code,
				department: system.department,
				ownersText,
				hostsText,
				noticeFilename: notice.source_filename,
				noticeFormat: notice.file_type,
				campaignId: null,
				campaignTitle: `${notice.title}（未创建专项）`,
				riskType: "通知预匹配",
				componentId: component.id,
				componentName: component.name,
				componentVersion: component.version,
				versionRule: prod.versionConstraint ?? "按组件名命中",
				ecosystem: component.ecosystem,
				purl: component.purl,
				cpe: component.cpe,
				installPath: component.installPath,
				source: component.source,
				agentId: component.agentId ?? "",
				basis: `来源文件《${notice.source_filename}》(${notice.file_type})${supersededNote}；受影响产品规则：${prod.name}${prod.versionConstraint ? ` ${prod.versionConstraint}` : ""}；当前 SBOM 版本：${component.version}（待建专项人工确认）`,
				matchMode: "通知原文 SBOM 预匹配",
				confidence: bestScore,
				decisionStatus: "待建专项/人工确认",
				remediationStatus: "未生成整改工单",
				remediationDue: "",
			});
		}

		const issueAppsText = [
			...new Set(
				systemFindings.map((f) =>
					f.versionRule
						? `${f.componentName}@${f.componentVersion} (规则: ${f.versionRule})`
						: `${f.componentName}@${f.componentVersion}`,
				),
			),
		].join("；");
		const noticeSourcesText = [
			...new Set(
				systemFindings.map((f) =>
					f.noticeFormat
						? `[${f.noticeFormat.toUpperCase()}] ${f.noticeFilename} → ${f.campaignTitle}`
						: f.campaignTitle,
				),
			),
		].join("；");
		const basisSummary = [...new Set(systemFindings.map((f) => f.basis))].join(" || ");
		const matchModesText = [
			...new Set(
				systemFindings.map((f) => (f.confidence !== null ? `${f.matchMode}(${f.confidence.toFixed(2)})` : f.matchMode)),
			),
		].join("；");
		const statusSummary = [...new Set(systemFindings.map((f) => f.decisionStatus))].join("；");
		const remediationSummary = [
			...new Set(systemFindings.map((f) => f.remediationStatus).filter((s) => s && s !== "未生成整改工单")),
		].join("；");

		summaries.push({
			system,
			owners,
			assets,
			components,
			findings: systemFindings,
			hasIssues: systemFindings.length > 0,
			issueAppsText,
			noticeSourcesText,
			basisSummary,
			matchModesText,
			statusSummary,
			remediationSummary,
		});
	}

	return {
		generatedAt: Date.now(),
		campaignFilter: options.campaignId ?? null,
		systemFilter: options.systemId ?? null,
		systems: summaries,
		findings: allFindings,
	};
}

/** Generate a 3-sheet Excel workbook detailing business assets, Word/PDF detected issues, basis, and exact app versions. */
export async function exportInventoryAssetDetails(options: {
	inventory: InventoryStore;
	inspection: InspectionStore;
	campaignId?: string;
	systemId?: string;
	allowedSystemIds?: ReadonlySet<string> | null;
	allowedComponentIds?: ReadonlySet<string> | null;
	componentScopedSystemIds?: ReadonlySet<string> | null;
	allowedNoticeIds?: ReadonlySet<string> | null;
	allowedCampaignIds?: ReadonlySet<string> | null;
}): Promise<Buffer> {
	const report = collectInventoryAssetIssues(options);
	const workbook = new ExcelJS.Workbook();
	workbook.creator = "LingJing Inspect";
	workbook.subject = "业务系统资产、SBOM 与 Word/PDF 识别问题明细";
	workbook.created = new Date(report.generatedAt);

	const summarySheet = workbook.addWorksheet("资产问题总览");
	const issuesSheet = workbook.addWorksheet("存在问题的应用与版本明细");
	const sbomSheet = workbook.addWorksheet("全量 SBOM 组件明细");

	configure(
		summarySheet,
		[
			"业务系统",
			"系统编码",
			"所属部门",
			"重要级别",
			"部署环境",
			"责任人",
			"关联主机与终端",
			"技术栈",
			"SBOM 组件数",
			"是否存在识别问题",
			"识别来源（Word/PDF 通知与专项）",
			"具体存在问题的应用及版本号",
			"识别依据与研判详情",
			"匹配方式与置信度",
			"确认与终审状态",
			"整改状态",
		],
		[26, 18, 18, 12, 12, 30, 32, 28, 14, 18, 38, 42, 54, 28, 28, 30],
	);

	configure(
		issuesSheet,
		[
			"业务系统",
			"系统编码",
			"所属部门",
			"责任人",
			"关联主机与终端",
			"来源文档（Word/PDF）",
			"关联排查专项",
			"风险类型",
			"存在问题的应用/组件",
			"具体问题版本号",
			"通知版本规则",
			"生态",
			"PURL / CPE",
			"安装路径 / 采集终端",
			"识别依据",
			"匹配方式",
			"置信度",
			"确认与终审状态",
			"整改状态",
			"整改截止时间",
		],
		[24, 16, 16, 26, 28, 30, 32, 16, 22, 18, 22, 12, 34, 28, 56, 22, 12, 24, 28, 22],
	);

	configure(
		sbomSheet,
		[
			"业务系统",
			"系统编码",
			"所属部门",
			"应用/组件名称",
			"当前版本号",
			"生态",
			"PURL",
			"CPE",
			"安装路径",
			"采集来源",
			"采集终端 ID",
			"采集时间",
			"是否命中 Word/PDF 问题",
			"关联通知/专项",
			"问题识别依据与版本规则",
		],
		[24, 16, 16, 24, 18, 12, 36, 28, 26, 16, 22, 22, 22, 34, 52],
	);

	function criticalityLabel(value: string): string {
		switch (value) {
			case "core":
				return "核心系统";
			case "important":
				return "重要系统";
			default:
				return "非核心系统";
		}
	}

	function envLabel(value: string): string {
		switch (value) {
			case "prod":
				return "生产环境";
			case "staging":
				return "预发环境";
			case "test":
				return "测试环境";
			default:
				return value;
		}
	}

	for (const entry of report.systems) {
		const row = summarySheet.addRow([
			safeText(entry.system.name),
			safeText(entry.system.code),
			safeText(entry.system.department),
			safeText(criticalityLabel(entry.system.criticality)),
			safeText(envLabel(entry.system.env)),
			safeText(formatOwners(entry.owners)),
			safeText(formatHosts(entry.assets)),
			safeText(entry.system.techStack.join(", ")),
			entry.components.length,
			entry.hasIssues ? `存在问题（${entry.findings.length} 项）` : "未发现问题",
			safeText(entry.noticeSourcesText || "—"),
			safeText(entry.issueAppsText || "—"),
			safeText(entry.basisSummary || "—"),
			safeText(entry.matchModesText || "—"),
			safeText(entry.statusSummary || "—"),
			safeText(entry.remediationSummary || "—"),
		]);
		if (entry.hasIssues) {
			row.fill = { type: "pattern", pattern: "solid", fgColor: { argb: "FFFFF1F2" } };
		}
	}

	for (const finding of report.findings) {
		const row = issuesSheet.addRow([
			safeText(finding.systemName),
			safeText(finding.systemCode),
			safeText(finding.department),
			safeText(finding.ownersText),
			safeText(finding.hostsText),
			safeText(finding.noticeFormat ? `${finding.noticeFilename} (${finding.noticeFormat})` : finding.noticeFilename),
			safeText(finding.campaignTitle),
			safeText(finding.riskType),
			safeText(finding.componentName),
			safeText(finding.componentVersion),
			safeText(finding.versionRule || "—"),
			safeText(finding.ecosystem || "—"),
			safeText([finding.purl, finding.cpe].filter(Boolean).join(" | ") || "—"),
			safeText([finding.installPath, finding.agentId].filter(Boolean).join(" / ") || finding.source || "—"),
			safeText(finding.basis),
			safeText(finding.matchMode),
			finding.confidence !== null ? Number(finding.confidence.toFixed(2)) : "",
			safeText(finding.decisionStatus),
			safeText(finding.remediationStatus),
			safeText(finding.remediationDue),
		]);
		row.fill = { type: "pattern", pattern: "solid", fgColor: { argb: "FFFFF1F2" } };
	}

	for (const entry of report.systems) {
		for (const comp of entry.components) {
			const matched = entry.findings.filter(
				(f) =>
					f.componentId === comp.id ||
					(f.componentName.toLowerCase() === comp.name.toLowerCase() &&
						f.componentVersion.toLowerCase() === comp.version.toLowerCase()),
			);
			const hit = matched.length > 0;
			const row = sbomSheet.addRow([
				safeText(entry.system.name),
				safeText(entry.system.code),
				safeText(entry.system.department),
				safeText(comp.name),
				safeText(comp.version),
				safeText(comp.ecosystem),
				safeText(comp.purl),
				safeText(comp.cpe),
				safeText(comp.installPath),
				safeText(comp.source),
				safeText(comp.agentId ?? ""),
				safeText(formatDate(comp.collectedAt)),
				hit ? "是" : "否",
				safeText(
					hit
						? [
								...new Set(
									matched.map((f) =>
										f.noticeFormat
											? `[${f.noticeFormat.toUpperCase()}] ${f.noticeFilename} / ${f.campaignTitle}`
											: f.campaignTitle,
									),
								),
							].join("；")
						: "—",
				),
				safeText(hit ? [...new Set(matched.map((f) => f.basis))].join(" || ") : "—"),
			]);
			if (hit) {
				row.fill = { type: "pattern", pattern: "solid", fgColor: { argb: "FFFFF1F2" } };
			}
		}
	}

	return Buffer.from(await workbook.xlsx.writeBuffer());
}
