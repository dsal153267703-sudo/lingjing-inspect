import { randomBytes } from "node:crypto";
import ExcelJS from "exceljs";
import { describe, expect, it, vi } from "vitest";
import { createAgentStore } from "../src/agent-store.js";
import { archiveInspectionSummary, exportInspectionLedger } from "../src/agents/report-exporter.js";
import { finalizeTriage, triageCampaign } from "../src/agents/triage-engine.js";
import { openDatabase } from "../src/db.js";
import { createInspectionStore, hashFillToken, type InspectionResult } from "../src/inspection-store.js";
import { createInventoryStore } from "../src/inventory-store.js";
import { createReportStore } from "../src/report-store.js";

function fixture() {
	const db = openDatabase(":memory:");
	const inventory = createInventoryStore(db);
	const inspection = createInspectionStore(db);
	const reports = createReportStore(db);
	const agents = createAgentStore(db, randomBytes(32));
	const system = inventory.createSystem({
		id: "system-1",
		code: "SYS-01",
		name: "=DANGEROUS() Portal",
		department: "Security",
	});
	const notice = inspection.notices.create({
		id: "notice-1",
		title: "Component inspection",
		source_filename: "notice.txt",
		file_type: "txt",
		file_sha256: "a".repeat(64),
		storage_path: "data/notices/notice-1",
		raw_text: "component check",
		extracted_json: JSON.stringify({ affectedProducts: [{ name: "tomcat", versionConstraint: "<9.0.85" }] }),
		parse_status: "confirmed",
		parse_error: null,
		created_at: 100,
		updated_at: 100,
	});
	const campaign = inspection.campaigns.create({
		id: "campaign-1",
		notice_id: notice.id,
		title: "<script>alert(1)</script> inspection",
		risk_type: "component",
		scope_summary: "Production services",
		deadline_at: Date.now() + 86_400_000,
		status: "collecting",
		created_by: "admin",
		created_at: 100,
		updated_at: 100,
	});
	const item = inspection.checklistItems.create({
		id: "item-1",
		campaign_id: campaign.id,
		seq: 1,
		category: "middleware",
		title: "Tomcat version",
		requirement: "Verify affected version",
		fill_guide: "Attach version output",
		mapped_rule_id: null,
		probe_key: "service_version",
		probe_params_json: "{}",
		required_evidence: "command_output",
	});
	const owner = inventory.createOwner({
		id: "owner-1",
		systemId: system.id,
		name: "Owner",
		imChannel: "feishu",
		imUserId: "owner-1",
	});
	const token = agents.createToken({ id: "token-1", label: "agent", plainToken: "secret-agent-token" });
	const agent = agents.createAgent({
		id: "agent-1",
		hostname: "host-1",
		displayName: "Host 1",
		osType: "linux",
		osDistro: "Kylin V10",
		osArch: "amd64",
		agentVersion: "1.0.0",
		tokenId: token.id,
		deviceSecret: randomBytes(32),
	});
	const dispatch = inspection.dispatches.create({
		id: "dispatch-1",
		campaign_id: campaign.id,
		system_id: system.id,
		owner_id: owner.id,
		agent_id: agent.id,
		fill_token_hash: hashFillToken("a".repeat(32)),
		dispatch_channel: "im_and_agent",
		im_status: "sent",
		im_error: null,
		agent_job_status: "done",
		fill_status: "submitted",
		sent_at: 200,
		submitted_at: 300,
		deadline_at: campaign.deadline_at,
	});
	return { db, inventory, inspection, reports, agents, system, campaign, item, owner, agent, dispatch };
}
function result(
	f: ReturnType<typeof fixture>,
	source: "owner_manual" | "agent_auto",
	verdict: string,
	evidence: string,
): InspectionResult {
	return f.inspection.results.create({
		id: `${source}-${f.inspection.listResults(f.campaign.id).length}`,
		campaign_id: f.campaign.id,
		dispatch_id: f.dispatch.id,
		system_id: f.system.id,
		checklist_item_id: f.item.id,
		source_type: source,
		verdict,
		evidence_text: evidence,
		evidence_files: "[]",
		ai_triage_flag: "pending",
		ai_triage_reason: "",
		ai_triage_confidence: 0,
		human_verdict: null,
		human_reviewer: null,
		created_at: Date.now(),
		updated_at: Date.now(),
	});
}

describe("unified-db triage and report", () => {
	it("marks owner-clear/agent-hit as suspected_fn and does not let AI erase exact contradiction", async () => {
		const f = fixture();
		try {
			const manual = result(f, "owner_manual", "clear", "No affected version");
			const measured = result(f, "agent_auto", "hit", "Tomcat 9.0.80 listening");
			const reviewRequired = vi.fn();
			const merged = await triageCampaign({
				campaignId: f.campaign.id,
				inspection: f.inspection,
				inventory: f.inventory,
				review: async () => ({ flag: "verified", reason: "model says clear", confidence: 0.99 }),
				onReviewRequired: reviewRequired,
			});
			expect(merged).toHaveLength(1);
			expect(merged[0]).toMatchObject({ source_type: "merged", verdict: "hit", ai_triage_flag: "suspected_fn" });
			expect(reviewRequired).toHaveBeenCalledTimes(1);
			expect(f.inspection.results.get(manual.id)).toEqual(manual);
			expect(f.inspection.results.get(measured.id)).toEqual(measured);
			const repeat = await triageCampaign({
				campaignId: f.campaign.id,
				inspection: f.inspection,
				inventory: f.inventory,
			});
			expect(repeat[0]?.id).toBe(merged[0]?.id);
			expect(f.inspection.listResults(f.campaign.id)).toHaveLength(3);
		} finally {
			f.db.close();
		}
	});

	it("uses notice product constraints and live SBOM to flag a false-negative even without a probe", async () => {
		const f = fixture();
		try {
			result(f, "owner_manual", "clear", "No middleware");
			f.inventory.createComponent({
				systemId: f.system.id,
				agentId: f.agent.id,
				source: "agent_jar",
				ecosystem: "maven",
				name: "tomcat",
				version: "9.0.80",
				purl: "pkg:maven/org.apache.tomcat/tomcat@9.0.80",
			});
			const merged = await triageCampaign({
				campaignId: f.campaign.id,
				inspection: f.inspection,
				inventory: f.inventory,
			});
			expect(merged[0]?.ai_triage_flag).toBe("suspected_fn");
			expect(merged[0]?.ai_triage_confidence).toBeGreaterThanOrEqual(0.9);
		} finally {
			f.db.close();
		}
	});

	it("keeps human final verdict and blocks silent reversal after remediation exists", async () => {
		const f = fixture();
		try {
			result(f, "owner_manual", "hit", "Affected");
			const merged = (
				await triageCampaign({ campaignId: f.campaign.id, inspection: f.inspection, inventory: f.inventory })
			)[0];
			if (!merged) throw new Error("Missing triage row");
			const onFinalHit = vi.fn();
			const final = await finalizeTriage({
				inspection: f.inspection,
				resultId: merged.id,
				verdict: "hit",
				reviewer: "admin",
				onFinalHit,
			});
			expect(final.human_verdict).toBe("hit");
			expect(onFinalHit).toHaveBeenCalledWith(final);
			f.inspection.remediationTasks.create({
				id: "task-1",
				campaign_id: f.campaign.id,
				result_id: final.id,
				system_id: f.system.id,
				owner_id: f.owner.id,
				title: "Upgrade",
				severity: "high",
				status: "open",
				dispute_reason: null,
				remediation_note: null,
				due_at: Date.now() + 86_400_000,
				remind_count: 0,
				last_reminded_at: null,
				verified_by: null,
				closed_at: null,
				created_at: Date.now(),
				updated_at: Date.now(),
			});
			await expect(
				finalizeTriage({ inspection: f.inspection, resultId: final.id, verdict: "clear", reviewer: "admin" }),
			).rejects.toThrow("Remediation already exists");
		} finally {
			f.db.close();
		}
	});

	it("exports exactly four scoped sheets, escapes formula cells, and archives idempotent safe report", async () => {
		const f = fixture();
		try {
			f.inspection.impactMatches.create({
				id: "match-1",
				campaign_id: f.campaign.id,
				system_id: f.system.id,
				match_mode: "deterministic_sbom",
				confidence: 0.95,
				matched_components: "[]",
				reason: "Tomcat 9.0.80",
				operator_decision: "confirmed_in",
				updated_at: Date.now(),
			});
			result(f, "owner_manual", "clear", "No issue");
			result(f, "agent_auto", "hit", "Version matched");
			const merged = (
				await triageCampaign({ campaignId: f.campaign.id, inspection: f.inspection, inventory: f.inventory })
			)[0];
			if (!merged) throw new Error("Missing triage row");
			await finalizeTriage({ inspection: f.inspection, resultId: merged.id, verdict: "hit", reviewer: "admin" });
			f.agents.appendAudit({
				agentId: f.agent.id,
				hostname: f.agent.hostname,
				eventType: "guard_detected_kill",
				severity: "critical",
				detailJson: "{}",
				occurredAt: Date.now(),
			});
			const workbook = new ExcelJS.Workbook();
			await workbook.xlsx.load(
				await exportInspectionLedger({
					campaignId: f.campaign.id,
					inspection: f.inspection,
					inventory: f.inventory,
					agents: f.agents,
				}),
			);
			expect(workbook.worksheets.map((sheet) => sheet.name)).toEqual([
				"概览统计",
				"系统及整改明细",
				"误报漏报复核",
				"终端异常退出审计",
			]);
			expect(String(workbook.getWorksheet("系统及整改明细")?.getCell("A2").value)).toMatch(/^'/);
			expect(workbook.getWorksheet("误报漏报复核")?.rowCount).toBe(2);
			expect(workbook.getWorksheet("终端异常退出审计")?.rowCount).toBe(2);
			const draft = await archiveInspectionSummary({
				campaignId: f.campaign.id,
				inspection: f.inspection,
				inventory: f.inventory,
				reports: f.reports,
				createdBy: "admin",
			});
			expect(draft.markdown_content).toContain("## 未覆盖项及原因");
			expect(draft.markdown_content).toContain("确认命中：1");
			expect(draft.html_content).not.toContain("<script>");
			expect(
				(
					await archiveInspectionSummary({
						campaignId: f.campaign.id,
						inspection: f.inspection,
						inventory: f.inventory,
						reports: f.reports,
						createdBy: "admin",
					})
				).id,
			).toBe(draft.id);
			expect(f.reports.listByCampaign(f.campaign.id)).toHaveLength(1);
		} finally {
			f.db.close();
		}
	});
});
