import { describe, expect, it } from "vitest";
import { openDatabase } from "../src/db.js";
import { createInspectionStore, hashFillToken } from "../src/inspection-store.js";

const time = 1_730_000_000_000;

function system(db: ReturnType<typeof openDatabase>) {
	db.prepare("INSERT INTO business_systems (id, code, name, created_at, updated_at) VALUES (?, ?, ?, ?, ?)").run(
		"sys-1",
		"SYS-1",
		"Core",
		time,
		time,
	);
}

describe("inspection store", () => {
	it("provides typed CRUD, scoped lists and single-database cascade", () => {
		const db = openDatabase(":memory:");
		try {
			system(db);
			const store = createInspectionStore(db);
			const rule = store.rules.create({
				id: "rule-1",
				category: "host",
				title: "Read-only baseline",
				description: "Read host version",
				probe_key: "os-version",
				tags: "[]",
				created_at: time,
				updated_at: time,
			});
			expect(rule.title).toBe("Read-only baseline");
			expect(store.rules.update(rule.id, { title: "Host version baseline" })?.title).toBe("Host version baseline");
			store.rules.create({
				id: "rule-2",
				category: "host",
				title: "Second",
				description: "Read only",
				probe_key: null,
				tags: "[]",
				created_at: time + 1,
				updated_at: time + 1,
			});
			expect(store.rules.list({ limit: 1, offset: 1 })).toHaveLength(1);

			const notice = store.notices.create({
				id: "notice-1",
				title: "Monthly notice",
				source_filename: "notice.txt",
				file_type: "txt",
				file_sha256: "a".repeat(64),
				storage_path: "notices/notice.txt",
				raw_text: "Check hosts",
				extracted_json: "{}",
				parse_status: "parsed",
				parse_error: null,
				created_at: time,
				updated_at: time,
			});
			expect(store.notices.update(notice.id, { parse_status: "confirmed" })?.parse_status).toBe("confirmed");
			store.campaigns.create({
				id: "campaign-1",
				notice_id: notice.id,
				title: "Monthly check",
				risk_type: "baseline",
				scope_summary: "Core systems",
				deadline_at: time + 86_400_000,
				status: "draft",
				created_by: "admin",
				created_at: time,
				updated_at: time,
			});
			store.checklistItems.create({
				id: "item-1",
				campaign_id: "campaign-1",
				seq: 1,
				category: "host",
				title: "Version",
				requirement: "Read OS release",
				fill_guide: "Attach result",
				mapped_rule_id: rule.id,
				probe_key: "os-version",
				probe_params_json: "{}",
				required_evidence: "command_output",
			});
			store.impactMatches.create({
				id: "match-1",
				campaign_id: "campaign-1",
				system_id: "sys-1",
				match_mode: "manual",
				confidence: 1,
				matched_components: "[]",
				reason: "In scope",
				operator_decision: "confirmed_in",
				updated_at: time,
			});
			const token = "0123456789abcdef0123456789abcdef";
			store.dispatches.create({
				id: "dispatch-1",
				campaign_id: "campaign-1",
				system_id: "sys-1",
				owner_id: null,
				agent_id: null,
				fill_token_hash: hashFillToken(token),
				dispatch_channel: "im_only",
				im_status: "pending",
				im_error: null,
				agent_job_status: "none",
				fill_status: "pending",
				sent_at: null,
				submitted_at: null,
				deadline_at: time + 86_400_000,
			});
			expect(store.getDispatchByFillToken(token)?.id).toBe("dispatch-1");
			expect(store.getDispatchByFillToken("wrong-token-with-enough-length")).toBeUndefined();
			expect(db.prepare("SELECT fill_token_hash FROM campaign_dispatches WHERE id = ?").get("dispatch-1")).toEqual({
				fill_token_hash: hashFillToken(token),
			});
			expect(store.listDispatches("campaign-1")).toHaveLength(1);
			store.results.create({
				id: "result-1",
				campaign_id: "campaign-1",
				dispatch_id: "dispatch-1",
				system_id: "sys-1",
				checklist_item_id: "item-1",
				source_type: "owner_manual",
				verdict: "clear",
				evidence_text: "OS verified",
				evidence_files: "[]",
				ai_triage_flag: "pending",
				ai_triage_reason: "",
				ai_triage_confidence: 0,
				human_verdict: null,
				human_reviewer: null,
				created_at: time,
				updated_at: time,
			});
			expect(store.results.update("result-1", { verdict: "hit" })?.verdict).toBe("hit");
			store.remediationTasks.create({
				id: "task-1",
				campaign_id: "campaign-1",
				result_id: "result-1",
				system_id: "sys-1",
				owner_id: null,
				title: "Review finding",
				severity: "medium",
				status: "open",
				dispute_reason: null,
				remediation_note: null,
				due_at: time + 86_400_000,
				remind_count: 0,
				last_reminded_at: null,
				verified_by: null,
				closed_at: null,
				created_at: time,
				updated_at: time,
			});
			const log = store.appendRemediationLog({
				task_id: "task-1",
				actor: "admin",
				action: "created",
				detail: "test",
				created_at: time,
			});
			expect(log.id).toBeGreaterThan(0);
			expect(store.listRemediationLogs("task-1")).toHaveLength(1);
			expect(store.listChecklistItems("campaign-1")[0]?.id).toBe("item-1");
			expect(store.listImpactMatches("campaign-1")[0]?.id).toBe("match-1");
			expect(store.listResults("campaign-1")[0]?.id).toBe("result-1");
			expect(store.listRemediationTasks("campaign-1")[0]?.id).toBe("task-1");

			expect(store.campaigns.delete("campaign-1")).toBe(true);
			for (const table of [
				"checklist_items",
				"impact_matches",
				"campaign_dispatches",
				"inspection_results",
				"remediation_tasks",
				"remediation_logs",
			]) {
				expect((db.prepare(`SELECT count(*) AS count FROM ${table}`).get() as { count: number }).count).toBe(0);
			}
			expect(store.notices.get("notice-1")).toBeDefined();
			expect(store.rules.get("rule-1")).toBeDefined();
		} finally {
			db.close();
		}
	});

	it("rejects orphan records, un-hashed fill tokens and invalid pagination", () => {
		const db = openDatabase(":memory:");
		try {
			const store = createInspectionStore(db);
			expect(() =>
				store.checklistItems.create({
					id: "orphan",
					campaign_id: "missing",
					seq: 1,
					category: "host",
					title: "Version",
					requirement: "Read only",
					fill_guide: "Guide",
					mapped_rule_id: null,
					probe_key: null,
					probe_params_json: "{}",
					required_evidence: "text",
				}),
			).toThrow();
			expect(() =>
				store.dispatches.create({
					id: "bad",
					campaign_id: "missing",
					system_id: "missing",
					owner_id: null,
					agent_id: null,
					fill_token_hash: "plaintext-token",
					dispatch_channel: "im_only",
					im_status: "pending",
					im_error: null,
					agent_job_status: "none",
					fill_status: "pending",
					sent_at: null,
					submitted_at: null,
					deadline_at: null,
				}),
			).toThrow(/SHA-256/);
			expect(() => hashFillToken("short")).toThrow(/entropy/);
			expect(() => store.notices.list({ limit: 201 })).toThrow(RangeError);
			expect(() => store.notices.list({ offset: -1 })).toThrow(RangeError);
		} finally {
			db.close();
		}
	});
});
