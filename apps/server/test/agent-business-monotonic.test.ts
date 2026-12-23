import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { DispatchService } from "../src/agents/dispatch-service.js";
import { openDatabase } from "../src/db.js";
import type { AgentJob } from "../src/endpoint/agent-job-store.js";
import { createInspectionStore } from "../src/inspection-store.js";
import { createInventoryStore } from "../src/inventory-store.js";

function fixture() {
	const db = openDatabase(":memory:");
	const inventory = createInventoryStore(db);
	const inspection = createInspectionStore(db);
	inventory.createSystem({ id: "system-cas", code: "CAS", name: "CAS", department: "QA" });
	const now = Date.now();
	inspection.campaigns.create({
		id: "campaign-cas",
		notice_id: null,
		title: "CAS",
		risk_type: "baseline",
		scope_summary: "QA",
		deadline_at: now + 86_400_000,
		status: "triage",
		created_by: "admin",
		created_at: now,
		updated_at: now,
	});
	inspection.checklistItems.create({
		id: "item-cas",
		campaign_id: "campaign-cas",
		seq: 1,
		category: "version",
		title: "Version",
		requirement: "Nginx must be version 2",
		fill_guide: "QA",
		mapped_rule_id: null,
		probe_key: "service_version",
		probe_params_json: '{"service":"nginx"}',
		required_evidence: "command_output",
	});
	inspection.dispatches.create({
		id: "dispatch-cas",
		campaign_id: "campaign-cas",
		system_id: "system-cas",
		owner_id: null,
		agent_id: null,
		fill_token_hash: "a".repeat(64),
		dispatch_channel: "agent_only",
		im_status: "skipped_offline",
		im_error: null,
		agent_job_status: "queued",
		fill_status: "pending",
		sent_at: now,
		submitted_at: null,
		deadline_at: now + 86_400_000,
	});
	const service = new DispatchService({
		db,
		inventory,
		inspection,
		dataDir: "unused",
		fillBaseUrl: "http://127.0.0.1",
	});
	const payload = JSON.stringify({ probeKey: "service_version", params: { service: "nginx" }, timeoutMs: 30_000 });
	const base: AgentJob = {
		id: "req-old",
		agent_id: "agent-cas",
		job_type: "readonly_probe",
		payload_json: payload,
		payload_sha256: createHash("sha256").update(payload).digest("hex"),
		campaign_id: "campaign-cas",
		system_id: "system-cas",
		dispatch_id: "dispatch-cas",
		checklist_item_id: "item-cas",
		remediation_task_id: null,
		status: "queued",
		attempt_count: 0,
		max_attempts: 5,
		result_sha256: "",
		result_json: null,
		error_message: null,
		requested_by: "admin",
		created_at: now,
		updated_at: now,
		completed_at: null,
		business_committed_at: 0,
	};
	return { db, inspection, service, oldJob: base, newJob: { ...base, id: "req-new", created_at: now + 1 } };
}

function persisted(db: ReturnType<typeof openDatabase>) {
	return db
		.prepare(
			"SELECT id, evidence_text AS evidenceText, agent_job_req_id AS reqId, agent_job_created_at AS createdAt FROM inspection_results WHERE source_type='agent_auto'",
		)
		.all() as Array<{ id: string; evidenceText: string; reqId: string; createdAt: number }>;
}

describe("Agent business result monotonic reqId receipt", () => {
	it("does not silently overwrite a pre-upgrade result with no provable job order", async () => {
		const f = fixture();
		try {
			const now = Date.now();
			f.inspection.results.create({
				id: "legacy-agent-result",
				campaign_id: "campaign-cas",
				dispatch_id: "dispatch-cas",
				system_id: "system-cas",
				checklist_item_id: "item-cas",
				source_type: "agent_auto",
				verdict: "hit",
				evidence_text: "pre-upgrade evidence whose scan order is unknown",
				evidence_files: "[]",
				ai_triage_flag: "pending",
				ai_triage_reason: "",
				ai_triage_confidence: 0,
				human_verdict: null,
				human_reviewer: null,
				created_at: now,
				updated_at: now,
			});
			const before = persisted(f.db);
			const data = Buffer.from("nginx version 2");
			await expect(
				f.service.applyDurableJobResult(f.newJob, {
					ok: true,
					data,
					sha256: createHash("sha256").update(data).digest("hex"),
				}),
			).rejects.toThrow("Legacy Agent result lacks reqId/order provenance");
			expect(persisted(f.db)).toEqual(before);
		} finally {
			f.db.close();
		}
	});

	it("older replay cannot overwrite a later scan even when it arrives last", async () => {
		const f = fixture();
		try {
			const newerBytes = Buffer.from("nginx version 2");
			await f.service.applyDurableJobResult(f.newJob, {
				ok: true,
				data: newerBytes,
				sha256: createHash("sha256").update(newerBytes).digest("hex"),
			});
			const before = persisted(f.db);
			expect(before).toHaveLength(1);
			expect(before[0]?.reqId).toBe("req-new");
			const olderBytes = Buffer.from("nginx version 1");
			await f.service.applyDurableJobResult(f.oldJob, {
				ok: true,
				data: olderBytes,
				sha256: createHash("sha256").update(olderBytes).digest("hex"),
			});
			expect(persisted(f.db)).toEqual(before);
			await f.service.applyDurableJobResult(f.oldJob, { ok: false, error: "old failure", sha256: "" });
			expect(persisted(f.db)).toEqual(before);
		} finally {
			f.db.close();
		}
	});

	it("rolls back the business result when the reqId provenance write fails", async () => {
		const f = fixture();
		try {
			f.db.exec(
				"CREATE TRIGGER qa_fail_agent_receipt BEFORE UPDATE OF agent_job_req_id ON inspection_results BEGIN SELECT RAISE(ABORT, 'injected receipt failure'); END",
			);
			const data = Buffer.from("nginx version 2");
			const sha256 = createHash("sha256").update(data).digest("hex");
			await expect(f.service.applyDurableJobResult(f.newJob, { ok: true, data, sha256 })).rejects.toThrow(
				"injected receipt failure",
			);
			expect(persisted(f.db)).toHaveLength(0);
			f.db.exec("DROP TRIGGER qa_fail_agent_receipt");
			await f.service.applyDurableJobResult(f.newJob, { ok: true, data, sha256 });
			expect(persisted(f.db)).toMatchObject([{ reqId: "req-new" }]);
		} finally {
			f.db.close();
		}
	});
});
