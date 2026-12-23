import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createAgentStore } from "../src/agent-store.js";
import { RemediationService } from "../src/agents/remediation-cron.js";
import { openDatabase } from "../src/db.js";
import { createAgentJobStore } from "../src/endpoint/agent-job-store.js";
import { createInspectionStore, hashFillToken } from "../src/inspection-store.js";
import { createInventoryStore } from "../src/inventory-store.js";

function fixture(path: string) {
	const db = openDatabase(path);
	const agents = createAgentStore(db, randomBytes(32));
	const inspection = createInspectionStore(db);
	const inventory = createInventoryStore(db);
	const token = agents.createToken({ label: "QA", plainToken: "qa-retest-token" });
	agents.createAgent({
		id: "retest-agent",
		hostname: "retest-host",
		displayName: "Retest",
		osType: "linux",
		osDistro: "QA",
		osArch: "amd64",
		agentVersion: "1",
		tokenId: token.id,
		deviceSecret: randomBytes(32),
	});
	const system = inventory.createSystem({ id: "retest-system", code: "RETEST", name: "Retest", department: "QA" });
	inventory.createAsset({ systemId: system.id, agentId: "retest-agent", hostname: "retest-host", hostIp: "127.0.0.1" });
	const owner = inventory.createOwner({
		systemId: system.id,
		name: "QA",
		role: "primary",
		imChannel: "feishu",
		imUserId: "qa",
	});
	const now = Date.now();
	const campaign = inspection.campaigns.create({
		id: "retest-campaign",
		notice_id: null,
		title: "Retest",
		risk_type: "baseline",
		scope_summary: "QA",
		deadline_at: now + 86_400_000,
		status: "triage",
		created_by: "admin",
		created_at: now,
		updated_at: now,
	});
	const item = inspection.checklistItems.create({
		id: "retest-item",
		campaign_id: campaign.id,
		seq: 1,
		category: "version",
		title: "Retest",
		requirement: "version 2",
		fill_guide: "Read only",
		mapped_rule_id: null,
		probe_key: "service_version",
		probe_params_json: '{"service":"os"}',
		required_evidence: "version",
	});
	const dispatch = inspection.dispatches.create({
		id: "retest-dispatch",
		campaign_id: campaign.id,
		system_id: system.id,
		owner_id: owner.id,
		agent_id: "retest-agent",
		fill_token_hash: hashFillToken("q".repeat(32)),
		dispatch_channel: "im_and_agent",
		im_status: "sent",
		im_error: null,
		agent_job_status: "done",
		fill_status: "submitted",
		sent_at: now,
		submitted_at: now,
		deadline_at: campaign.deadline_at,
	});
	const result = inspection.results.create({
		id: "retest-result",
		campaign_id: campaign.id,
		dispatch_id: dispatch.id,
		system_id: system.id,
		checklist_item_id: item.id,
		source_type: "merged",
		verdict: "hit",
		evidence_text: "version 1",
		evidence_files: "[]",
		ai_triage_flag: "verified",
		ai_triage_reason: "QA",
		ai_triage_confidence: 1,
		human_verdict: "hit",
		human_reviewer: "admin",
		created_at: now,
		updated_at: now,
	});
	const jobs = createAgentJobStore(db);
	const service = new RemediationService(inspection, inventory, {
		db,
		jobStore: jobs,
		notify: async () => ({ queued: false }),
	});
	const task = service.createFromFinalHit(result);
	inspection.remediationTasks.update(task.id, { status: "pending_verify" });
	const job = jobs.enqueue({
		id: "retest-req-1",
		agentId: "retest-agent",
		jobType: "readonly_probe",
		payload: { probeKey: "service_version", params: { service: "os" }, timeoutMs: 30_000 },
		campaignId: campaign.id,
		systemId: system.id,
		checklistItemId: item.id,
		remediationTaskId: task.id,
		requestedBy: "admin",
	});
	return { db, inspection, inventory, jobs, service, task, job };
}

describe("durable remediation retest receipt", () => {
	it("retains one reqId/SHA receipt across injected failure, duplicate replay, and manager restart", () => {
		const dir = mkdtempSync(join(process.cwd(), "apps", "server", "test", ".tmp-agent-retest-"));
		const path = join(dir, "sentinel.db");
		let f: ReturnType<typeof fixture> | undefined;
		try {
			f = fixture(path);
			const bytes = Buffer.from("version 2");
			const sha256 = createHash("sha256").update(bytes).digest("hex");
			const payload = { ok: true as const, data: bytes, sha256 };
			f.db.exec(
				"CREATE TRIGGER qa_fail_retest BEFORE INSERT ON remediation_logs WHEN NEW.agent_job_req_id IS NOT NULL BEGIN SELECT RAISE(ABORT, 'injected retest disk failure'); END",
			);
			expect(() => f?.service.applyDurableRetestResult(f.job, payload)).toThrow("injected retest disk failure");
			expect(
				f.inspection.listRemediationLogs(f.task.id).filter((row) => row.action === "retest_evidence"),
			).toHaveLength(0);
			expect(f.jobs.get(f.job.id)?.business_committed_at).toBe(0);
			f.db.exec("DROP TRIGGER qa_fail_retest");
			f.service.applyDurableRetestResult(f.job, payload);
			f.service.applyDurableRetestResult(f.job, payload);
			expect(
				f.inspection.listRemediationLogs(f.task.id).filter((row) => row.action === "retest_evidence"),
			).toHaveLength(1);
			expect(() =>
				f?.service.applyDurableRetestResult(f.job, { ok: true, data: Buffer.from("changed"), sha256: "0".repeat(64) }),
			).toThrow("Conflicting durable retest receipt");
			f.db.close();
			const db = openDatabase(path);
			try {
				const inspection = createInspectionStore(db);
				const inventory = createInventoryStore(db);
				const jobs = createAgentJobStore(db);
				const service = new RemediationService(inspection, inventory, {
					db,
					jobStore: jobs,
					notify: async () => ({ queued: false }),
				});
				const persisted = jobs.get(f.job.id);
				if (!persisted) throw new Error("Durable job disappeared after restart");
				expect(persisted.remediation_task_id).toBe(f.task.id);
				service.applyDurableRetestResult(persisted, payload);
				expect(
					inspection.listRemediationLogs(f.task.id).filter((row) => row.action === "retest_evidence"),
				).toHaveLength(1);
				const committed = jobs.markCompleted(persisted.id, sha256, "version 2");
				expect(committed?.business_committed_at).toBeGreaterThan(0);
			} finally {
				db.close();
			}
			f = undefined;
		} finally {
			f?.db.close();
			rmSync(dir, { recursive: true, force: true });
		}
	});
});
