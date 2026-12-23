import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createAgentStore } from "../src/agent-store.js";
import { openDatabase } from "../src/db.js";
import { createAgentJobStore } from "../src/endpoint/agent-job-store.js";
import { createInspectionStore } from "../src/inspection-store.js";
import { createInventoryStore } from "../src/inventory-store.js";

function fixture() {
	const db = openDatabase(":memory:");
	const agents = createAgentStore(db, randomBytes(32));
	const inventory = createInventoryStore(db);
	const inspection = createInspectionStore(db);
	agents.createToken({ id: "tok-resume", label: "QA", plainToken: "qa-secret" });
	agents.createAgent({
		id: "agent-resume",
		hostname: "qa-host",
		displayName: "qa-host",
		osType: "linux",
		osDistro: "QA",
		osArch: "amd64",
		agentVersion: "1.2",
		tokenId: "tok-resume",
		lastHeartbeatAt: 0,
		deviceSecret: randomBytes(32),
	});
	inventory.createSystem({ id: "sys-resume", code: "SYS-RESUME", name: "QA System", department: "QA" });
	const now = Date.now();
	inspection.campaigns.create({
		id: "campaign-resume",
		notice_id: null,
		title: "QA",
		risk_type: "baseline",
		scope_summary: "QA",
		deadline_at: now + 86_400_000,
		status: "dispatching",
		created_by: "admin",
		created_at: now,
		updated_at: now,
	});
	inspection.checklistItems.create({
		id: "item-resume",
		campaign_id: "campaign-resume",
		seq: 1,
		category: "version",
		title: "QA",
		requirement: "QA",
		fill_guide: "QA",
		mapped_rule_id: null,
		probe_key: "service_version",
		probe_params_json: '{"service":"nginx"}',
		required_evidence: "command_output",
	});
	inspection.dispatches.create({
		id: "dispatch-resume",
		campaign_id: "campaign-resume",
		system_id: "sys-resume",
		owner_id: null,
		agent_id: "agent-resume",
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
	const jobs = createAgentJobStore(db);
	const enqueue = (id: string, maxAttempts = 2) =>
		jobs.enqueue({
			id,
			agentId: "agent-resume",
			jobType: "readonly_probe",
			payload: { probeKey: "service_version", params: { service: "nginx" }, timeoutMs: 1000 },
			campaignId: "campaign-resume",
			systemId: "sys-resume",
			dispatchId: "dispatch-resume",
			checklistItemId: "item-resume",
			requestedBy: "admin",
			maxAttempts,
		});
	return { db, jobs, inspection, enqueue };
}

describe("durable Agent job state survives interruption without false completion", () => {
	it("backs off a pending reqId then stops at max_attempts with an actionable failure", () => {
		const f = fixture();
		try {
			const job = f.enqueue("req-many-retries", 2);
			expect(f.jobs.markDispatched(job.id)).toMatchObject({ status: "dispatched", attempt_count: 1 });
			const retry = f.jobs.requeue(job.id, "network interrupted");
			expect(retry).toMatchObject({ status: "queued", attempt_count: 1, failure_kind: "" });
			expect(retry?.next_retry_at).toBeGreaterThan(Date.now());
			expect(f.jobs.listPendingForAgent("agent-resume")).toEqual([]);
			expect(f.inspection.dispatches.get("dispatch-resume")?.agent_job_status).toBe("queued");
			// Simulate expiry of the persisted retry window, not a removed assertion.
			f.db.prepare("UPDATE agent_jobs SET next_retry_at = 0 WHERE id = ?").run(job.id);
			expect(f.jobs.markDispatched(job.id)).toMatchObject({ status: "dispatched", attempt_count: 2 });
			const exhausted = f.jobs.requeue(job.id, "network interrupted again");
			expect(exhausted).toMatchObject({
				status: "failed",
				attempt_count: 2,
				failure_kind: "retry_exhausted",
			});
			expect(exhausted?.error_message).toContain("retry_exhausted:");
			expect(f.jobs.listPendingForAgent("agent-resume")).toEqual([]);
			expect(f.jobs.markDispatched(job.id)?.attempt_count).toBe(2);
			expect(f.inspection.dispatches.get("dispatch-resume")?.agent_job_status).toBe("failed");
		} finally {
			f.db.close();
		}
	});

	it("does not starve a newer job behind an older reqId in persisted backoff", () => {
		const f = fixture();
		try {
			const older = f.enqueue("req-older-backoff");
			f.jobs.markDispatched(older.id);
			const retry = f.jobs.requeue(older.id, "temporary network failure");
			expect(retry?.next_retry_at).toBeGreaterThan(Date.now());
			const newer = f.jobs.enqueue({
				id: "req-newer-not-starved",
				agentId: "agent-resume",
				jobType: "sbom_collect",
				payload: { scopes: ["os_pkg"] },
			});
			expect(newer.created_at).toBeGreaterThan(older.created_at);
			expect(f.jobs.listPendingForAgent("agent-resume").map((row) => row.id)).toEqual([newer.id]);
			expect(f.jobs.nextRetryAtForAgent("agent-resume")).toBe(retry?.next_retry_at);
		} finally {
			f.db.close();
		}
	});

	it("rejects a reused reqId whose Agent, payload, or authorization binding changed", () => {
		const f = fixture();
		try {
			const original = f.enqueue("req-conflict");
			expect(f.enqueue("req-conflict").id).toBe(original.id);
			expect(() =>
				f.jobs.enqueue({
					id: original.id,
					agentId: "agent-resume",
					jobType: "readonly_probe",
					payload: { probeKey: "service_version", params: { service: "redis" }, timeoutMs: 1000 },
					campaignId: "campaign-resume",
					systemId: "sys-resume",
					dispatchId: "dispatch-resume",
					checklistItemId: "item-resume",
					requestedBy: "admin",
				}),
			).toThrow("Conflicting Agent job reqId");
			expect(f.jobs.get(original.id)?.payload_sha256).toBe(original.payload_sha256);
		} finally {
			f.db.close();
		}
	});

	it("atomically commits job receipt marker and dispatch status or rolls both back", () => {
		const f = fixture();
		try {
			const job = f.enqueue("req-transaction");
			f.db.exec(`CREATE TRIGGER qa_fail_dispatch BEFORE UPDATE OF agent_job_status ON campaign_dispatches
				BEGIN SELECT RAISE(ABORT, 'injected dispatch commit failure'); END`);
			expect(() => f.jobs.markCompleted(job.id, "b".repeat(64), "{}")).toThrow("injected dispatch commit failure");
			expect(f.jobs.get(job.id)).toMatchObject({ status: "queued", business_committed_at: 0 });
			f.db.exec("DROP TRIGGER qa_fail_dispatch");
			const committed = f.jobs.markCompleted(job.id, "b".repeat(64), "{}");
			expect(committed?.status).toBe("completed");
			expect(committed?.business_committed_at).toBeGreaterThan(0);
			expect(f.inspection.dispatches.get("dispatch-resume")?.agent_job_status).toBe("done");
		} finally {
			f.db.close();
		}
	});

	it("flags an old completed job without a business marker instead of falsely marking the dispatch done", () => {
		const f = fixture();
		try {
			const job = f.enqueue("req-legacy-half-commit");
			f.db
				.prepare("UPDATE agent_jobs SET status = 'completed', result_sha256 = ?, completed_at = ? WHERE id = ?")
				.run("c".repeat(64), Date.now(), job.id);
			f.inspection.dispatches.update("dispatch-resume", { agent_job_status: "done" });
			expect(f.jobs.reconcileDispatchStatuses()).toBe(1);
			expect(f.inspection.dispatches.get("dispatch-resume")?.agent_job_status).toBe("failed");
			const reopened = f.jobs.reopenUnprovenResult(job.id);
			expect(reopened).toMatchObject({ status: "queued", result_sha256: "c".repeat(64), business_committed_at: 0 });
			expect(f.inspection.dispatches.get("dispatch-resume")?.agent_job_status).toBe("queued");
			const repaired = f.jobs.markCompleted(job.id, "c".repeat(64), "{}");
			expect(repaired).toMatchObject({ status: "completed", result_sha256: "c".repeat(64) });
			expect(repaired?.business_committed_at).toBeGreaterThan(0);
			expect(f.inspection.dispatches.get("dispatch-resume")?.agent_job_status).toBe("done");
		} finally {
			f.db.close();
		}
	});
});
