import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { createAgentStore } from "../src/agent-store.js";
import { openDatabase } from "../src/db.js";
import { createAgentJobStore } from "../src/endpoint/agent-job-store.js";
import { createInventoryStore } from "../src/inventory-store.js";

function fixture(file = ":memory:") {
	const db = openDatabase(file);
	const agents = createAgentStore(db, randomBytes(32));
	agents.createToken({ id: "tok-tombstone", label: "QA", plainToken: "qa-secret" });
	agents.createAgent({
		id: "agent-tombstone",
		hostname: "qa-host",
		displayName: "qa-host",
		osType: "linux",
		osDistro: "QA",
		osArch: "amd64",
		agentVersion: "1.2",
		tokenId: "tok-tombstone",
		lastHeartbeatAt: 0,
		deviceSecret: randomBytes(32),
	});
	createInventoryStore(db).createSystem({ id: "sys-tombstone", code: "SYS-TOMB", name: "QA System" });
	return { db, jobs: createAgentJobStore(db) };
}

describe("durable Agent job cascade tombstones and strictly ordered issuance", () => {
	it("allows a fifth manual scan after four retained 32 MiB committed histories", () => {
		const f = fixture();
		try {
			const data = Buffer.alloc(32 * 1024 * 1024, 0x41);
			const sha256 = createHash("sha256").update(data).digest("hex");
			const priorIds: string[] = [];
			for (let index = 0; index < 4; index++) {
				const job = f.jobs.enqueue({
					id: `req-large-history-${index}`,
					agentId: "agent-tombstone",
					jobType: "sbom_collect",
					payload: { scopes: ["os_pkg"] },
					requestedBy: "admin",
					manualRequest: true,
				});
				expect(f.jobs.captureManualOutput({ job, result: { ok: true, data, sha256 } })).toBe("accepted");
				priorIds.push(job.id);
			}
			const fifth = f.jobs.enqueue({
				id: "req-after-four-histories",
				agentId: "agent-tombstone",
				jobType: "sbom_collect",
				payload: { scopes: ["os_pkg"] },
				requestedBy: "admin",
				manualRequest: true,
			});
			const small = Buffer.from("fifth verified result");
			const smallSha = createHash("sha256").update(small).digest("hex");
			expect(() =>
				f.jobs.captureManualOutput({ job: fifth, result: { ok: true, data: small, sha256: smallSha } }),
			).toThrow(/capacity/);
			for (const priorId of priorIds)
				expect(f.jobs.markCompleted(priorId, sha256)).toMatchObject({ status: "completed" });
			expect(f.jobs.captureManualOutput({ job: fifth, result: { ok: true, data: small, sha256: smallSha } })).toBe(
				"accepted",
			);
			expect(f.db.prepare("SELECT COUNT(*) AS count FROM agent_job_outputs").get()).toMatchObject({ count: 5 });
		} finally {
			f.db.close();
		}
	}, 30_000);
	it("stores an immutable manual output across database restart and rejects conflicting replay", () => {
		const root = mkdtempSync(join(dirname(fileURLToPath(import.meta.url)), ".manual-output-"));
		const file = join(root, "sentinel.db");
		try {
			const first = fixture(file);
			const job = first.jobs.enqueue({
				id: "req-manual-output",
				agentId: "agent-tombstone",
				jobType: "sbom_collect",
				payload: { scopes: ["os_pkg"] },
				requestedBy: "admin",
				manualRequest: true,
			});
			expect(job.manual_request).toBe(1);
			const data = Buffer.from('{"components":[{"name":"test"}]}');
			const sha256 = createHash("sha256").update(data).digest("hex");
			const result = { ok: true as const, data, sha256 };
			expect(first.jobs.captureManualOutput({ job, result })).toBe("accepted");
			expect(first.jobs.captureManualOutput({ job, result })).toBe("duplicate");
			expect(() => first.jobs.captureManualOutput({ job, result: { ok: false, error: "different" } })).toThrow(
				/Conflicting/,
			);
			expect(() =>
				first.db.prepare("UPDATE agent_job_outputs SET result_blob=X'00' WHERE job_id=?").run(job.id),
			).toThrow(/immutable/);
			expect(() => first.db.prepare("DELETE FROM agent_job_outputs WHERE job_id=?").run(job.id)).toThrow(/immutable/);
			first.db.close();
			const second = openDatabase(file);
			try {
				const jobs = createAgentJobStore(second);
				expect(jobs.getManualOutput(job.id)).toMatchObject({ result_sha256: sha256, result_bytes: data.length });
				expect(Buffer.from(jobs.getManualEvidence(job.id)?.result_blob ?? [])).toEqual(data);
				second.exec("DROP TRIGGER trg_agent_job_outputs_no_update");
				second.prepare("UPDATE agent_job_outputs SET result_blob=X'00' WHERE job_id=?").run(job.id);
				expect(jobs.manualEvidenceVerified(job.id)).toBe(false);
				expect(() => jobs.captureManualOutput({ job, result })).toThrow(/integrity/);
			} finally {
				second.close();
			}
		} finally {
			rmSync(root, { recursive: true, force: true });
		}
	});
	it("assigns strictly increasing created_at per Agent even within one clock millisecond and after reopen", () => {
		const root = mkdtempSync(join(dirname(fileURLToPath(import.meta.url)), ".job-seq-"));
		const file = join(root, "sentinel.db");
		try {
			const first = fixture(file);
			let prior = 0;
			for (let i = 0; i < 32; i++) {
				const job = first.jobs.enqueue({
					id: `req-seq-${i}`,
					agentId: "agent-tombstone",
					jobType: "readonly_probe",
					payload: { probeKey: "service_version", params: { service: "nginx" } },
				});
				expect(job.created_at).toBeGreaterThan(prior);
				prior = job.created_at;
			}
			first.db.close();
			const reopened = openDatabase(file);
			try {
				const next = createAgentJobStore(reopened).enqueue({
					id: "req-seq-after-reopen",
					agentId: "agent-tombstone",
					jobType: "sbom_collect",
					payload: { scopes: ["os_pkg"] },
				});
				expect(next.created_at).toBeGreaterThan(prior);
			} finally {
				reopened.close();
			}
		} finally {
			rmSync(root, { recursive: true, force: true });
		}
	});

	it("preserves reqId on FK cascade and quarantines the exact replay before idempotent receipt", () => {
		const root = mkdtempSync(join(dirname(fileURLToPath(import.meta.url)), ".job-tombstone-"));
		const file = join(root, "sentinel.db");
		try {
			const first = fixture(file);
			const job = first.jobs.enqueue({
				id: "req-cascade",
				agentId: "agent-tombstone",
				jobType: "readonly_probe",
				payload: { probeKey: "service_version", params: { service: "nginx" } },
				systemId: "sys-tombstone",
			});
			first.db.prepare("DELETE FROM business_systems WHERE id = ?").run("sys-tombstone");
			expect(first.jobs.get(job.id)).toBeUndefined();
			expect(first.jobs.getTombstone(job.id)).toMatchObject({
				id: job.id,
				agent_id: "agent-tombstone",
				capture_state: "awaiting_result",
				system_id: "sys-tombstone",
			});
			const requestEvidence = first.db
				.prepare("SELECT payload_json,payload_sha256 FROM agent_job_tombstones WHERE id=?")
				.get(job.id) as { payload_json: string; payload_sha256: string };
			expect(requestEvidence.payload_json).toBe(job.payload_json);
			expect(createHash("sha256").update(requestEvidence.payload_json).digest("hex")).toBe(
				requestEvidence.payload_sha256,
			);
			expect(() =>
				first.db.prepare("UPDATE agent_job_tombstones SET payload_json='{}' WHERE id=?").run(job.id),
			).toThrow(/immutable/);
			expect(() => first.db.prepare("DELETE FROM agent_job_tombstones WHERE id=?").run(job.id)).toThrow(/immutable/);
			first.db.close();
			const reopened = openDatabase(file);
			const jobs = createAgentJobStore(reopened);
			try {
				const data = Buffer.from('{"observed":"original result after target deletion"}');
				const sha256 = createHash("sha256").update(data).digest("hex");
				const input = { id: job.id, agentId: "agent-tombstone", result: { ok: true as const, data, sha256 } };
				expect(jobs.captureTombstoneResult(input)).toMatchObject({ status: "accepted", sha256 });
				expect(jobs.captureTombstoneResult(input)).toMatchObject({ status: "duplicate", sha256 });
				expect(Buffer.from(jobs.getTombstoneEvidence(job.id)?.result_blob ?? [])).toEqual(data);
				expect(() =>
					reopened.prepare("UPDATE agent_job_tombstones SET result_blob=X'00' WHERE id=?").run(job.id),
				).toThrow(/immutable/);
				expect(() => reopened.prepare("DELETE FROM agent_job_tombstones WHERE id=?").run(job.id)).toThrow(/immutable/);
				expect(jobs.listTombstones()).toMatchObject([{ id: job.id, result_sha256: sha256 }]);
				expect(Object.hasOwn(jobs.listTombstones()[0] ?? {}, "result_blob")).toBe(false);
				expect(() =>
					jobs.captureTombstoneResult({ ...input, result: { ok: true, data: Buffer.from("different"), sha256 } }),
				).toThrow(/SHA-256 mismatch/);
				expect(() =>
					jobs.enqueue({ id: job.id, agentId: "agent-tombstone", jobType: "readonly_probe", payload: {} }),
				).toThrow(/retired into quarantine/);
				reopened.exec("DROP TRIGGER trg_agent_job_tombstones_capture_once");
				reopened.prepare("UPDATE agent_job_tombstones SET result_blob=X'00' WHERE id=?").run(job.id);
				expect(jobs.tombstoneEvidenceVerified(job.id)).toBe(false);
				expect(() => jobs.captureTombstoneResult(input)).toThrow(/integrity/);
			} finally {
				reopened.close();
			}
		} finally {
			rmSync(root, { recursive: true, force: true });
		}
	});

	it("does not mint a receipt when the quarantine write fails", () => {
		const f = fixture();
		try {
			const job = f.jobs.enqueue({
				id: "req-write-fault",
				agentId: "agent-tombstone",
				jobType: "sbom_collect",
				payload: { scopes: ["os_pkg"] },
				systemId: "sys-tombstone",
			});
			f.db.prepare("DELETE FROM business_systems WHERE id = ?").run("sys-tombstone");
			f.db.exec(`CREATE TRIGGER qa_tombstone_write_failure BEFORE UPDATE OF capture_state ON agent_job_tombstones
				BEGIN SELECT RAISE(ABORT, 'injected quarantine storage failure'); END`);
			const data = Buffer.from("test evidence");
			const sha256 = createHash("sha256").update(data).digest("hex");
			expect(() =>
				f.jobs.captureTombstoneResult({ id: job.id, agentId: "agent-tombstone", result: { ok: true, data, sha256 } }),
			).toThrow(/injected quarantine storage failure/);
			expect(f.jobs.getTombstone(job.id)).toMatchObject({ capture_state: "awaiting_result", result_bytes: 0 });
		} finally {
			f.db.close();
		}
	});
});
