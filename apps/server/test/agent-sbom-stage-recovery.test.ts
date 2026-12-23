import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { describe, expect, it } from "vitest";
import { createAgentStore } from "../src/agent-store.js";
import { DispatchService } from "../src/agents/dispatch-service.js";
import { createAuth } from "../src/auth.js";
import { createBusinessApi } from "../src/business-api.js";
import { openDatabase } from "../src/db.js";
import type { AgentGateway } from "../src/endpoint/agent-gateway.js";
import { createAgentJobStore } from "../src/endpoint/agent-job-store.js";
import { createInspectionStore } from "../src/inspection-store.js";
import { createInventoryStore } from "../src/inventory-store.js";

const root = resolve("apps/server/test");
const sbom = Buffer.from(
	JSON.stringify([{ Ecosystem: "rpm", Name: "qa-library", Version: "1.0", Architecture: "amd64" }]),
);
const sha256 = (data: Buffer): string => createHash("sha256").update(data).digest("hex");

function fixture() {
	const dir = mkdtempSync(join(root, ".sbom-stage-"));
	if (!dir.startsWith(`${root}${sep}`)) throw new Error("SBOM stage fixture escaped test directory");
	const path = join(dir, "sentinel.db");
	const db = openDatabase(path);
	const secret = randomBytes(32);
	const agentStore = createAgentStore(db, secret);
	const jobs = createAgentJobStore(db);
	const inventory = createInventoryStore(db);
	const inspection = createInspectionStore(db);
	createAuth(dir, "admin", "AdminStrongPassword!2026");
	inventory.createSystem({ id: "stage-system", code: "STAGE", name: "Stage QA", department: "QA" });
	agentStore.createToken({ id: "stage-token", label: "QA", plainToken: "stage-agent-token-value" });
	agentStore.createAgent({
		id: "stage-agent",
		hostname: "stage-host",
		displayName: "stage-host",
		osType: "linux",
		osDistro: "QA",
		osArch: "amd64",
		agentVersion: "1.2",
		tokenId: "stage-token",
		deviceSecret: randomBytes(32),
	});
	inventory.createAsset({ systemId: "stage-system", agentId: "stage-agent", hostname: "stage-host" });
	const now = Date.now();
	inspection.notices.create({
		id: "stage-notice",
		title: "Unrelated package",
		source_filename: "qa.docx",
		file_type: "docx",
		file_sha256: "0".repeat(64),
		storage_path: "qa",
		raw_text: "unrelated product",
		parse_status: "parsed",
		parse_error: null,
		extracted_json: JSON.stringify({ affectedProducts: [{ name: "unrelated-product" }] }),
		created_by: "admin",
		created_at: now,
		updated_at: now,
	});
	inspection.campaigns.create({
		id: "stage-campaign",
		notice_id: "stage-notice",
		title: "Stage QA",
		risk_type: "baseline",
		scope_summary: "Unrelated product",
		deadline_at: now + 86_400_000,
		status: "triage",
		created_by: "admin",
		created_at: now,
		updated_at: now,
	});
	const job = jobs.enqueue({
		id: "stage-sbom-job",
		agentId: "stage-agent",
		jobType: "sbom_collect",
		payload: { scopes: ["os_pkg"], timeoutMs: 30_000 },
		campaignId: "stage-campaign",
		systemId: "stage-system",
		requestedBy: "admin",
	});
	const business = createBusinessApi({
		db,
		dataDir: dir,
		refreshPrincipal: () => null,
		fillBaseUrl: () => "http://127.0.0.1",
		gateway: {} as AgentGateway,
		agentStore,
		jobStore: jobs,
		semanticMatcher: async () => [],
	});
	return {
		dir,
		path,
		db,
		secret,
		agentStore,
		jobs,
		inventory,
		inspection,
		job,
		business,
		close: () => {
			business.close();
			db.close();
			rmSync(dir, { recursive: true, force: true });
		},
	};
}

describe("durable SBOM inventory stage receipt", () => {
	it("rolls back inventory when the append-only receipt insert fails inside the same SAVEPOINT", async () => {
		const f = fixture();
		try {
			f.db.exec(`CREATE TRIGGER test_reject_stage BEFORE INSERT ON agent_audit_events
				WHEN NEW.event_type='agent_job_inventory_staged'
				BEGIN SELECT RAISE(ABORT,'injected stage receipt failure'); END`);
			await expect(
				f.business.applyDurableJobResult(f.job, { ok: true, data: sbom, sha256: sha256(sbom) }),
			).rejects.toThrow("injected stage receipt failure");
			expect(f.inventory.listComponents("stage-system", { limit: 20 })).toEqual([]);
			expect(f.agentStore.getAudit(`agent-job-inventory-stage:${f.job.id}`)).toBeNull();
			expect(f.agentStore.getAudit(`agent-job-partial:${f.job.id}`)).toBeNull();
			expect(f.jobs.get(f.job.id)?.business_committed_at).toBe(0);
			f.db.exec("DROP TRIGGER test_reject_stage");
			await f.business.applyDurableJobResult(f.job, { ok: true, data: sbom, sha256: sha256(sbom) });
			expect(f.inventory.listComponents("stage-system", { limit: 20 })).toMatchObject([
				{ name: "qa-library", version: "1.0" },
			]);
			expect(f.agentStore.getAudit(`agent-job-inventory-stage:${f.job.id}`)).toMatchObject({
				eventType: "agent_job_inventory_staged",
				severity: "info",
			});
			expect(f.jobs.markCompleted(f.job.id, sha256(sbom))?.business_committed_at).toBeGreaterThan(0);
			expect(f.business.reconcilePartialInventoryStages()).toBe(0);
			expect(f.agentStore.getAudit(`agent-job-partial:${f.job.id}`)).toBeNull();
		} finally {
			f.close();
		}
	});

	it("detects an interrupted post-inventory match after restart without claiming a final ACK", async () => {
		const f = fixture();
		try {
			// Bypass the outer business catch to model process termination after SAVEPOINT RELEASE.
			const dispatch = new DispatchService({
				db: f.db,
				dataDir: f.dir,
				inventory: f.inventory,
				inspection: f.inspection,
				fillBaseUrl: "http://127.0.0.1",
				semanticMatcher: async () => {
					throw new Error("injected post-stage process interruption");
				},
			});
			const stageDetail = JSON.stringify({
				reqId: f.job.id,
				resultSha256: sha256(sbom),
				payloadSha256: f.job.payload_sha256,
				agentId: f.job.agent_id,
				systemId: f.job.system_id,
				campaignId: f.job.campaign_id,
				jobCreatedAt: f.job.created_at,
			});
			await expect(
				dispatch.applyDurableJobResult(
					f.job,
					{ ok: true, data: sbom, sha256: sha256(sbom) },
					{
						commitInventoryStage: () => {
							f.agentStore.appendAudit({
								id: `agent-job-inventory-stage:${f.job.id}`,
								agentId: f.job.agent_id,
								hostname: "stage-host",
								eventType: "agent_job_inventory_staged",
								severity: "info",
								detailJson: stageDetail,
								occurredAt: Date.now(),
							});
						},
					},
				),
			).rejects.toThrow("injected post-stage process interruption");
			expect(f.inventory.listComponents("stage-system", { limit: 20 })).toHaveLength(1);
			expect(f.agentStore.getAudit(`agent-job-partial:${f.job.id}`)).toBeNull();
			expect(f.jobs.get(f.job.id)?.business_committed_at).toBe(0);
			f.business.close();
			f.db.close();
			const reopened = openDatabase(f.path);
			try {
				const agentStore = createAgentStore(reopened, f.secret);
				const jobs = createAgentJobStore(reopened);
				const business = createBusinessApi({
					db: reopened,
					dataDir: f.dir,
					refreshPrincipal: () => null,
					fillBaseUrl: () => "http://127.0.0.1",
					gateway: {} as AgentGateway,
					agentStore,
					jobStore: jobs,
					semanticMatcher: async () => [],
				});
				try {
					expect(business.reconcilePartialInventoryStages()).toBe(1);
					expect(business.reconcilePartialInventoryStages()).toBe(0);
					expect(agentStore.getAudit(`agent-job-partial:${f.job.id}`)).toMatchObject({
						eventType: "agent_job_partial_business_commit",
						severity: "high",
					});
					expect(JSON.parse(agentStore.getAudit(`agent-job-partial:${f.job.id}`)?.detailJson ?? "{}")).toMatchObject({
						reqId: f.job.id,
						resultSha256: sha256(sbom),
						stageIntegrityValid: true,
						source: "active",
					});
					expect(jobs.get(f.job.id)?.business_committed_at).toBe(0);
					await business.applyDurableJobResult(f.job, { ok: true, data: sbom, sha256: sha256(sbom) });
					expect(business.inventory.listComponents("stage-system", { limit: 20 })).toHaveLength(1);
					expect(jobs.get(f.job.id)?.business_committed_at).toBe(0);
					const marked = jobs.markCompleted(f.job.id, sha256(sbom));
					expect(marked?.business_committed_at).toBeGreaterThan(0);
					expect(business.reconcilePartialInventoryStages()).toBe(0);
				} finally {
					business.close();
				}
			} finally {
				reopened.close();
			}
		} finally {
			// Database was deliberately closed/reopened above; only remove the isolated fixture.
			try {
				f.business.close();
				f.db.close();
			} catch {
				// Both handles were already closed on the successful restart path.
			}
			rmSync(f.dir, { recursive: true, force: true });
		}
	});

	it("rejects changed bytes or a failure for the original reqId without replacing staged inventory", async () => {
		const f = fixture();
		try {
			await f.business.applyDurableJobResult(f.job, { ok: true, data: sbom, sha256: sha256(sbom) });
			const original = f.inventory.listComponents("stage-system", { limit: 20 });
			const changed = Buffer.from(
				JSON.stringify([{ Ecosystem: "rpm", Name: "qa-library", Version: "2.0", Architecture: "amd64" }]),
			);
			await expect(
				f.business.applyDurableJobResult(f.job, { ok: true, data: changed, sha256: sha256(changed) }),
			).rejects.toThrow("conflicts with the original reqId/SHA");
			await expect(
				f.business.applyDurableJobResult(f.job, { ok: false, error: "changed to failure", sha256: "" }),
			).rejects.toThrow("conflicts with the original reqId/SHA");
			expect(f.inventory.listComponents("stage-system", { limit: 20 })).toEqual(original);
			expect(f.agentStore.getAudit(`agent-job-partial:${f.job.id}`)).toMatchObject({
				eventType: "agent_job_partial_business_commit",
				severity: "high",
			});
			expect(f.jobs.get(f.job.id)?.business_committed_at).toBe(0);
		} finally {
			f.close();
		}
	});
});
