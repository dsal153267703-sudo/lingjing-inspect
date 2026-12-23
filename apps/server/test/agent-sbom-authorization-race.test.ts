import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { describe, expect, it } from "vitest";
import { createAgentStore } from "../src/agent-store.js";
import { createAuth, createConsoleUser, updateConsoleUser } from "../src/auth.js";
import { createBusinessApi } from "../src/business-api.js";
import { openDatabase } from "../src/db.js";
import type { AgentGateway } from "../src/endpoint/agent-gateway.js";
import { createAgentJobStore } from "../src/endpoint/agent-job-store.js";
import { createInspectionStore } from "../src/inspection-store.js";
import { createInventoryStore } from "../src/inventory-store.js";

const testRoot = resolve("apps/server/test");

describe("durable SBOM authorization across a delayed semantic result", () => {
	it("keeps the committed inventory, rejects later match writes and records a high-priority partial receipt", async () => {
		const dir = mkdtempSync(join(testRoot, ".sbom-auth-race-"));
		if (!dir.startsWith(`${testRoot}${sep}`)) throw new Error("SBOM auth race cleanup escaped workspace");
		const db = openDatabase(join(dir, "sentinel.db"));
		let releaseModel: (() => void) | undefined;
		try {
			const agentStore = createAgentStore(db, randomBytes(32));
			const inventory = createInventoryStore(db);
			const inspection = createInspectionStore(db);
			const jobs = createAgentJobStore(db);
			const admin = createAuth(dir, "admin", "AdminStrongPassword!2026");
			inventory.createSystem({ id: "race-system", code: "RACE", name: "Race QA", department: "QA" });
			const user = createConsoleUser(dir, admin, {
				username: "race_operator",
				password: "RaceOperatorPassword!2026",
				role: "user",
				permissions: ["campaigns:manage", "inventory:write"],
				assignedSystemIds: ["race-system"],
				createdBy: "admin",
			});
			agentStore.createToken({ id: "race-token", label: "QA", plainToken: "race-agent-token-value" });
			agentStore.createAgent({
				id: "race-agent",
				hostname: "race-host",
				displayName: "race-host",
				osType: "linux",
				osDistro: "QA",
				osArch: "amd64",
				agentVersion: "1.2",
				tokenId: "race-token",
				deviceSecret: randomBytes(32),
			});
			inventory.createAsset({ systemId: "race-system", agentId: "race-agent", hostname: "race-host" });
			const now = Date.now();
			inspection.notices.create({
				id: "race-notice",
				title: "Nginx",
				source_filename: "qa.docx",
				file_type: "docx",
				file_sha256: "0".repeat(64),
				storage_path: "qa",
				raw_text: "nginx",
				parse_status: "parsed",
				parse_error: null,
				extracted_json: JSON.stringify({ affectedProducts: [{ name: "nginx" }] }),
				created_by: user.username,
				created_at: now,
				updated_at: now,
			});
			inspection.campaigns.create({
				id: "race-campaign",
				notice_id: "race-notice",
				title: "Race QA",
				risk_type: "baseline",
				scope_summary: "Nginx",
				deadline_at: now + 86_400_000,
				status: "triage",
				created_by: user.username,
				created_at: now,
				updated_at: now,
			});
			const job = jobs.enqueue({
				id: "race-sbom-job",
				agentId: "race-agent",
				jobType: "sbom_collect",
				payload: { scopes: ["os_pkg"], timeoutMs: 30_000 },
				campaignId: "race-campaign",
				systemId: "race-system",
				requestedBy: user.username,
			});
			let modelStarted: (() => void) | undefined;
			const started = new Promise<void>((resolveStart) => {
				modelStarted = resolveStart;
			});
			const modelWait = new Promise<void>((resolveModel) => {
				releaseModel = resolveModel;
			});
			const business = createBusinessApi({
				db,
				dataDir: dir,
				refreshPrincipal: () => null,
				fillBaseUrl: () => "http://127.0.0.1",
				gateway: {} as AgentGateway,
				agentStore,
				jobStore: jobs,
				semanticMatcher: async () => {
					modelStarted?.();
					await modelWait;
					return [{ systemId: "race-system", confidence: 0.72, reason: "late model decision" }];
				},
			});
			const data = Buffer.from(
				JSON.stringify([{ Ecosystem: "rpm", Name: "unrelated", Version: "1", Architecture: "amd64" }]),
			);
			const pending = business.applyDurableJobResult(job, {
				ok: true,
				data,
				sha256: createHash("sha256").update(data).digest("hex"),
			});
			await started;
			expect(inventory.listComponents("race-system", { limit: 20 })).toMatchObject([
				{ name: "unrelated", version: "1" },
			]);
			updateConsoleUser(dir, user.id, { permissions: [] });
			releaseModel?.();
			await expect(pending).rejects.toThrow("authorization changed");
			expect(inspection.listImpactMatches("race-campaign", { limit: 20 })).toEqual([]);
			expect(jobs.get(job.id)?.business_committed_at).toBe(0);
			const audit = agentStore.getAudit(`agent-job-partial:${job.id}`);
			expect(audit).toMatchObject({ eventType: "agent_job_partial_business_commit", severity: "high" });
			expect(JSON.parse(audit?.detailJson ?? "{}") as unknown).toMatchObject({
				reqId: job.id,
				authorizationCurrent: false,
			});
		} finally {
			releaseModel?.();
			db.close();
			rmSync(dir, { recursive: true, force: true });
		}
	});
});
