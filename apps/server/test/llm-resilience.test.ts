import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import { z } from "zod";
import { createNotice, resumeNoticeExtraction } from "../src/agents/notice-extractor.js";
import { archiveInspectionSummary } from "../src/agents/report-exporter.js";
import { matchCampaign, type SemanticMatchRequest } from "../src/agents/sbom-matcher.js";
import { triageCampaign } from "../src/agents/triage-engine.js";
import { openDatabase } from "../src/db.js";
import { createInspectionStore } from "../src/inspection-store.js";
import { createInventoryStore } from "../src/inventory-store.js";
import {
	createLlmCheckpointStore,
	LlmCheckpointBusyError,
	LlmCheckpointLeaseLostError,
	toCheckpointView,
} from "../src/llm/checkpoint-store.js";
import { LlmClient, type StructuredLlm } from "../src/llm/llm-client.js";
import { type ModelLibraryConfig, saveModelLibrary } from "../src/llm/model-library.js";
import { createReportStore } from "../src/report-store.js";

const tempDirs: string[] = [];

afterEach(() => {
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function makeDataDir(): string {
	const dir = mkdtempSync(join(resolve("apps/server/test"), ".llm-resilience-"));
	tempDirs.push(dir);
	return dir;
}

function disconnectError(message = "fetch failed: ECONNRESET"): Error {
	const err = new Error(message);
	(err as NodeJS.ErrnoException).code = "ECONNRESET";
	return err;
}

describe("LLM outage checkpointing and seamless breakpoint resume", () => {
	it("migrates old checkpoints and prevents simultaneous owners from committing the same unit", () => {
		const path = join(makeDataDir(), "sentinel.db");
		const legacy = new DatabaseSync(path);
		try {
			legacy.exec(`CREATE TABLE llm_task_checkpoints (
				id TEXT PRIMARY KEY, task_kind TEXT NOT NULL, target_id TEXT NOT NULL,
				scope_hash TEXT NOT NULL, status TEXT NOT NULL, total_units INTEGER NOT NULL,
				completed_units INTEGER NOT NULL, completed_keys_json TEXT NOT NULL,
				payload_json TEXT NOT NULL, last_error TEXT, attempt_count INTEGER NOT NULL,
				created_by TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
				UNIQUE(task_kind,target_id,scope_hash))`);
		} finally {
			legacy.close();
		}
		const firstDb = openDatabase(path);
		const secondDb = openDatabase(path);
		try {
			const columns = firstDb.prepare("PRAGMA table_info(llm_task_checkpoints)").all() as Array<{ name: string }>;
			expect(columns.map((column) => column.name)).toContain("lease_token");
			expect(columns.map((column) => column.name)).toContain("lease_expires_at");
			const first = createLlmCheckpointStore(firstDb);
			const second = createLlmCheckpointStore(secondDb);
			const key = {
				taskKind: "campaign_match" as const,
				targetId: "campaign-lease",
				scopeHash: "snapshot-1",
				totalUnits: 2,
			};
			const acquired = first.beginOrResume(key);
			expect(() => second.beginOrResume(key)).toThrow(LlmCheckpointBusyError);
			expect(toCheckpointView(acquired.checkpoint)).not.toHaveProperty("lease_token");
			expect(toCheckpointView(acquired.checkpoint)).not.toHaveProperty("lease_expires_at");
			first.markUnitsCompleted(acquired.checkpoint.id, ["system-a"], 2);
			first.markPausedOffline(acquired.checkpoint.id, disconnectError(), new Set(["system-a"]), 2);
			const resumed = second.beginOrResume(key);
			expect([...resumed.completedKeys]).toEqual(["system-a"]);
			second.markCompleted(resumed.checkpoint.id, new Set(["system-a", "system-b"]), 2);
			expect(first.get(resumed.checkpoint.id)?.completed_units).toBe(2);
		} finally {
			secondDb.close();
			firstDb.close();
		}
	});

	it("reclaims an expired owner after interruption without accepting the old owner's late result", () => {
		const path = join(makeDataDir(), "sentinel.db");
		const firstDb = openDatabase(path);
		const secondDb = openDatabase(path);
		try {
			const first = createLlmCheckpointStore(firstDb);
			const second = createLlmCheckpointStore(secondDb);
			const key = {
				taskKind: "campaign_triage" as const,
				targetId: "campaign-restart",
				scopeHash: "snapshot-1",
				totalUnits: 1,
			};
			const acquired = first.beginOrResume(key);
			expect(() => second.beginOrResume(key)).toThrow(LlmCheckpointBusyError);
			firstDb
				.prepare("UPDATE llm_task_checkpoints SET lease_expires_at = ? WHERE id = ?")
				.run(Date.now() - 1, acquired.checkpoint.id);
			const resumed = second.beginOrResume(key);
			expect(resumed.checkpoint.id).toBe(acquired.checkpoint.id);
			expect(() => first.markCompleted(acquired.checkpoint.id, new Set(["stale"]), 1)).toThrow(
				LlmCheckpointLeaseLostError,
			);
			second.markCompleted(resumed.checkpoint.id, new Set(["current"]), 1);
			expect(second.get(resumed.checkpoint.id)?.completed_keys_json).toBe('["current"]');
		} finally {
			secondDb.close();
			firstDb.close();
		}
	});

	it("retires a paused checkpoint only after replacement input has a distinct snapshot", () => {
		const db = openDatabase(":memory:");
		try {
			const checkpoints = createLlmCheckpointStore(db);
			const base = {
				taskKind: "campaign_match" as const,
				targetId: "changed-input-campaign",
				totalUnits: 1,
				createdBy: "operator-1",
			};
			const old = checkpoints.beginOrResume({ ...base, scopeHash: "input-v1" });
			checkpoints.markPausedOffline(old.checkpoint.id, disconnectError(), new Set(), 1);
			const replacement = checkpoints.beginOrResume({ ...base, scopeHash: "input-v2" });
			checkpoints.markCompleted(replacement.checkpoint.id, new Set(["unit-1"]), 1);
			const retired = checkpoints.markSuperseded(old.checkpoint.id, replacement.checkpoint.id);
			expect(retired?.status).toBe("failed");
			expect(toCheckpointView(retired as NonNullable<typeof retired>).payload.replacementCheckpointId).toBe(
				replacement.checkpoint.id,
			);
			expect(checkpoints.list({ status: "paused_llm_offline", targetId: base.targetId })).toHaveLength(0);
			const otherActor = checkpoints.beginOrResume({ ...base, scopeHash: "input-v3", createdBy: "operator-2" });
			expect(() => checkpoints.markSuperseded(replacement.checkpoint.id, otherActor.checkpoint.id)).toThrow(
				"Cannot supersede a checkpoint with unrelated work",
			);
			checkpoints.markCompleted(otherActor.checkpoint.id, new Set(["unit-1"]), 1);
		} finally {
			db.close();
		}
	});

	it("completes an empty revised matching input instead of leaving an old paused checkpoint looping", async () => {
		const db = openDatabase(":memory:");
		try {
			const inspection = createInspectionStore(db);
			const inventory = createInventoryStore(db);
			const now = Date.now();
			const campaign = inspection.campaigns.create({
				id: "empty-revised-match",
				notice_id: null,
				title: "Empty revised scope",
				risk_type: "version_check",
				scope_summary: "empty scope",
				deadline_at: now + 3600000,
				status: "matching",
				created_by: "admin",
				created_at: now,
				updated_at: now,
			});
			const checkpoints = createLlmCheckpointStore(db);
			const old = checkpoints.beginOrResume({
				taskKind: "campaign_match",
				targetId: campaign.id,
				scopeHash: "old-input-with-candidates",
				totalUnits: 1,
				createdBy: "admin",
			});
			checkpoints.markPausedOffline(old.checkpoint.id, disconnectError(), new Set(), 1);
			let modelCalls = 0;
			let replacementId = "";
			const result = await matchCampaign({
				campaignId: campaign.id,
				products: [],
				scopeDescription: "now no candidate systems",
				inventory,
				inspection,
				semantic: async () => {
					modelCalls += 1;
					return [];
				},
				checkpointDb: db,
				checkpointActor: "admin",
				onCheckpoint: (checkpoint) => {
					replacementId = checkpoint.id;
				},
			});
			expect(result).toEqual([]);
			expect(modelCalls).toBe(0);
			expect(replacementId).not.toBe(old.checkpoint.id);
			expect(checkpoints.get(replacementId)?.status).toBe("completed");
			checkpoints.markSuperseded(old.checkpoint.id, replacementId);
			expect(checkpoints.list({ status: "paused_llm_offline", targetId: campaign.id })).toHaveLength(0);
		} finally {
			db.close();
		}
	});

	it("commits a semantic batch and its cursor atomically, never skipping a partially written batch", async () => {
		const db = openDatabase(":memory:");
		try {
			const inventory = createInventoryStore(db);
			const inspection = createInspectionStore(db);
			const first = inventory.createSystem({ code: "SYS-ATOMIC-1", name: "系统一", techStack: [] });
			const second = inventory.createSystem({ code: "SYS-ATOMIC-2", name: "系统二", techStack: [] });
			const now = Date.now();
			const campaign = inspection.campaigns.create({
				id: "campaign-atomic-match",
				notice_id: null,
				title: "原子断点测试",
				risk_type: "组件漏洞",
				scope_summary: "仅测试",
				deadline_at: now + 86_400_000,
				status: "matching",
				created_by: "admin",
				created_at: now,
				updated_at: now,
			});
			db.exec(`CREATE TRIGGER fixture_fail_second BEFORE INSERT ON impact_matches
				WHEN NEW.system_id = (SELECT id FROM business_systems WHERE code='SYS-ATOMIC-2')
				BEGIN SELECT RAISE(ABORT, 'fixture second insert failure'); END`);
			await expect(
				matchCampaign({
					inventory,
					inspection,
					campaignId: campaign.id,
					products: [{ name: "UninstalledFixture", keywords: ["uninstalledfixture"] }],
					scopeDescription: campaign.scope_summary,
					semantic: async () => [
						{ systemId: first.id, confidence: 0.7, reason: "fixture match" },
						{ systemId: second.id, confidence: 0.7, reason: "fixture match" },
					],
					checkpointDb: db,
					checkpointActor: "admin",
				}),
			).rejects.toThrow("fixture second insert failure");
			expect(inspection.listImpactMatches(campaign.id, { limit: 10 })).toHaveLength(0);
			const checkpoint = createLlmCheckpointStore(db).list({ targetId: campaign.id })[0];
			expect(checkpoint?.status).toBe("failed");
			expect(checkpoint?.completed_keys_json).toBe("[]");
		} finally {
			db.close();
		}
	});
	it("automatically retries transient LLM disconnects with backoff and succeeds once recovered", async () => {
		let calls = 0;
		const server = createServer((req, res) => {
			calls += 1;
			if (calls <= 2) {
				req.socket.destroy();
				return;
			}
			res.writeHead(200, { "content-type": "application/json" });
			res.end(JSON.stringify({ choices: [{ message: { content: JSON.stringify({ ok: true }) } }] }));
		});
		await new Promise<void>((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
		const port = (server.address() as AddressInfo).port;
		const dir = makeDataDir();
		try {
			const library: ModelLibraryConfig = {
				version: 1,
				models: [
					{
						id: "m1",
						name: "Local vLLM",
						baseUrl: `http://127.0.0.1:${port}/v1`,
						apiKey: "",
						modelId: "qwen2.5-32b",
						timeoutMs: 5000,
					},
				],
				roles: { extractor: "m1", matcher: "m1", triage: "m1", reporter: "m1" },
			};
			saveModelLibrary(dir, library);
			const client = new LlmClient(dir);
			const out = await client.complete("extractor", z.strictObject({ ok: z.boolean() }), "Return ok=true", "ping", {
				networkRetries: 2,
				retryDelayMs: 10,
			});
			expect(out).toEqual({ ok: true });
			expect(calls).toBe(3);
		} finally {
			await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
		}
	});

	it("persists notice as pending_llm on outage and resumes later preserving original chronological rule precedence", async () => {
		const db = openDatabase(":memory:");
		const dir = makeDataDir();
		try {
			const offlineLlm: StructuredLlm = {
				async complete() {
					throw disconnectError("ETIMEDOUT");
				},
			};
			// 1. Upload older notice while LLM is offline -> saved as pending_llm + checkpoint
			const pending = await createNotice(
				db,
				dir,
				offlineLlm,
				{ filename: "older-q1-tomcat.txt", data: Buffer.from("Older Q1 Tomcat <9.0.85 and Fastjson <=1.2.80") },
				{ createdBy: "admin", savePendingOnLlmOutage: true },
			);
			expect(pending.pendingLlm).toBe(true);
			expect(pending.extracted).toBeNull();
			expect(pending.record.parse_status).toBe("pending_llm");
			const pendingCheckpointId = pending.pendingLlm ? pending.checkpointId : "";
			expect(pendingCheckpointId).not.toBe("");
			expect(createLlmCheckpointStore(db).get(pendingCheckpointId)?.status).toBe("paused_llm_offline");
			const originalNoticeBytes = readFileSync(pending.record.storage_path);
			writeFileSync(pending.record.storage_path, "tampered upload fixture");
			let tamperedModelCalls = 0;
			await expect(
				resumeNoticeExtraction(
					db,
					{
						async complete() {
							tamperedModelCalls += 1;
							throw new Error("Model must not read a tampered upload");
						},
					},
					pending.record.id,
				),
			).rejects.toThrow("Stored notice does not match its uploaded content hash");
			expect(tamperedModelCalls).toBe(0);
			writeFileSync(pending.record.storage_path, originalNoticeBytes);

			// 2. Upload newer notice after LLM recovers -> sets newer Tomcat rule (<9.0.95)
			const newerPayload = {
				title: "Q2 Tomcat 紧急升级通报",
				riskTypes: ["组件漏洞"],
				scopeDescription: "生产环境",
				affectedProducts: [{ name: "Apache Tomcat", versionConstraint: "<9.0.95", keywords: ["tomcat"] }],
				deadlineAt: "2027-07-01T18:00:00+08:00",
				checklistItems: [
					{
						title: "Tomcat 升级至 9.0.95",
						category: "中间件",
						requirement: "必须升级至 9.0.95 及以上版本",
						fillGuide: "上传版本截图",
						suggestedProbeKey: "service_version",
						requiredEvidence: "command_output",
					},
				],
			};
			const newerLlm: StructuredLlm = {
				async complete<T>(_role: unknown, schema: z.ZodType<T>): Promise<T> {
					return schema.parse(newerPayload);
				},
			};
			const newer = await createNotice(
				db,
				dir,
				newerLlm,
				{ filename: "newer-q2-tomcat.txt", data: Buffer.from("Newer Q2 Tomcat <9.0.95") },
				{ createdBy: "admin" },
			);
			expect(newer.record.created_at).toBeGreaterThan(pending.record.created_at);

			// 3. Resume the older pending notice -> MUST keep newer Tomcat rule (<9.0.95), while adding uncovered Fastjson rule!
			const olderPayload = {
				title: "Q1 Tomcat + Fastjson 通报",
				riskTypes: ["组件漏洞"],
				scopeDescription: "生产环境",
				affectedProducts: [
					{ name: "Apache Tomcat", versionConstraint: "<9.0.85", keywords: ["tomcat"] },
					{ name: "Fastjson", versionConstraint: "<=1.2.80", keywords: ["fastjson"] },
				],
				deadlineAt: "2027-06-01T18:00:00+08:00",
				checklistItems: [
					{
						title: "Tomcat 旧版本检查",
						category: "中间件",
						requirement: "确认 Tomcat 升级至 9.0.85",
						fillGuide: "上传版本",
						suggestedProbeKey: "service_version",
						requiredEvidence: "command_output",
					},
					{
						title: "Fastjson 漏洞组件检查",
						category: "中间件",
						requirement: "排查 fastjson <=1.2.80",
						fillGuide: "上传依赖清单",
						suggestedProbeKey: "software_inventory_search",
						requiredEvidence: "file",
					},
				],
			};
			const olderLlm: StructuredLlm = {
				async complete<T>(_role: unknown, schema: z.ZodType<T>): Promise<T> {
					return schema.parse(olderPayload);
				},
			};
			const resumed = await resumeNoticeExtraction(db, olderLlm, pending.record.id);
			expect(resumed.pendingLlm).toBeFalsy();
			expect(resumed.record.parse_status).toBe("parsed");
			expect(resumed.record.created_at).toBe(pending.record.created_at);
			expect(resumed.ruleAdjustments?.created.some((r) => /Fastjson/i.test(r.title))).toBe(true);
			expect(resumed.ruleAdjustments?.skippedOlder?.some((r) => /Tomcat/i.test(r.title))).toBe(true);

			const store = createInspectionStore(db);
			const rules = store.rules.list({ limit: 50, offset: 0 });
			const tomcatRule = rules.find((r) => /Tomcat/i.test(r.title));
			expect(tomcatRule?.source_filename).toBe("newer-q2-tomcat.txt");
			expect(tomcatRule?.description).toContain("9.0.95");
			expect(rules.some((r) => /Fastjson/i.test(r.title))).toBe(true);

			const cp = createLlmCheckpointStore(db).get(pendingCheckpointId);
			expect(cp?.status).toBe("completed");
		} finally {
			db.close();
		}
	});

	it("checkpoints completed matcher batches on LLM outage and resumes strictly from remaining batches", async () => {
		const db = openDatabase(":memory:");
		try {
			const inventory = createInventoryStore(db);
			const inspection = createInspectionStore(db);
			for (let i = 1; i <= 45; i += 1) {
				inventory.createSystem({
					code: `SYS-${String(i).padStart(3, "0")}`,
					name: `业务系统 ${i}`,
					department: "研发部",
					techStack: ["Java", "CustomApp"],
				});
			}
			const now = Date.now();
			const campaign = inspection.campaigns.create({
				id: "camp-match-cp",
				notice_id: null,
				title: "多批次匹配断点续跑专项",
				risk_type: "应用漏洞",
				scope_summary: "排查 45 套业务系统",
				deadline_at: now + 86_400_000,
				status: "matching",
				created_by: "admin",
				created_at: now,
				updated_at: now,
			});

			let callIdx = 0;
			let shouldFailBatch2 = true;
			const calledBatchSizes: number[] = [];
			const semanticMatch = async ({ systems: batch }: SemanticMatchRequest) => {
				callIdx += 1;
				calledBatchSizes.push(batch.length);
				if (shouldFailBatch2 && callIdx === 2) {
					throw disconnectError("ECONNRESET on batch 2");
				}
				const first = batch[0];
				if (!first) return [];
				return [{ systemId: first.id, confidence: 0.72, reason: "语义匹配命中" }];
			};

			// First run: batch 1 (20) succeeds & checkpoints; batch 2 fails -> pauses cleanly without crashing
			const firstMatches = await matchCampaign({
				inventory,
				inspection,
				campaignId: campaign.id,
				products: [{ name: "CustomEnterpriseOA", keywords: ["customenterpriseoa"] }],
				scopeDescription: campaign.scope_summary,
				semantic: semanticMatch,
				checkpointDb: db,
				checkpointActor: "admin",
				pauseOnLlmOutage: true,
			});
			expect(calledBatchSizes).toEqual([20, 20]);
			expect(firstMatches).toHaveLength(1);

			const cpStore = createLlmCheckpointStore(db);
			const paused = cpStore.list({ status: "paused_llm_offline", targetId: campaign.id });
			expect(paused).toHaveLength(1);
			expect(paused[0]?.completed_units).toBe(20);
			expect(paused[0]?.total_units).toBe(45);

			// Second run after LLM recovers: batch 1 MUST be skipped, only remaining 25 systems (20 + 5) sent to LLM!
			shouldFailBatch2 = false;
			calledBatchSizes.length = 0;
			const resumedMatches = await matchCampaign({
				inventory,
				inspection,
				campaignId: campaign.id,
				products: [{ name: "CustomEnterpriseOA", keywords: ["customenterpriseoa"] }],
				scopeDescription: campaign.scope_summary,
				semantic: semanticMatch,
				checkpointDb: db,
				checkpointActor: "admin",
				pauseOnLlmOutage: true,
			});
			expect(calledBatchSizes).toEqual([20, 5]);
			expect(resumedMatches).toHaveLength(3);

			const finalCp = cpStore.get(paused[0]?.id ?? "");
			expect(finalCp?.status).toBe("completed");
			expect(finalCp?.completed_units).toBe(45);

			const revisedSystem = inventory.listSystems({ limit: 45 }).find((system) => system.code === "SYS-002");
			expect(revisedSystem).toBeDefined();
			if (!revisedSystem) throw new Error("missing revised system");
			inventory.updateSystem(revisedSystem.id, { department: "资产范围已修订" });
			calledBatchSizes.length = 0;
			await matchCampaign({
				inventory,
				inspection,
				campaignId: campaign.id,
				products: [{ name: "CustomEnterpriseOA", keywords: ["customenterpriseoa"] }],
				scopeDescription: campaign.scope_summary,
				semantic: semanticMatch,
				checkpointDb: db,
				checkpointActor: "admin",
				pauseOnLlmOutage: true,
			});
			expect(calledBatchSizes).toEqual([20, 20, 5]);
			const revisedCp = cpStore.list({ targetId: campaign.id }).find((row) => row.id !== finalCp?.id);
			expect(revisedCp?.status).toBe("completed");
			expect(revisedCp?.completed_units).toBe(45);
			inventory.updateSystem(revisedSystem.id, { department: "再次修订且语义不再命中" });
			await matchCampaign({
				inventory,
				inspection,
				campaignId: campaign.id,
				products: [{ name: "CustomEnterpriseOA", keywords: ["customenterpriseoa"] }],
				scopeDescription: campaign.scope_summary,
				semantic: async () => [],
				checkpointDb: db,
				checkpointActor: "admin",
			});
			expect(inspection.listImpactMatches(campaign.id, { limit: 50 })).toHaveLength(0);
		} finally {
			db.close();
		}
	});

	it("checkpoints triage per item revision, short-circuits on outage while saving deterministic baseline, and skips completed items on resume", async () => {
		const db = openDatabase(":memory:");
		try {
			const inventory = createInventoryStore(db);
			const inspection = createInspectionStore(db);
			const now = Date.now();
			const sys = inventory.createSystem({
				code: "SYS-TRI-1",
				name: "核心支付系统",
				department: "支付部",
				techStack: ["Tomcat"],
			});
			const campaign = inspection.campaigns.create({
				id: "camp-tri-cp",
				notice_id: null,
				title: "甄别断点续跑专项",
				risk_type: "组件漏洞",
				scope_summary: "Tomcat 排查",
				deadline_at: now + 86_400_000,
				status: "collecting",
				created_by: "admin",
				created_at: now,
				updated_at: now,
			});
			const items = [1, 2, 3].map((n) =>
				inspection.checklistItems.create({
					id: `item-tri-${n}`,
					campaign_id: campaign.id,
					seq: n,
					category: "中间件",
					title: `检查项 ${n}`,
					requirement: "版本检查",
					fill_guide: "提交结果",
					mapped_rule_id: null,
					probe_key: null,
					probe_params_json: "{}",
					required_evidence: "text",
				}),
			);
			const [item0, item1, item2] = items;
			if (!item0 || !item1 || !item2) throw new Error("expected 3 checklist items");

			const dispatch = inspection.dispatches.create({
				id: "disp-tri-1",
				campaign_id: campaign.id,
				system_id: sys.id,
				owner_id: null,
				agent_id: null,
				fill_token_hash: "a".repeat(64),
				dispatch_channel: "feishu",
				im_status: "sent",
				im_error: null,
				agent_job_status: "done",
				fill_status: "submitted",
				sent_at: now,
				submitted_at: now,
				deadline_at: now + 86_400_000,
			});
			for (const item of items) {
				inspection.results.create({
					id: `res-owner-${item.id}`,
					campaign_id: campaign.id,
					dispatch_id: dispatch.id,
					system_id: sys.id,
					checklist_item_id: item.id,
					source_type: "owner_manual",
					verdict: "clear",
					evidence_text: "负责人自查无风险",
					evidence_files: "[]",
					ai_triage_flag: "needs_human",
					ai_triage_reason: "",
					ai_triage_confidence: 0,
					human_verdict: null,
					human_reviewer: null,
					created_at: now,
					updated_at: now,
				});
			}
			// Item 3 has a deterministic agent hit -> baseline MUST be suspected_fn even during LLM outage!
			inspection.results.create({
				id: "res-agent-item-3",
				campaign_id: campaign.id,
				dispatch_id: dispatch.id,
				system_id: sys.id,
				checklist_item_id: item2.id,
				source_type: "agent_auto",
				verdict: "hit",
				evidence_text: "终端实测命中受影响版本",
				evidence_files: "[]",
				ai_triage_flag: "needs_human",
				ai_triage_reason: "",
				ai_triage_confidence: 0,
				human_verdict: null,
				human_reviewer: null,
				created_at: now,
				updated_at: now,
			});

			const reviewedItemIds: string[] = [];
			let failSecond = true;
			const review = async (input: { item: { id: string } }) => {
				reviewedItemIds.push(input.item.id);
				if (failSecond && reviewedItemIds.length === 2) {
					throw disconnectError("503 Service Unavailable");
				}
				return { flag: "verified" as const, reason: "AI 复核一致", confidence: 0.8 };
			};

			// First run: item 1 AI-reviewed, item 2 triggers outage -> short-circuits item 3, saves deterministic baselines for all 3!
			const firstRun = await triageCampaign({
				inventory,
				inspection,
				campaignId: campaign.id,
				products: [],
				review,
				checkpointDb: db,
				checkpointActor: "admin",
			});
			expect(firstRun).toHaveLength(3);
			expect(reviewedItemIds).toEqual([item0.id, item1.id]);
			const item3Merged = firstRun.find((r) => r.checklist_item_id === item2.id);
			expect(item3Merged?.ai_triage_flag).toBe("suspected_fn");

			const cpStore = createLlmCheckpointStore(db);
			const paused = cpStore.list({ status: "paused_llm_offline", targetId: campaign.id });
			expect(paused).toHaveLength(1);
			expect(paused[0]?.completed_units).toBe(1);

			// Resume: item 1 MUST NOT be re-sent to AI; only items 2 & 3 are reviewed, and item 3 keeps suspected_fn!
			failSecond = false;
			reviewedItemIds.length = 0;
			const resumedRun = await triageCampaign({
				inventory,
				inspection,
				campaignId: campaign.id,
				products: [],
				review,
				checkpointDb: db,
				checkpointActor: "admin",
			});
			expect(reviewedItemIds).toEqual([item1.id, item2.id]);
			const item3After = resumedRun.find((r) => r.checklist_item_id === item2.id);
			expect(item3After?.ai_triage_flag).toBe("suspected_fn");
			expect(cpStore.get(paused[0]?.id ?? "")?.status).toBe("completed");
			inspection.checklistItems.update(item1.id, { requirement: "修订后必须重新核对的版本要求" });
			reviewedItemIds.length = 0;
			await triageCampaign({
				inventory,
				inspection,
				campaignId: campaign.id,
				products: [],
				review,
				checkpointDb: db,
				checkpointActor: "admin",
			});
			expect(reviewedItemIds).toEqual([item0.id, item1.id, item2.id]);
			expect(cpStore.list({ targetId: campaign.id }).filter((row) => row.status === "completed")).toHaveLength(2);
		} finally {
			db.close();
		}
	});

	it("archives deterministic report when reporter LLM is offline and enriches the same report in place upon resume", async () => {
		const db = openDatabase(":memory:");
		try {
			const inventory = createInventoryStore(db);
			const inspection = createInspectionStore(db);
			const reports = createReportStore(db);
			const now = Date.now();
			const campaign = inspection.campaigns.create({
				id: "camp-rep-cp",
				notice_id: null,
				title: "归档报告断点续跑专项",
				risk_type: "合规排查",
				scope_summary: "全量核查",
				deadline_at: now + 86_400_000,
				status: "summarizing",
				created_by: "admin",
				created_at: now,
				updated_at: now,
			});

			const first = await archiveInspectionSummary({
				inventory,
				inspection,
				reports,
				campaignId: campaign.id,
				createdBy: "admin",
				checkpointDb: db,
				reporter: async () => {
					throw disconnectError("ECONNREFUSED");
				},
			});
			expect(first.markdown_content).toContain("归档报告断点续跑专项");
			expect(first.markdown_content).not.toContain("大模型已恢复并补充摘要");

			const cpStore = createLlmCheckpointStore(db);
			const paused = cpStore.list({ status: "paused_llm_offline", targetId: campaign.id });
			expect(paused).toHaveLength(1);

			const resumed = await archiveInspectionSummary({
				inventory,
				inspection,
				reports,
				campaignId: campaign.id,
				createdBy: "admin",
				checkpointDb: db,
				updateReportId: first.id,
				reporter: async () => ({
					summary: "大模型已恢复并补充摘要：已完成全量核查。",
					limitations: "所有结论均经人工终审复核。",
				}),
			});
			expect(resumed.id).toBe(first.id);
			expect(resumed.markdown_content).toContain("大模型已恢复并补充摘要");
			expect(cpStore.get(paused[0]?.id ?? "")?.status).toBe("completed");
			let duplicateModelCalls = 0;
			const repeated = await archiveInspectionSummary({
				inventory,
				inspection,
				reports,
				campaignId: campaign.id,
				createdBy: "admin",
				checkpointDb: db,
				updateReportId: first.id,
				reporter: async () => {
					duplicateModelCalls += 1;
					throw new Error("Completed narrative must not be requested again");
				},
			});
			expect(repeated.id).toBe(first.id);
			expect(duplicateModelCalls).toBe(0);
			inspection.campaigns.update(campaign.id, { scope_summary: "Revised report scope" });
			let revisedModelCalls = 0;
			await archiveInspectionSummary({
				inventory,
				inspection,
				reports,
				campaignId: campaign.id,
				createdBy: "admin",
				checkpointDb: db,
				reporter: async () => {
					revisedModelCalls += 1;
					throw new Error("invalid structured model output");
				},
			});
			expect(revisedModelCalls).toBe(1);
			expect(cpStore.list({ status: "failed", targetId: campaign.id })).toHaveLength(1);
		} finally {
			db.close();
		}
	});
});
