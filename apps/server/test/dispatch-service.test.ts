import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { createAgentStore } from "../src/agent-store.js";
import { type DispatchAgentPort, DispatchService } from "../src/agents/dispatch-service.js";
import { openDatabase } from "../src/db.js";
import { createAgentJobStore } from "../src/endpoint/agent-job-store.js";
import { readPendingIm } from "../src/im/notify-app.js";
import { createInspectionStore } from "../src/inspection-store.js";
import { createInventoryStore } from "../src/inventory-store.js";

function fixture() {
	const dataDir = mkdtempSync(join(process.cwd(), "dispatch-test-"));
	const db = openDatabase(":memory:");
	const inspection = createInspectionStore(db);
	const inventory = createInventoryStore(db);
	const agents = createAgentStore(db, randomBytes(32));
	const systems = ["payments", "hr"].map((code) => inventory.createSystem({ code, name: code, department: code }));
	const owners = systems.map((system) =>
		inventory.createOwner({
			systemId: system.id,
			name: `${system.name} owner`,
			imChannel: "feishu",
			imUserId: `${system.code}_owner`,
		}),
	);
	const campaign = inspection.campaigns.create({
		id: "campaign-1",
		notice_id: null,
		title: "Only read version",
		risk_type: "baseline",
		scope_summary: "Private systems",
		deadline_at: Date.now() + 86_400_000,
		status: "dispatching",
		created_by: "admin",
		created_at: Date.now(),
		updated_at: Date.now(),
	});
	const item = inspection.checklistItems.create({
		id: "item-1",
		campaign_id: campaign.id,
		seq: 1,
		category: "version",
		title: "Service version",
		requirement: "Supply current version",
		fill_guide: "Paste version",
		mapped_rule_id: null,
		probe_key: "service_version",
		probe_params_json: JSON.stringify({ service: "os" }),
		required_evidence: "text",
	});
	for (const [index, system] of systems.entries()) {
		if (!system) continue;
		inspection.impactMatches.create({
			id: `match-${index}`,
			campaign_id: campaign.id,
			system_id: system.id,
			match_mode: "manual",
			confidence: 1,
			matched_components: "[]",
			reason: "operator confirmed",
			operator_decision: "confirmed_in",
			updated_at: Date.now(),
		});
	}
	const token = agents.createToken({ label: "fixture", plainToken: "fixture-token" });
	const agent = agents.createAgent({
		id: "agent-1",
		hostname: "host",
		displayName: "Host",
		osType: "linux",
		osDistro: "Kylin",
		osArch: "amd64",
		agentVersion: "1",
		tokenId: token.id,
		deviceSecret: randomBytes(32),
	});
	inventory.createAsset({ systemId: systems[0]?.id ?? "", agentId: agent.id, hostname: agent.hostname });
	const makeService = (options: Partial<ConstructorParameters<typeof DispatchService>[0]> = {}) =>
		new DispatchService({
			db,
			inspection,
			inventory,
			dataDir,
			fillBaseUrl: "http://127.0.0.1:7777",
			...options,
		});
	return {
		dataDir,
		db,
		inspection,
		inventory,
		systems,
		owners,
		campaign,
		item,
		agent,
		makeService,
		close: () => {
			db.close();
			rmSync(dataDir, { recursive: true, force: true });
		},
	};
}

describe("token-scoped owner dispatch", () => {
	it("persists only a SHA-256 fill token and isolates each system's results and evidence", async () => {
		const f = fixture();
		try {
			const service = f.makeService();
			const first = await service.createAndSend({ campaignId: f.campaign.id, systemId: f.systems[0]?.id ?? "" });
			const second = await service.createAndSend({ campaignId: f.campaign.id, systemId: f.systems[1]?.id ?? "" });
			expect(first.fillToken).toMatch(/^[A-Za-z0-9_-]{43}$/);
			expect(first.dispatch.fill_token_hash).toMatch(/^[0-9a-f]{64}$/);
			expect(first.dispatch.fill_token_hash).not.toContain(first.fillToken);
			expect(JSON.stringify(f.db.prepare("SELECT * FROM campaign_dispatches").all())).not.toContain(first.fillToken);
			expect(service.getFill(first.fillToken).system.id).toBe(f.systems[0]?.id);
			expect(service.getFill(second.fillToken).system.id).toBe(f.systems[1]?.id);
			const proof = service.uploadEvidence(first.fillToken, Buffer.from("harmless version log"), "text/plain");
			expect(service.readEvidence(first.fillToken, proof.id).bytes.toString()).toBe("harmless version log");
			expect(() => service.readEvidence(second.fillToken, proof.id)).toThrow();
			const submitted = service.submitFill(first.fillToken, {
				answers: [{ checklistItemId: f.item.id, verdict: "hit", evidenceText: "version 1", evidenceFiles: [proof.id] }],
			});
			expect(submitted.resultIds).toHaveLength(1);
			expect(f.inspection.results.get(submitted.resultIds[0] ?? "")).toMatchObject({
				system_id: f.systems[0]?.id,
				dispatch_id: first.dispatch.id,
				source_type: "owner_manual",
			});
			expect(f.inspection.listResults(f.campaign.id).filter((row) => row.system_id === f.systems[1]?.id)).toHaveLength(
				0,
			);
			expect(() =>
				service.submitFill(first.fillToken, {
					answers: [{ checklistItemId: f.item.id, verdict: "clear", evidenceText: "changed" }],
				}),
			).toThrow("already used");
		} finally {
			f.close();
		}
	});

	it("rejects expired links, mismatched checklist answers, and malformed or missing evidence", async () => {
		const f = fixture();
		try {
			const service = f.makeService({ notify: async () => ({ deliveries: [], queued: false }) });
			const sent = await service.createAndSend({ campaignId: f.campaign.id, systemId: f.systems[0]?.id ?? "" });
			expect(() => service.getFill("bad-token")).toThrow("Invalid fill token");
			expect(() => service.uploadEvidence(sent.fillToken, Buffer.from("not png"), "image/png")).toThrow(
				"Invalid evidence",
			);
			expect(() => service.uploadEvidence(sent.fillToken, Buffer.from([0, 1, 2]), "text/plain")).toThrow(
				"Invalid evidence",
			);
			expect(() =>
				service.submitFill(sent.fillToken, {
					answers: [{ checklistItemId: "other-campaign-item", verdict: "clear", evidenceText: "x" }],
				}),
			).toThrow("checklist");
			expect(() =>
				service.submitFill(sent.fillToken, {
					answers: [{ checklistItemId: f.item.id, verdict: "clear", evidenceText: "" }],
				}),
			).toThrow("Text evidence required");
			f.inspection.checklistItems.update(f.item.id, { required_evidence: "screenshot" });
			expect(() =>
				service.submitFill(sent.fillToken, {
					answers: [{ checklistItemId: f.item.id, verdict: "clear", evidenceText: "text" }],
				}),
			).toThrow("Screenshot evidence required");
			const textEvidence = service.uploadEvidence(sent.fillToken, Buffer.from("harmless"), "text/plain");
			expect(() =>
				service.submitFill(sent.fillToken, {
					answers: [
						{ checklistItemId: f.item.id, verdict: "clear", evidenceText: "text", evidenceFiles: [textEvidence.id] },
					],
				}),
			).toThrow("Screenshot evidence required");
			const png = service.uploadEvidence(sent.fillToken, Buffer.from("89504e470d0a1a0a00000000", "hex"), "image/png");
			expect(
				service.submitFill(sent.fillToken, {
					answers: [{ checklistItemId: f.item.id, verdict: "clear", evidenceText: "text", evidenceFiles: [png.id] }],
				}).resultIds,
			).toHaveLength(1);
			const other = await service.createAndSend({ campaignId: f.campaign.id, systemId: f.systems[1]?.id ?? "" });
			f.inspection.dispatches.update(other.dispatch.id, { deadline_at: Date.now() - 1 });
			expect(() => service.getFill(other.fillToken)).toThrow("expired");
			expect(() => service.submitFill(other.fillToken, { answers: [] })).toThrow("expired");
		} finally {
			f.close();
		}
	});

	it("queues IM messages when no private gateway is configured, without blocking dispatch", async () => {
		const f = fixture();
		try {
			const sent = await f.makeService().createAndSend({ campaignId: f.campaign.id, systemId: f.systems[0]?.id ?? "" });
			expect(sent.queued).toBe(true);
			expect(sent.dispatch.im_status).toBe("skipped_offline");
			const queued = readFileSync(join(f.dataDir, "im-pending.jsonl"), "utf8");
			expect(queued).not.toContain(sent.fillUrl);
			expect(readPendingIm(f.dataDir)[0]?.message.actionUrl).toBe(sent.fillUrl);
			expect(queued).not.toContain("fixture-token");
			expect(f.inspection.dispatches.get(sent.dispatch.id)?.fill_status).toBe("pending");
		} finally {
			f.close();
		}
	});

	it("executes only whitelisted read-only probes and keeps raw output unassessed", async () => {
		const f = fixture();
		try {
			f.inspection.checklistItems.create({
				id: "item-unsafe",
				campaign_id: f.campaign.id,
				seq: 2,
				category: "unsafe",
				title: "Rejected",
				requirement: "none",
				fill_guide: "none",
				mapped_rule_id: null,
				probe_key: "shell_exec",
				probe_params_json: "{}",
				required_evidence: "text",
			});
			const agent = {
				online: vi.fn(() => true),
				executeReadOnly: vi.fn(async () => ({ ok: true as const, data: Buffer.from("version 2") })),
				collectSbom: vi.fn(async () => ({ ok: true as const, data: Buffer.from("{}") })),
			};
			const sent = await f
				.makeService({ agent, notify: async () => ({ deliveries: [], queued: false }) })
				.createAndSend({ campaignId: f.campaign.id, systemId: f.systems[0]?.id ?? "", agentId: f.agent.id });
			expect(agent.executeReadOnly).toHaveBeenCalledTimes(1);
			expect(agent.executeReadOnly).toHaveBeenCalledWith(f.agent.id, "service_version", { service: "os" }, 30_000);
			expect(sent.dispatch.agent_job_status).toBe("done");
			const rows = f.inspection.listResults(f.campaign.id);
			expect(rows).toHaveLength(1);
			expect(rows[0]).toMatchObject({ source_type: "agent_auto", verdict: "na", checklist_item_id: f.item.id });
			expect(rows[0]?.evidence_text).toBe("UNASSESSED_COLLECTED:version 2");
		} finally {
			f.close();
		}
	});
	it("reports every uncompiled checklist item as unassessed without sending an arbitrary Agent command", async () => {
		const f = fixture();
		try {
			for (const [id, seq, probeKey] of [
				["item-manual", 2, null],
				["item-unsafe", 3, "shell_exec"],
			] as const) {
				f.inspection.checklistItems.create({
					id,
					campaign_id: f.campaign.id,
					seq,
					category: "governance",
					title: "人工责任确认",
					requirement: "责任人签字确认排查过程",
					fill_guide: "上传签字证明",
					mapped_rule_id: null,
					probe_key: probeKey,
					probe_params_json: "{}",
					required_evidence: "file",
				});
			}
			const agent = {
				online: vi.fn(() => true),
				executeReadOnly: vi.fn(async () => ({ ok: true as const, data: Buffer.from("version 2") })),
				collectSbom: vi.fn(async () => ({ ok: true as const, data: Buffer.from("{}") })),
			};
			const service = f.makeService({ agent });
			const report = await service.autoInspectCampaign({ campaignId: f.campaign.id, refreshInventory: false });
			expect(agent.executeReadOnly).toHaveBeenCalledTimes(1);
			expect(agent.executeReadOnly).toHaveBeenCalledWith(
				f.agent.id,
				"service_version",
				{ service: "os" },
				30_000,
				undefined,
			);
			expect(report.totalChecks).toBe(5);
			expect(report.unassessedCount).toBe(5);
			const online = report.details.find((detail) => detail.systemId === f.systems[0]?.id);
			const offline = report.details.find((detail) => detail.systemId === f.systems[1]?.id);
			expect(online?.items).toHaveLength(3);
			expect(online?.items.filter((item) => item.probeKey === null)).toHaveLength(2);
			expect(offline?.items).toHaveLength(2);
			expect(offline?.items.every((item) => item.verdict === "na" && item.probeKey === null)).toBe(true);
			const persisted = f.inspection
				.listResults(f.campaign.id)
				.filter((row) => row.system_id === f.systems[0]?.id && row.source_type === "agent_auto");
			expect(persisted).toHaveLength(3);
			expect(persisted.filter((row) => row.evidence_text.startsWith("UNASSESSED_NO_APPROVED_PROBE:"))).toHaveLength(2);
			await service.autoInspectCampaign({ campaignId: f.campaign.id, refreshInventory: false });
			expect(f.inspection.listResults(f.campaign.id).filter((row) => row.system_id === f.systems[0]?.id)).toHaveLength(
				3,
			);
		} finally {
			f.close();
		}
	});
	it("persists an uncompiled item for a bound offline Agent without queuing an unsafe probe", async () => {
		const f = fixture();
		try {
			f.inspection.checklistItems.create({
				id: "item-manual",
				campaign_id: f.campaign.id,
				seq: 2,
				category: "governance",
				title: "人工责任确认",
				requirement: "责任人签字确认排查过程",
				fill_guide: "上传签字证明",
				mapped_rule_id: null,
				probe_key: null,
				probe_params_json: "{}",
				required_evidence: "file",
			});
			const jobStore = createAgentJobStore(f.db);
			const agent: DispatchAgentPort = {
				online: () => false,
				executeReadOnly: vi.fn(async () => ({ ok: false, error: "offline" })),
				collectSbom: vi.fn(async () => ({ ok: false, error: "offline" })),
				enqueueOfflineJob: (agentId, input, context) =>
					jobStore.enqueue({
						agentId,
						jobType: input.jobType,
						payload: { ...input },
						...(context ?? {}),
					}),
			};
			const report = await f.makeService({ agent, jobStore }).autoInspectCampaign({ campaignId: f.campaign.id });
			expect(report.details.find((detail) => detail.systemId === f.systems[0]?.id)?.items).toMatchObject([
				{ checklistItemId: "item-manual", verdict: "na", probeKey: null },
			]);
			expect(jobStore.listPendingForAgent(f.agent.id).map((job) => job.job_type)).toEqual([
				"sbom_collect",
				"readonly_probe",
			]);
			expect(f.inspection.listResults(f.campaign.id).filter((row) => row.system_id === f.systems[0]?.id)).toMatchObject(
				[
					{
						checklist_item_id: "item-manual",
						verdict: "na",
						evidence_text: expect.stringContaining("UNASSESSED_NO_APPROVED_PROBE:"),
					},
				],
			);
		} finally {
			f.close();
		}
	});
	it("cancels an in-flight dispatch when authorization is revoked during IM delivery", async () => {
		const f = fixture();
		try {
			let resumeNotification = (): void => undefined;
			const notificationGate = new Promise<void>((done) => {
				resumeNotification = done;
			});
			let leakedFillUrl = "";
			let continuation: (() => void) | undefined;
			const notify = vi.fn(
				async (message: { actionUrl: string }, _recipient: unknown, assertCanContinue?: () => void) => {
					leakedFillUrl = message.actionUrl;
					continuation = assertCanContinue;
					await notificationGate;
					return { deliveries: [], queued: false };
				},
			);
			const agent = {
				online: vi.fn(() => true),
				executeReadOnly: vi.fn(async () => ({ ok: true as const, data: Buffer.from("should never run") })),
				collectSbom: vi.fn(async () => ({ ok: true as const, data: Buffer.from("[]") })),
			};
			const service = f.makeService({ agent, notify });
			let authorized = true;
			const pending = service.createAndSend({
				campaignId: f.campaign.id,
				systemId: f.systems[0]?.id ?? "",
				agentId: f.agent.id,
				assertCanContinue: () => {
					if (!authorized) throw new Error("authorization revoked");
				},
			});
			expect(notify).toHaveBeenCalledTimes(1);
			expect(f.inspection.listDispatches(f.campaign.id)).toHaveLength(1);
			authorized = false;
			expect(continuation).toBeTypeOf("function");
			expect(() => continuation?.()).toThrow("authorization revoked");
			resumeNotification();
			await expect(pending).rejects.toThrow("authorization revoked");
			const dispatch = f.inspection.listDispatches(f.campaign.id)[0];
			expect(dispatch).toMatchObject({
				fill_status: "cancelled_revoked",
				agent_job_status: "cancelled_revoked",
				im_status: "cancelled_revoked",
			});
			expect(agent.executeReadOnly).not.toHaveBeenCalled();
			expect(f.inspection.listResults(f.campaign.id)).toEqual([]);
			expect(() => service.getFill(leakedFillUrl.split("/").at(-1) ?? "")).toThrow("Invalid fill token");
		} finally {
			f.close();
		}
	});

	it("rejects explicitly selected offline agents rather than leaving an unconsumed queued probe", async () => {
		const f = fixture();
		try {
			const agent = {
				online: vi.fn(() => false),
				executeReadOnly: vi.fn(async () => ({ ok: true as const, data: Buffer.from("unused") })),
				collectSbom: vi.fn(async () => ({ ok: true as const, data: Buffer.from("[]") })),
			};
			await expect(
				f
					.makeService({ agent })
					.createAndSend({ campaignId: f.campaign.id, systemId: f.systems[0]?.id ?? "", agentId: f.agent.id }),
			).rejects.toThrow("Agent is offline");
			expect(f.inspection.listDispatches(f.campaign.id)).toHaveLength(0);
			expect(agent.executeReadOnly).not.toHaveBeenCalled();
		} finally {
			f.close();
		}
	});

	it("caps owner evidence at 32 files and rejects a missing command-output proof", async () => {
		const f = fixture();
		try {
			const service = f.makeService({ notify: async () => ({ deliveries: [], queued: false }) });
			const sent = await service.createAndSend({ campaignId: f.campaign.id, systemId: f.systems[0]?.id ?? "" });
			f.inspection.checklistItems.update(f.item.id, { required_evidence: "command_output" });
			expect(() =>
				service.submitFill(sent.fillToken, {
					answers: [{ checklistItemId: f.item.id, verdict: "clear", evidenceText: "", evidenceFiles: [] }],
				}),
			).toThrow("Command output evidence required");
			for (let index = 0; index < 32; index++)
				service.uploadEvidence(sent.fillToken, Buffer.from(`proof-${index}`), "text/plain");
			expect(() => service.uploadEvidence(sent.fillToken, Buffer.from("overflow"), "text/plain")).toThrow(
				"Evidence quota exceeded",
			);
		} finally {
			f.close();
		}
	}, 15_000);
});
