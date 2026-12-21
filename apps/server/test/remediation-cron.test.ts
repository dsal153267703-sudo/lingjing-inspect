import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { join, sep } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { createAgentStore } from "../src/agent-store.js";
import { RemediationService } from "../src/agents/remediation-cron.js";
import { openDatabase } from "../src/db.js";
import { pendingImPath, sendImNotification } from "../src/im/notify-app.js";
import { saveImConfig } from "../src/im/notify-webhook.js";
import { createInspectionStore, hashFillToken } from "../src/inspection-store.js";
import { createInventoryStore } from "../src/inventory-store.js";

function fixture() {
	const db = openDatabase(":memory:");
	const inspection = createInspectionStore(db);
	const inventory = createInventoryStore(db);
	const agents = createAgentStore(db, randomBytes(32));
	const system = inventory.createSystem({ code: "S-1", name: "Payment", department: "Finance" });
	const owner = inventory.createOwner({
		systemId: system.id,
		name: "Alice",
		role: "primary",
		imChannel: "feishu",
		imUserId: "alice",
	});
	const liaison = inventory.createOwner({
		systemId: system.id,
		name: "Bob",
		role: "sec_liaison",
		imChannel: "feishu",
		imUserId: "bob",
	});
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
	inventory.createAsset({ systemId: system.id, agentId: agent.id, hostname: "host", hostIp: "10.0.0.1" });
	const campaign = inspection.campaigns.create({
		id: "campaign-1",
		notice_id: null,
		title: "Version audit",
		risk_type: "component",
		scope_summary: "Finance",
		deadline_at: Date.now() + 2 * 86_400_000,
		status: "triage",
		created_by: "admin",
		created_at: Date.now(),
		updated_at: Date.now(),
	});
	const item = inspection.checklistItems.create({
		id: "item-1",
		campaign_id: campaign.id,
		seq: 1,
		category: "software",
		title: "Upgrade service",
		requirement: "Version 2 or later",
		fill_guide: "Inspect version",
		mapped_rule_id: null,
		probe_key: "service_version",
		probe_params_json: JSON.stringify({ service: "os" }),
		required_evidence: "version",
	});
	const dispatch = inspection.dispatches.create({
		id: "dispatch-1",
		campaign_id: campaign.id,
		system_id: system.id,
		owner_id: owner.id,
		agent_id: agent.id,
		fill_token_hash: hashFillToken("b".repeat(32)),
		dispatch_channel: "im_and_agent",
		im_status: "sent",
		im_error: null,
		agent_job_status: "done",
		fill_status: "submitted",
		sent_at: Date.now(),
		submitted_at: Date.now(),
		deadline_at: campaign.deadline_at,
	});
	const result = inspection.results.create({
		id: "result-1",
		campaign_id: campaign.id,
		dispatch_id: dispatch.id,
		system_id: system.id,
		checklist_item_id: item.id,
		source_type: "merged",
		verdict: "hit",
		evidence_text: "version 1",
		evidence_files: "[]",
		ai_triage_flag: "verified",
		ai_triage_reason: "both hit",
		ai_triage_confidence: 0.9,
		human_verdict: "hit",
		human_reviewer: "admin",
		created_at: Date.now(),
		updated_at: Date.now(),
	});
	return { db, inspection, inventory, system, owner, liaison, agent, campaign, item, result };
}

describe("remediation SLA and conservative retest", () => {
	it("creates one ticket only from human-finalized hit and validates owner scope", () => {
		const f = fixture();
		try {
			const service = new RemediationService(f.inspection, f.inventory, { notify: async () => ({ queued: false }) });
			const dueAt = Date.now() + 2 * 60 * 60 * 1000;
			const task = service.createFromFinalHit(f.result, { dueAt });
			expect(task).toMatchObject({ result_id: f.result.id, owner_id: f.owner.id, title: f.item.title, status: "open" });
			expect(service.createFromFinalHit(f.result).id).toBe(task.id);
			expect(f.inspection.listRemediationLogs(task.id).map((row) => row.action)).toContain("created_from_final_hit");
			f.inspection.results.update(f.result.id, { human_verdict: null });
			expect(() => service.createFromFinalHit(f.result)).toThrow("human-finalized hit");
			f.inspection.results.update(f.result.id, { human_verdict: "hit" });
			const unrelated = f.inventory.createSystem({ code: "S-2", name: "Unrelated", department: "HR" });
			const wrongOwner = f.inventory.createOwner({
				systemId: unrelated.id,
				name: "Eve",
				imChannel: "feishu",
				imUserId: "eve",
			});
			const otherResult = f.inspection.results.create({ ...f.result, id: "result-2" });
			expect(() => service.createFromFinalHit(otherResult, { ownerId: wrongOwner.id })).toThrow("does not belong");
		} finally {
			f.db.close();
		}
	});

	it("reminds within 24h, escalates overdue to security liaison, and pauses disputed/escalated items", async () => {
		const f = fixture();
		try {
			const notify = vi.fn(async () => ({ queued: false }));
			const service = new RemediationService(f.inspection, f.inventory, { notify });
			const start = Date.now();
			const task = service.createFromFinalHit(f.result, { dueAt: start + 2 * 60 * 60 * 1000 });
			expect(await service.scan(start + 60 * 60 * 1000)).toEqual({ dueSoon: 1, overdue: 0, queued: 0 });
			expect(notify).toHaveBeenCalledTimes(1);
			expect(notify.mock.calls[0]?.[0].recipients.map((owner) => owner.id)).toEqual([f.owner.id]);
			await service.scan(start + 61 * 60 * 1000);
			expect(notify).toHaveBeenCalledTimes(1);
			expect(await service.scan(start + 2 * 60 * 60 * 1000 + 1000)).toEqual({ dueSoon: 0, overdue: 1, queued: 0 });
			expect(notify).toHaveBeenCalledTimes(2);
			expect(notify.mock.calls[1]?.[0].recipients.map((owner) => owner.id)).toEqual([f.owner.id, f.liaison.id]);
			expect(f.inspection.remediationTasks.get(task.id)?.status).toBe("overdue");
			expect(service.progress(start + 3 * 60 * 60 * 1000).byDepartment.Finance?.overdue).toBe(1);
			service.dispute(task.id, f.owner.id, "Architecture requires review");
			expect(service.manualInterventionQueue(f.campaign.id).map((row) => row.id)).toEqual([task.id]);
			await service.scan(start + 25 * 60 * 60 * 1000);
			expect(notify).toHaveBeenCalledTimes(2);
			service.escalate(task.id, "admin", "Security exception review");
			expect(service.manualInterventionQueue()).toHaveLength(1);
			service.resolveIntervention(task.id, "admin", "accepted_risk", "Approved exception");
			expect(service.manualInterventionQueue()).toHaveLength(0);
		} finally {
			f.db.close();
		}
	});

	it("queues offline IM failures without blocking an overdue state transition", async () => {
		const f = fixture();
		try {
			const notify = vi.fn(async () => {
				throw new Error("offline");
			});
			const service = new RemediationService(f.inspection, f.inventory, {
				notify,
			});
			const task = service.createFromFinalHit(f.result, { dueAt: Date.now() + 2 * 60 * 60 * 1000 });
			const summary = await service.scan(task.due_at + 1);
			expect(summary).toEqual({ dueSoon: 0, overdue: 1, queued: 1 });
			expect(f.inspection.remediationTasks.get(task.id)?.status).toBe("overdue");
			expect(f.inspection.listRemediationLogs(task.id).map((row) => row.action)).toContain("reminder_queued");
			await service.scan(task.due_at + 60 * 60 * 1000);
			expect(notify).toHaveBeenCalledTimes(2);
		} finally {
			f.db.close();
		}
	});

	it("stops an operator-triggered SLA reminder when authorization is revoked during IM token retrieval", async () => {
		const f = fixture();
		const testRoot = realpathSync(join(process.cwd(), "apps", "server", "test"));
		const dir = realpathSync(mkdtempSync(join(testRoot, ".tmp-remediation-im-")));
		if (!dir.startsWith(`${testRoot}${sep}`)) throw new Error("Refusing an external test directory");
		let releaseAuth = (): void => undefined;
		const authGate = new Promise<void>((resolve) => {
			releaseAuth = resolve;
		});
		let signalAuthStarted = (): void => undefined;
		const authStarted = new Promise<void>((resolve) => {
			signalAuthStarted = resolve;
		});
		let privateMessages = 0;
		const provider = createServer(async (request, response) => {
			if ((request.url ?? "").includes("tenant_access_token")) {
				signalAuthStarted();
				await authGate;
				response.writeHead(200, { "content-type": "application/json" });
				response.end(JSON.stringify({ code: 0, tenant_access_token: "fixture" }));
				return;
			}
			privateMessages += 1;
			response.writeHead(200, { "content-type": "application/json" });
			response.end(JSON.stringify({ code: 0 }));
		});
		let service: RemediationService | undefined;
		try {
			await new Promise<void>((resolve) => provider.listen(0, "127.0.0.1", resolve));
			const address = provider.address();
			if (!address || typeof address === "string") throw new Error("Private IM fixture address unavailable");
			saveImConfig(dir, {
				webhooks: [],
				apps: [
					{
						id: "private-owner",
						channel: "feishu",
						enabled: true,
						apiBaseUrl: `http://127.0.0.1:${address.port}`,
						appId: "fixture-id",
						appSecret: "fixture-secret",
					},
				],
			});
			service = new RemediationService(f.inspection, f.inventory, {
				notify: async ({ recipients, assertCanContinue }) => {
					const outcome = await sendImNotification(
						dir,
						{ title: "整改临期提醒", markdown: "仅授权后发给责任人" },
						{ feishuOpenId: recipients[0]?.imUserId },
						assertCanContinue,
					);
					return { queued: outcome.queued };
				},
			});
			const task = service.createFromFinalHit(f.result, { dueAt: Date.now() + 60 * 60_000 });
			let authorized = true;
			const pending = service.scan(Date.now(), new Set([f.system.id]), new Set([f.campaign.id]), null, (taskId) => {
				expect(taskId).toBe(task.id);
				if (!authorized) throw new Error("authorization revoked");
			});
			await authStarted;
			authorized = false;
			releaseAuth();
			await expect(pending).rejects.toThrow("authorization revoked");
			expect(privateMessages).toBe(0);
			expect(existsSync(pendingImPath(dir))).toBe(false);
			expect(f.inspection.remediationTasks.get(task.id)?.last_reminded_at).toBeNull();
			expect(f.inspection.listRemediationLogs(task.id).map((row) => row.action)).not.toContain("reminded");
		} finally {
			releaseAuth();
			service?.close();
			if (provider.listening) await new Promise<void>((resolve) => provider.close(() => resolve()));
			f.db.close();
			rmSync(dir, { recursive: true, force: true });
		}
	});

	it("records read-only probe evidence but requires a human to close or reopen", async () => {
		const f = fixture();
		try {
			const gateway = {
				online: vi.fn(() => true),
				executeReadOnly: vi.fn(async () => ({ ok: true as const, data: Buffer.from("version 2") })),
			};
			const service = new RemediationService(f.inspection, f.inventory, {
				notify: async () => ({ queued: false }),
				gateway,
			});
			const task = service.createFromFinalHit(f.result);
			const submitted = await service.submitRemediation(task.id, f.owner.id, "Upgraded to version 2");
			expect(submitted.status).toBe("pending_verify");
			expect(gateway.executeReadOnly).toHaveBeenCalledWith(f.agent.id, "service_version", { service: "os" }, 30_000);
			const logs = f.inspection.listRemediationLogs(task.id);
			expect(logs.map((row) => row.action)).toContain("retest_evidence");
			expect(logs.at(-1)?.detail).toContain("NOT_AUTO_CLEARED");
			expect(f.inspection.remediationTasks.get(task.id)?.status).toBe("pending_verify");
			const closed = service.finalizeRetest(
				task.id,
				"reviewer",
				"verified_closed",
				"Compared version evidence against requirement",
			);
			expect(closed).toMatchObject({ status: "verified_closed", verified_by: "reviewer" });
			expect(service.progress().onTime).toBe(1);
			expect(gateway.executeReadOnly).toHaveBeenCalledTimes(1);
		} finally {
			f.db.close();
		}
	});

	it("keeps offline retest pending and refuses unauthorized owner/automatic closure", async () => {
		const f = fixture();
		try {
			const gateway = {
				online: () => false,
				executeReadOnly: vi.fn(async () => ({ ok: true as const, data: Buffer.from("clear") })),
			};
			const service = new RemediationService(f.inspection, f.inventory, {
				notify: async () => ({ queued: false }),
				gateway,
			});
			const task = service.createFromFinalHit(f.result);
			await expect(service.submitRemediation(task.id, f.liaison.id, "I fixed it")).rejects.toThrow("not assignable");
			const pending = await service.submitRemediation(task.id, f.owner.id, "I fixed it");
			expect(pending.status).toBe("pending_verify");
			expect(gateway.executeReadOnly).not.toHaveBeenCalled();
			expect(() => service.finalizeRetest(task.id, "", "verified_closed", "okay")).toThrow(
				"Invalid remediation explanation",
			);
			expect(f.inspection.remediationTasks.get(task.id)?.status).toBe("pending_verify");
		} finally {
			f.db.close();
		}
	});

	it("does not persist retest evidence after the caller loses authorization while the probe is pending", async () => {
		const f = fixture();
		try {
			let finishProbe: ((value: { ok: true; data: Buffer }) => void) | undefined;
			let signalProbe: (() => void) | undefined;
			const started = new Promise<void>((resolve) => {
				signalProbe = resolve;
			});
			const probe = new Promise<{ ok: true; data: Buffer }>((resolve) => {
				finishProbe = resolve;
			});
			const gateway = {
				online: () => true,
				executeReadOnly: vi.fn(() => {
					signalProbe?.();
					return probe;
				}),
			};
			const service = new RemediationService(f.inspection, f.inventory, {
				notify: async () => ({ queued: false }),
				gateway,
			});
			const task = service.createFromFinalHit(f.result);
			f.inspection.remediationTasks.update(task.id, { status: "pending_verify" });
			let revoked = false;
			const assertAuthorized = () => {
				if (revoked) throw new Error("authorization revoked");
			};
			const running = service.retest(task.id, assertAuthorized);
			await started;
			revoked = true;
			finishProbe?.({ ok: true, data: Buffer.from("version 2") });
			await expect(running).rejects.toThrow("authorization revoked");
			expect(gateway.executeReadOnly).toHaveBeenCalledTimes(1);
			expect(f.inspection.listRemediationLogs(task.id).map((row) => row.action)).not.toContain("retest_evidence");
		} finally {
			f.db.close();
		}
	});

	it("stops a caller-initiated reminder scan after permission is revoked during IM delivery", async () => {
		const f = fixture();
		try {
			let finishNotify: ((value: { queued: false }) => void) | undefined;
			let signalNotify: (() => void) | undefined;
			const started = new Promise<void>((resolve) => {
				signalNotify = resolve;
			});
			const notify = vi.fn(
				() =>
					new Promise<{ queued: false }>((resolve) => {
						finishNotify = resolve;
						signalNotify?.();
					}),
			);
			const service = new RemediationService(f.inspection, f.inventory, { notify });
			const now = Date.now();
			const task = service.createFromFinalHit(f.result, { dueAt: now + 60 * 60 * 1000 });
			let revoked = false;
			const assertAuthorized = () => {
				if (revoked) throw new Error("authorization revoked");
			};
			const running = service.scan(now, null, null, null, assertAuthorized);
			await started;
			revoked = true;
			finishNotify?.({ queued: false });
			await expect(running).rejects.toThrow("authorization revoked");
			expect(notify).toHaveBeenCalledTimes(1);
			expect(f.inspection.remediationTasks.get(task.id)?.remind_count).toBe(0);
			expect(f.inspection.listRemediationLogs(task.id).map((row) => row.action)).not.toContain("reminded");
		} finally {
			f.db.close();
		}
	});
});
