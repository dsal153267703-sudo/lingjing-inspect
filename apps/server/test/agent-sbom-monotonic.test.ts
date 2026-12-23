import { createHash, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createAgentStore } from "../src/agent-store.js";
import { DispatchService } from "../src/agents/dispatch-service.js";
import type { SemanticMatcher } from "../src/agents/sbom-matcher.js";
import { openDatabase } from "../src/db.js";
import { createAgentJobStore } from "../src/endpoint/agent-job-store.js";
import { createInspectionStore } from "../src/inspection-store.js";
import { createInventoryStore } from "../src/inventory-store.js";

type Scope = "os_pkg" | "node_npm";

function fixture(semanticMatcher?: SemanticMatcher) {
	const db = openDatabase(":memory:");
	const agents = createAgentStore(db, randomBytes(32));
	const inventory = createInventoryStore(db);
	const inspection = createInspectionStore(db);
	const jobs = createAgentJobStore(db);
	agents.createToken({ id: "tok-sbom-cas", label: "QA", plainToken: "qa-sbom" });
	agents.createAgent({
		id: "agent-sbom-cas",
		hostname: "qa",
		displayName: "QA",
		osType: "linux",
		osDistro: "QA",
		osArch: "amd64",
		agentVersion: "1",
		tokenId: "tok-sbom-cas",
		deviceSecret: randomBytes(32),
	});
	inventory.createSystem({ id: "sys-sbom-cas", code: "SBOM-CAS", name: "SBOM CAS", department: "QA" });
	inventory.createAsset({ systemId: "sys-sbom-cas", agentId: "agent-sbom-cas", hostname: "qa" });
	const now = Date.now();
	inspection.notices.create({
		id: "notice-sbom-cas",
		title: "Nginx",
		source_filename: "qa.docx",
		file_type: "docx",
		file_sha256: "0".repeat(64),
		storage_path: "qa",
		raw_text: "nginx",
		parse_status: "parsed",
		parse_error: null,
		extracted_json: JSON.stringify({ affectedProducts: [{ name: "nginx" }] }),
		created_by: "admin",
		created_at: now,
		updated_at: now,
	});
	inspection.campaigns.create({
		id: "camp-sbom-cas",
		notice_id: "notice-sbom-cas",
		title: "QA",
		risk_type: "baseline",
		scope_summary: "Nginx",
		deadline_at: now + 86_400_000,
		status: "triage",
		created_by: "admin",
		created_at: now,
		updated_at: now,
	});
	inspection.campaigns.create({
		id: "camp-sbom-new",
		notice_id: "notice-sbom-cas",
		title: "Newer QA",
		risk_type: "baseline",
		scope_summary: "Nginx",
		deadline_at: now + 86_400_000,
		status: "triage",
		created_by: "admin",
		created_at: now,
		updated_at: now,
	});
	const service = new DispatchService({
		db,
		inspection,
		inventory,
		dataDir: "unused",
		fillBaseUrl: "http://127.0.0.1",
		jobStore: jobs,
		...(semanticMatcher ? { semanticMatcher } : {}),
	});
	function enqueue(id: string, scopes: Scope[], order: number, campaignId = "camp-sbom-cas") {
		const row = jobs.enqueue({
			id,
			agentId: "agent-sbom-cas",
			jobType: "sbom_collect",
			payload: { scopes, timeoutMs: 30_000 },
			campaignId,
			systemId: "sys-sbom-cas",
			requestedBy: "admin",
		});
		db.prepare("UPDATE agent_jobs SET created_at = ? WHERE id = ?").run(order, id);
		return jobs.get(row.id) ?? row;
	}
	async function apply(
		job: ReturnType<typeof enqueue>,
		entries: Array<{ Ecosystem: string; Name: string; Version: string }>,
	) {
		const data = Buffer.from(JSON.stringify(entries.map((entry) => ({ ...entry, Architecture: "amd64" }))));
		const sha256 = createHash("sha256").update(data).digest("hex");
		await service.applyDurableJobResult(job, { ok: true, data, sha256 });
		return sha256;
	}
	function components() {
		return inventory
			.listComponents("sys-sbom-cas", { limit: 200 })
			.map((row) => `${row.source}:${row.name}:${row.version}`)
			.sort();
	}
	function impact() {
		return inspection
			.listImpactMatches("camp-sbom-cas", { limit: 200 })
			.map((row) => ({ mode: row.match_mode, components: row.matched_components, reason: row.reason }));
	}
	return { db, jobs, service, inspection, enqueue, apply, components, impact };
}

describe("durable SBOM per-source monotonic replay", () => {
	it("fully superseded old replay leaves newer inventory and impact intact", async () => {
		const f = fixture();
		try {
			const old = f.enqueue("sbom-old-full", ["os_pkg"], 100);
			const newer = f.enqueue("sbom-new-full", ["os_pkg"], 200);
			const newDigest = await f.apply(newer, [{ Ecosystem: "rpm", Name: "nginx", Version: "2" }]);
			f.jobs.markCompleted(newer.id, newDigest);
			const beforeInventory = f.components();
			const beforeImpact = f.impact();
			await f.apply(old, [{ Ecosystem: "rpm", Name: "nginx", Version: "1" }]);
			expect(f.components()).toEqual(beforeInventory);
			expect(f.impact()).toEqual(beforeImpact);
		} finally {
			f.db.close();
		}
	});

	it("defers old replay across a newer pre-upgrade half-commit until recovery proves its marker", async () => {
		const f = fixture();
		try {
			const old = f.enqueue("sbom-old-half", ["os_pkg"], 100);
			const newer = f.enqueue("sbom-new-half", ["os_pkg"], 200);
			const newDigest = await f.apply(newer, [{ Ecosystem: "rpm", Name: "nginx", Version: "2" }]);
			f.db
				.prepare("UPDATE agent_jobs SET status='completed', result_sha256=?, completed_at=? WHERE id=?")
				.run(newDigest, Date.now(), newer.id);
			const before = f.components();
			await expect(f.apply(old, [{ Ecosystem: "rpm", Name: "nginx", Version: "1" }])).rejects.toThrow(
				"Newer SBOM business commit is unproven",
			);
			expect(f.components()).toEqual(before);
			f.db.prepare("UPDATE agent_jobs SET business_committed_at=? WHERE id=?").run(Date.now(), newer.id);
			await f.apply(old, [{ Ecosystem: "rpm", Name: "nginx", Version: "1" }]);
			expect(f.components()).toEqual(before);
		} finally {
			f.db.close();
		}
	});

	it("a newer completed job remains authoritative after its campaign cascades into a tombstone", async () => {
		const f = fixture();
		try {
			const old = f.enqueue("sbom-old-cascade", ["os_pkg"], 100);
			const newer = f.enqueue("sbom-new-cascade", ["os_pkg"], 200, "camp-sbom-new");
			const digest = await f.apply(newer, [{ Ecosystem: "rpm", Name: "nginx", Version: "2" }]);
			f.jobs.markCompleted(newer.id, digest);
			expect(f.inspection.campaigns.delete("camp-sbom-new")).toBe(true);
			const tombstone = f.db
				.prepare(
					"SELECT payload_json AS payloadJson, payload_sha256 AS payloadSha256 FROM agent_job_tombstones WHERE id=?",
				)
				.get(newer.id) as { payloadJson: string; payloadSha256: string } | undefined;
			expect(tombstone?.payloadSha256).toBe(
				createHash("sha256")
					.update(tombstone?.payloadJson ?? "")
					.digest("hex"),
			);
			await f.apply(old, [{ Ecosystem: "rpm", Name: "nginx", Version: "1" }]);
			expect(f.components()).toEqual(["agent_rpm:nginx:2"]);
			expect(() => f.db.prepare("UPDATE agent_job_tombstones SET payload_json='{}' WHERE id=?").run(newer.id)).toThrow(
				"Agent quarantine evidence is immutable",
			);
			expect(f.components()).toEqual(["agent_rpm:nginx:2"]);
		} finally {
			f.db.close();
		}
	});

	it("defers old replay when a newer tombstone preserves a corrupted pre-deletion payload", async () => {
		const f = fixture();
		try {
			const old = f.enqueue("sbom-old-tomb-hash", ["os_pkg"], 100);
			const newer = f.enqueue("sbom-new-tomb-hash", ["os_pkg"], 200, "camp-sbom-new");
			const digest = await f.apply(newer, [{ Ecosystem: "rpm", Name: "nginx", Version: "2" }]);
			f.jobs.markCompleted(newer.id, digest);
			f.db.prepare("UPDATE agent_jobs SET payload_json='{}' WHERE id=?").run(newer.id);
			expect(f.inspection.campaigns.delete("camp-sbom-new")).toBe(true);
			await expect(f.apply(old, [{ Ecosystem: "rpm", Name: "nginx", Version: "1" }])).rejects.toThrow(
				"payload integrity is unproven",
			);
			expect(f.components()).toEqual(["agent_rpm:nginx:2"]);
		} finally {
			f.db.close();
		}
	});

	it("unproven newer tombstone blocks old replay rather than rolling back inventory", async () => {
		const f = fixture();
		try {
			const old = f.enqueue("sbom-old-unproven-tomb", ["os_pkg"], 100);
			const newer = f.enqueue("sbom-new-unproven-tomb", ["os_pkg"], 200, "camp-sbom-new");
			await f.apply(newer, [{ Ecosystem: "rpm", Name: "nginx", Version: "2" }]);
			expect(f.inspection.campaigns.delete("camp-sbom-new")).toBe(true);
			await expect(f.apply(old, [{ Ecosystem: "rpm", Name: "nginx", Version: "1" }])).rejects.toThrow(
				"business commit is unproven",
			);
			expect(f.components()).toEqual(["agent_rpm:nginx:2"]);
		} finally {
			f.db.close();
		}
	});

	it("partial overlap retains old unique scope but never rolls back newer covered scope", async () => {
		const f = fixture();
		try {
			const old = f.enqueue("sbom-old-partial", ["os_pkg", "node_npm"], 100);
			const newer = f.enqueue("sbom-new-partial", ["os_pkg"], 200);
			const newDigest = await f.apply(newer, [{ Ecosystem: "rpm", Name: "nginx", Version: "2" }]);
			f.jobs.markCompleted(newer.id, newDigest);
			await f.apply(old, [
				{ Ecosystem: "rpm", Name: "nginx", Version: "1" },
				{ Ecosystem: "npm", Name: "react", Version: "19" },
			]);
			expect(f.components()).toEqual(["agent_npm:react:19", "agent_rpm:nginx:2"]);
			const matched = JSON.parse(f.impact()[0]?.components ?? "[]") as Array<{ name: string; version: string }>;
			expect(matched).toEqual(expect.arrayContaining([expect.objectContaining({ name: "nginx", version: "2" })]));
			expect(matched.some((row) => row.name === "nginx" && row.version === "1")).toBe(false);
		} finally {
			f.db.close();
		}
	});

	it("disjoint scopes merge rather than dropping either scan", async () => {
		const f = fixture();
		try {
			const old = f.enqueue("sbom-old-disjoint", ["os_pkg"], 100);
			const newer = f.enqueue("sbom-new-disjoint", ["node_npm"], 200);
			const newDigest = await f.apply(newer, [{ Ecosystem: "npm", Name: "react", Version: "19" }]);
			f.jobs.markCompleted(newer.id, newDigest);
			await f.apply(old, [{ Ecosystem: "rpm", Name: "nginx", Version: "1" }]);
			expect(f.components()).toEqual(["agent_npm:react:19", "agent_rpm:nginx:1"]);
		} finally {
			f.db.close();
		}
	});

	it("injected inventory failure rolls back partial merge and permits identical retry", async () => {
		const f = fixture();
		try {
			const old = f.enqueue("sbom-old-fault", ["os_pkg", "node_npm"], 100);
			const newer = f.enqueue("sbom-new-fault", ["os_pkg"], 200);
			const newDigest = await f.apply(newer, [{ Ecosystem: "rpm", Name: "nginx", Version: "2" }]);
			f.jobs.markCompleted(newer.id, newDigest);
			f.db.exec(
				"CREATE TRIGGER qa_fail_npm BEFORE INSERT ON sbom_components WHEN NEW.source='agent_npm' BEGIN SELECT RAISE(ABORT, 'injected SBOM disk failure'); END",
			);
			await expect(
				f.apply(old, [
					{ Ecosystem: "rpm", Name: "nginx", Version: "1" },
					{ Ecosystem: "npm", Name: "react", Version: "19" },
				]),
			).rejects.toThrow("injected SBOM disk failure");
			expect(f.components()).toEqual(["agent_rpm:nginx:2"]);
			f.db.exec("DROP TRIGGER qa_fail_npm");
			await f.apply(old, [
				{ Ecosystem: "rpm", Name: "nginx", Version: "1" },
				{ Ecosystem: "npm", Name: "react", Version: "19" },
			]);
			expect(f.components()).toEqual(["agent_npm:react:19", "agent_rpm:nginx:2"]);
		} finally {
			f.db.close();
		}
	});

	it("recovers a crash window after inventory commit but before impact match without duplicating components", async () => {
		const f = fixture();
		try {
			const job = f.enqueue("sbom-match-half", ["os_pkg"], 100);
			const payload = [{ Ecosystem: "rpm", Name: "nginx", Version: "2" }];
			f.db.exec(
				"CREATE TRIGGER qa_fail_match BEFORE INSERT ON impact_matches BEGIN SELECT RAISE(ABORT, 'injected match commit failure'); END",
			);
			await expect(f.apply(job, payload)).rejects.toThrow("injected match commit failure");
			expect(f.components()).toEqual(["agent_rpm:nginx:2"]);
			expect(f.impact()).toHaveLength(0);
			expect(f.jobs.get(job.id)?.business_committed_at).toBe(0);
			f.db.exec("DROP TRIGGER qa_fail_match");
			const digest = await f.apply(job, payload);
			f.jobs.markCompleted(job.id, digest);
			expect(f.components()).toEqual(["agent_rpm:nginx:2"]);
			expect(f.impact()).toHaveLength(1);
			expect(f.jobs.get(job.id)?.business_committed_at).toBeGreaterThan(0);
		} finally {
			f.db.close();
		}
	});

	it("does not write a delayed semantic match or ACK-ready marker after requester scope is revoked", async () => {
		let releaseModel: (() => void) | undefined;
		let modelStarted: (() => void) | undefined;
		const modelWait = new Promise<void>((resolve) => {
			releaseModel = resolve;
		});
		const started = new Promise<void>((resolve) => {
			modelStarted = resolve;
		});
		const f = fixture(async () => {
			modelStarted?.();
			await modelWait;
			return [{ systemId: "sys-sbom-cas", confidence: 0.7, reason: "delayed QA model decision" }];
		});
		try {
			const job = f.enqueue("sbom-delayed-revoke", ["os_pkg"], 100);
			const data = Buffer.from(
				JSON.stringify([{ Ecosystem: "rpm", Name: "unrelated", Version: "1", Architecture: "amd64" }]),
			);
			let authorized = true;
			let inventoryCommitted = false;
			const result = f.service.applyDurableJobResult(
				job,
				{ ok: true, data, sha256: createHash("sha256").update(data).digest("hex") },
				{
					assertAuthorized: () => {
						if (!authorized) throw new Error("Agent job authorization changed before business commit");
					},
					onInventoryCommitted: () => {
						inventoryCommitted = true;
					},
				},
			);
			await started;
			expect(inventoryCommitted).toBe(true);
			expect(f.components()).toEqual(["agent_rpm:unrelated:1"]);
			authorized = false;
			releaseModel?.();
			await expect(result).rejects.toThrow("authorization changed");
			expect(f.impact()).toEqual([]);
			expect(f.jobs.get(job.id)?.business_committed_at).toBe(0);
		} finally {
			releaseModel?.();
			f.db.close();
		}
	});
});
