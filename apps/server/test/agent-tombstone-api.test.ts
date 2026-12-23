import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { createAgentStore } from "../src/agent-store.js";
import type { AuthPrincipal } from "../src/auth.js";
import { BusinessHttpError, createBusinessApi } from "../src/business-api.js";
import { openDatabase } from "../src/db.js";
import { AgentGateway } from "../src/endpoint/agent-gateway.js";
import { createAgentJobStore } from "../src/endpoint/agent-job-store.js";
import { createInventoryStore } from "../src/inventory-store.js";

describe("administrator-only Agent quarantine evidence", () => {
	it("denies a fully permissioned ordinary account and audits admin detail/export", async () => {
		const dir = mkdtempSync(join(dirname(fileURLToPath(import.meta.url)), ".tombstone-api-"));
		const db = openDatabase(":memory:");
		const store = createAgentStore(db, randomBytes(32));
		const jobs = createAgentJobStore(db);
		store.createToken({ id: "token-api", label: "QA", plainToken: "qa-token" });
		store.createAgent({
			id: "agent-api",
			hostname: "qa-host",
			displayName: "qa-host",
			osType: "linux",
			osDistro: "QA",
			osArch: "amd64",
			agentVersion: "1.2",
			tokenId: "token-api",
			lastHeartbeatAt: 0,
			deviceSecret: randomBytes(32),
		});
		createInventoryStore(db).createSystem({ id: "sys-api", code: "SYS-API", name: "QA" });
		const job = jobs.enqueue({
			id: "req-quarantine-api",
			agentId: "agent-api",
			jobType: "readonly_probe",
			payload: { probeKey: "service_version", params: { service: "nginx" } },
			systemId: "sys-api",
		});
		db.prepare("DELETE FROM business_systems WHERE id=?").run("sys-api");
		const data = Buffer.from('{"sensitive":"original Agent evidence"}');
		const sha256 = createHash("sha256").update(data).digest("hex");
		jobs.captureTombstoneResult({ id: job.id, agentId: "agent-api", result: { ok: true, data, sha256 } });
		const allPermissions: AuthPrincipal["permissions"] = [
			"agents:read",
			"agents:manage",
			"exit_audit:read",
			"exit_audit:approve",
			"inventory:read",
			"inventory:write",
			"campaigns:manage",
			"reports:read",
		];
		const principal: AuthPrincipal = {
			id: "ordinary",
			username: "ordinary",
			displayName: "Ordinary",
			role: "user",
			permissions: allPermissions,
			assignedSystemIds: [],
			assignedComponentIds: [],
			componentScopedSystemIds: [],
			isPrimaryAdmin: false,
		};
		const gateway = new AgentGateway({ store, jobStore: jobs });
		const api = createBusinessApi({
			db,
			dataDir: dir,
			fillBaseUrl: () => "http://127.0.0.1",
			gateway,
			agentStore: store,
			jobStore: jobs,
			refreshPrincipal: () => principal,
		});
		const server = createServer((request, response) => {
			const url = new URL(request.url ?? "/", "http://127.0.0.1");
			void api
				.handleAdmin(request, response, url.pathname, url, principal)
				.then((handled) => {
					if (!handled) {
						response.writeHead(404);
						response.end();
					}
				})
				.catch((error: unknown) => {
					const status = error instanceof BusinessHttpError ? error.status : 500;
					response.writeHead(status, { "content-type": "application/json" });
					response.end(JSON.stringify({ error: error instanceof Error ? error.message : "error" }));
				});
		});
		try {
			await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
			const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
			const paths = [
				"/api/agent-job-quarantine",
				`/api/agent-job-quarantine/${job.id}`,
				`/api/agent-job-quarantine/${job.id}/evidence`,
			];
			for (const path of paths) expect((await fetch(base + path)).status).toBe(403);
			principal.role = "admin";
			const list = await fetch(base + paths[0]);
			expect(list.status).toBe(200);
			const listing = (await list.json()) as { jobs: Array<Record<string, unknown>> };
			expect(listing.jobs).toHaveLength(1);
			expect(listing.jobs[0]).toMatchObject({ id: job.id, result_sha256: sha256 });
			expect(Object.hasOwn(listing.jobs[0] ?? {}, "result_blob")).toBe(false);
			expect(Object.hasOwn(listing.jobs[0] ?? {}, "payload_json")).toBe(false);
			const detail = await fetch(base + paths[1]);
			expect(detail.status).toBe(200);
			const detailJson = (await detail.json()) as { job: Record<string, unknown> };
			expect(Object.hasOwn(detailJson.job, "result_blob")).toBe(false);
			const exportResponse = await fetch(base + paths[2]);
			expect(exportResponse.status).toBe(200);
			expect(Buffer.from(await exportResponse.arrayBuffer())).toEqual(data);
			const audits = store.listAudit("agent-api", { limit: 20 });
			expect(audits.some((row) => row.eventType === "agent_job_quarantine_detail_viewed")).toBe(true);
			expect(
				audits.some(
					(row) => row.eventType === "agent_job_quarantine_evidence_exported" && row.detailJson.includes(sha256),
				),
			).toBe(true);
			const inventory = createInventoryStore(db);
			inventory.createSystem({ id: "sys-manual-api", code: "SYS-MANUAL", name: "Manual QA" });
			inventory.createAsset({ systemId: "sys-manual-api", agentId: "agent-api", hostname: "qa-host" });
			const manual = jobs.enqueue({
				id: "req-manual-api",
				agentId: "agent-api",
				jobType: "sbom_collect",
				payload: { scopes: ["os_pkg"] },
				requestedBy: "ordinary",
				manualRequest: true,
			});
			const manualBytes = Buffer.from('{"components":[{"name":"safe-fixture"}]}');
			const manualSha = createHash("sha256").update(manualBytes).digest("hex");
			expect(
				jobs.captureManualOutput({ job: manual, result: { ok: true, data: manualBytes, sha256: manualSha } }),
			).toBe("accepted");
			principal.role = "user";
			principal.assignedSystemIds = ["sys-manual-api"];
			const manualBase = `${base}/api/agents/agent-api/jobs/${manual.id}`;
			const ownerDetail = await fetch(manualBase);
			expect(ownerDetail.status).toBe(200);
			const ownerList = await fetch(`${base}/api/agent-jobs?agentId=agent-api`);
			expect(ownerList.status).toBe(200);
			expect(
				((await ownerList.json()) as { jobs: Array<{ id: string }> }).jobs.some((row) => row.id === manual.id),
			).toBe(true);
			const ownerJson = (await ownerDetail.json()) as { job: Record<string, unknown>; output: Record<string, unknown> };
			expect(ownerJson.job).toMatchObject({ manualRequest: true, id: manual.id });
			expect(ownerJson.output).toMatchObject({ result_sha256: manualSha, result_bytes: manualBytes.length });
			expect(Object.hasOwn(ownerJson.output, "result_blob")).toBe(false);
			const ownerExport = await fetch(`${manualBase}/evidence`);
			expect(ownerExport.status).toBe(200);
			expect(Buffer.from(await ownerExport.arrayBuffer())).toEqual(manualBytes);
			principal.username = "other";
			const otherList = await fetch(`${base}/api/agent-jobs?agentId=agent-api`);
			expect(otherList.status).toBe(200);
			expect(
				((await otherList.json()) as { jobs: Array<{ id: string }> }).jobs.some((row) => row.id === manual.id),
			).toBe(false);
			expect((await fetch(manualBase)).status).toBe(403);
			expect((await fetch(`${manualBase}/evidence`)).status).toBe(403);
			principal.username = "ordinary";
			principal.assignedSystemIds = [];
			expect((await fetch(manualBase)).status).toBe(403);
			principal.assignedSystemIds = ["sys-manual-api"];
			principal.permissions = [];
			expect((await fetch(manualBase)).status).toBe(403);
			principal.role = "admin";
			db.prepare("DELETE FROM check_agents WHERE id=?").run("agent-api");
			expect(jobs.get(manual.id)).toBeUndefined();
			const orphanedOutput = await fetch(`${manualBase}/evidence`);
			expect(orphanedOutput.status).toBe(200);
			expect(Buffer.from(await orphanedOutput.arrayBuffer())).toEqual(manualBytes);
		} finally {
			await new Promise<void>((resolve) => server.close(() => resolve()));
			api.close();
			gateway.dispose();
			db.close();
			rmSync(dir, { recursive: true, force: true });
		}
	});
});
