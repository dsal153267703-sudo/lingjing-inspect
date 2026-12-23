import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createAgentStore } from "../src/agent-store.js";
import type { ServerConfig } from "../src/config.js";
import { openDatabase } from "../src/db.js";
import { AGENT_STALE_MS, DEFAULT_REQUEST_MS, DEFAULT_SBOM_REQUEST_MS } from "../src/endpoint/agent-gateway.js";
import { createAgentJobStore } from "../src/endpoint/agent-job-store.js";
import {
	AgentAuditService,
	type AuditGateway,
	type GuardHttpEventType,
	parseGuardBatch,
} from "../src/endpoint/audit-service.js";
import { AgentExitAuth } from "../src/endpoint/exit-auth.js";
import { createManagerServer } from "../src/server.js";

const testRoot = resolve("apps/server/test");
const created: string[] = [];
type GuardDetail = Record<string, string | number | boolean | null>;
function signedGuardEvent(
	secret: Buffer,
	agentId: string,
	eventId: string,
	occurredAt: number,
	detail: GuardDetail,
	walSequence = 1,
	walPrevious = "",
	eventType: GuardHttpEventType = "guard_detected_kill",
) {
	// Go's signedFields struct uses this property order; encoding/json sorts map keys and HTML-escapes punctuation.
	const canonicalDetail = Object.fromEntries(
		Object.entries(detail).sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0)),
	);
	const payload = JSON.stringify({
		seq: walSequence,
		prev: walPrevious,
		agentId,
		eventId,
		eventType,
		occurredAt,
		detail: canonicalDetail,
	}).replace(/[<>&\u2028\u2029]/g, (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`);
	const signature = createHmac("sha256", secret).update("SENTINEL-AUDIT-v1\n").update(payload).digest("hex");
	return {
		agentId,
		eventId,
		eventType,
		occurredAt,
		detail,
		walSequence,
		walPrevious,
		signature,
	};
}
function testDir(): string {
	const dir = mkdtempSync(join(testRoot, ".audit-service-test-"));
	created.push(dir);
	return dir;
}
afterEach(() => {
	for (const dir of created.splice(0)) {
		if (!dir.startsWith(`${testRoot}${sep}`)) throw new Error("Test cleanup escaped workspace");
		rmSync(dir, { recursive: true, force: true });
	}
});

function fixture(databasePath = ":memory:") {
	const db = openDatabase(databasePath);
	const masterKey = randomBytes(32);
	const store = createAgentStore(db, masterKey);
	const rawToken = "fixture-agent-token-1234567890123456789012";
	const token = store.createToken({ id: "token-a", label: "fixture", plainToken: rawToken });
	const deviceSecret = randomBytes(32);
	store.createAgent({
		id: "agent-a",
		hostname: "host-a",
		displayName: "host-a",
		osType: "linux",
		osDistro: "Kylin V10",
		osArch: "amd64",
		agentVersion: "1.0.0",
		tokenId: token.id,
		deviceSecret,
	});
	const jobs = createAgentJobStore(db);
	const collectMock: AuditGateway["collectSbom"] = async (agentId, scopes, timeoutMs, context) => {
		if (!context) throw new Error("manual durable context missing");
		const data = Buffer.from("sbom");
		const job = jobs.enqueue({
			id: context.reqId,
			agentId,
			jobType: "sbom_collect",
			payload: { scopes, timeoutMs: timeoutMs ?? DEFAULT_SBOM_REQUEST_MS },
			requestedBy: context.requestedBy,
			manualRequest: context.manualRequest,
		});
		const sha256 = createHash("sha256").update(data).digest("hex");
		jobs.captureManualOutput({ job, result: { ok: true, data, sha256 } });
		jobs.markCompleted(context.reqId, sha256);
		return { ok: true, data };
	};
	const probeMock: AuditGateway["executeReadOnly"] = async (agentId, probeKey, params, timeoutMs, context) => {
		if (!context) throw new Error("manual durable context missing");
		const data = Buffer.from("probe");
		const job = jobs.enqueue({
			id: context.reqId,
			agentId,
			jobType: "readonly_probe",
			payload: { probeKey, params, timeoutMs: timeoutMs ?? DEFAULT_REQUEST_MS },
			requestedBy: context.requestedBy,
			manualRequest: context.manualRequest,
		});
		const sha256 = createHash("sha256").update(data).digest("hex");
		jobs.captureManualOutput({ job, result: { ok: true, data, sha256 } });
		jobs.markCompleted(context.reqId, sha256);
		return { ok: true, data };
	};
	const gateway: AuditGateway = {
		collectSbom: vi.fn(collectMock),
		executeReadOnly: vi.fn(probeMock),
		sendExitGrant: vi.fn(() => true),
		disconnectToken: vi.fn(),
		acceptSignedGuardWalCursor: vi.fn(() => false),
		revokeConfirmedExitWindow: vi.fn(),
	};
	const onAlert = vi.fn(async () => undefined);
	const directory = testDir();
	const downloadsDir = join(directory, "downloads");
	mkdirSync(downloadsDir);
	const service = new AgentAuditService(db, store, {
		gateway,
		exitAuth: new AgentExitAuth(store),
		downloadsDir,
		onAlert,
	});
	return { db, store, jobs, masterKey, rawToken, token, deviceSecret, gateway, onAlert, service, downloadsDir };
}

describe("guard audit service", () => {
	it("reuses one manual requestId for an identical retry but refuses changed scope, owner and invalid UUID", async () => {
		const f = fixture();
		try {
			const requestId = randomUUID();
			const first = await f.service.collectSbom("agent-a", ["os_pkg"], "operator-a", 12_000, requestId);
			const second = await f.service.collectSbom("agent-a", ["os_pkg"], "operator-a", 12_000, requestId);
			expect(first.reqId).toBe(requestId);
			expect(second).toMatchObject({ reqId: requestId, status: "completed", ok: true });
			expect(f.gateway.collectSbom).toHaveBeenCalledTimes(1);
			expect(() => f.service.collectSbom("agent-a", ["ports_procs"], "operator-a", 12_000, requestId)).toThrow(
				"different scan parameters",
			);
			expect(() => f.service.collectSbom("agent-a", ["os_pkg"], "operator-b", 12_000, requestId)).toThrow(
				"conflicts with an existing Agent job",
			);
			expect(() => f.service.collectSbom("agent-a", ["os_pkg"], "operator-a", 12_000, "not-uuid")).toThrow(
				"Invalid SBOM request",
			);
			expect(f.gateway.collectSbom).toHaveBeenCalledTimes(1);
		} finally {
			f.db.close();
		}
	});
	it("does not dispatch a second probe when an in-flight requestId is retried with reordered params", async () => {
		const f = fixture();
		try {
			vi.mocked(f.gateway.executeReadOnly).mockImplementationOnce((agentId, probeKey, params, timeoutMs, context) => {
				if (!context) throw new Error("manual durable context missing");
				f.jobs.enqueue({
					id: context.reqId,
					agentId,
					jobType: "readonly_probe",
					payload: { probeKey, params, timeoutMs },
					requestedBy: context.requestedBy,
					manualRequest: context.manualRequest,
				});
				return new Promise(() => {
					/* In-flight scan intentionally unresolved */
				});
			});
			const requestId = randomUUID();
			const first = await f.service.executeReadonly(
				"agent-a",
				"software_inventory_search",
				{ keyword: "nginx", limit: 10 },
				"operator-a",
				15_000,
				requestId,
			);
			const retried = await f.service.executeReadonly(
				"agent-a",
				"software_inventory_search",
				{ limit: 10, keyword: "nginx" },
				"operator-a",
				15_000,
				requestId,
			);
			expect(first).toMatchObject({ reqId: requestId, status: "queued", queued: true });
			expect(retried).toMatchObject({ reqId: requestId, status: "queued", queued: true });
			expect(f.gateway.executeReadOnly).toHaveBeenCalledTimes(1);
			expect(() =>
				f.service.executeReadonly(
					"agent-a",
					"software_inventory_search",
					{ keyword: "nginx", limit: 11 },
					"operator-a",
					15_000,
					requestId,
				),
			).toThrow("different scan parameters");
			expect(f.gateway.executeReadOnly).toHaveBeenCalledTimes(1);
		} finally {
			f.db.close();
		}
	});

	it("returns a pollable receipt before an online scan finishes and audits later promise rejection", async () => {
		const f = fixture();
		try {
			vi.mocked(f.gateway.executeReadOnly).mockImplementationOnce((agentId, probeKey, params, timeoutMs, context) => {
				if (!context) throw new Error("manual durable context missing");
				f.jobs.enqueue({
					id: context.reqId,
					agentId,
					jobType: "readonly_probe",
					payload: { probeKey, params, timeoutMs: timeoutMs ?? DEFAULT_REQUEST_MS },
					requestedBy: context.requestedBy,
					manualRequest: context.manualRequest,
				});
				return new Promise(() => {
					/* Agent remains online but has not finished */
				});
			});
			const pendingReceipt = await f.service.executeReadonly(
				"agent-a",
				"port_listen_check",
				{ port: 8080 },
				"operator-a",
			);
			expect(pendingReceipt).toMatchObject({ status: "queued", queued: true, ok: false });
			expect(f.jobs.get(pendingReceipt.reqId)?.manual_request).toBe(1);
			vi.mocked(f.gateway.collectSbom).mockImplementationOnce((agentId, scopes, timeoutMs, context) => {
				if (!context) throw new Error("manual durable context missing");
				f.jobs.enqueue({
					id: context.reqId,
					agentId,
					jobType: "sbom_collect",
					payload: { scopes, timeoutMs: timeoutMs ?? DEFAULT_SBOM_REQUEST_MS },
					requestedBy: context.requestedBy,
					manualRequest: context.manualRequest,
				});
				return Promise.reject(new Error("injected dispatch promise failure"));
			});
			const rejectedReceipt = await f.service.collectSbom("agent-a", ["os_pkg"], "operator-a");
			expect(rejectedReceipt).toMatchObject({ status: "queued", queued: true, ok: false });
			await vi.waitFor(() => {
				expect(
					f.store
						.listAudit("agent-a")
						.some(
							(event) =>
								event.eventType === "agent_manual_job_async_error" && event.detailJson.includes(rejectedReceipt.reqId),
						),
				).toBe(true);
			});
		} finally {
			f.db.close();
		}
	});

	it("returns a durable reqId for an offline manual scan and retains it after DB restart", async () => {
		const databasePath = join(testDir(), "manual-jobs.db");
		const f = fixture(databasePath);
		let reqId = "";
		try {
			vi.mocked(f.gateway.collectSbom).mockImplementationOnce(async (agentId, scopes, timeoutMs, context) => {
				if (!context) throw new Error("manual durable context missing");
				f.jobs.enqueue({
					id: context.reqId,
					agentId,
					jobType: "sbom_collect",
					payload: { scopes, timeoutMs: timeoutMs ?? DEFAULT_SBOM_REQUEST_MS },
					requestedBy: context.requestedBy,
					manualRequest: context.manualRequest,
				});
				return { ok: false, error: "Agent is offline (job queued for automatic reconnect sync)" };
			});
			const receipt = await f.service.collectSbom("agent-a", ["os_pkg"], "operator-a");
			reqId = receipt.reqId;
			expect(receipt).toMatchObject({
				status: "queued",
				queued: true,
				ok: false,
			});
			expect(receipt).not.toHaveProperty("error");
			expect(receipt).not.toHaveProperty("data");
			expect(f.jobs.get(reqId)).toMatchObject({ requested_by: "operator-a", manual_request: 1 });
		} finally {
			f.db.close();
		}
		const reopened = openDatabase(databasePath);
		try {
			expect(createAgentJobStore(reopened).get(reqId)).toMatchObject({
				id: reqId,
				agent_id: "agent-a",
				status: "queued",
				requested_by: "operator-a",
				manual_request: 1,
			});
		} finally {
			reopened.close();
		}
	});

	it("rejects repeated invalid Guard bearers without altering audit or the valid Guard identity", () => {
		const { db, store, rawToken, service } = fixture();
		const guardSecret = randomBytes(32);
		try {
			expect(service.authenticateGuardBearer("agent-a", rawToken)).toBe(false);
			expect(store.initializeGuardSecret("agent-a", guardSecret)).toBe(true);
			const valid = createHmac("sha256", guardSecret).update("GUARD_HTTP_BEARER_V2").digest("hex");
			const before = db.prepare("SELECT guard_secret_enc FROM check_agents WHERE id=?").get("agent-a") as {
				guard_secret_enc: string;
			};
			for (let index = 0; index < 80; index++) {
				expect(service.authenticateGuardBearer("agent-a", randomBytes(32).toString("hex"))).toBe(false);
			}
			expect(service.authenticateGuardBearer("agent-a", valid)).toBe(true);
			expect(service.authenticateGuardBearer("missing", valid)).toBe(false);
			expect(db.prepare("SELECT guard_secret_enc FROM check_agents WHERE id=?").get("agent-a")).toEqual(before);
			expect((db.prepare("SELECT count(*) AS total FROM agent_audit_events").get() as { total: number }).total).toBe(0);
		} finally {
			guardSecret.fill(0);
			db.close();
		}
	});
	it("parses the exact legacy Go Guard fixture but never treats its Agent-owned signature as v2 proof", async () => {
		const raw: unknown = JSON.parse(readFileSync(join(testRoot, "fixtures", "guard-http-batch-go.json"), "utf8"));
		const batch = parseGuardBatch(raw);
		expect(batch?.events).toHaveLength(2);
		if (!batch) throw new Error("Go Guard fixture did not parse");
		const { db, store, rawToken, service } = fixture();
		const fixedSecret = Buffer.alloc(32, 0x78);
		const clock = vi.spyOn(Date, "now").mockReturnValue((batch.events.at(-1)?.occurredAt ?? 0) + 100);
		try {
			expect(store.replaceDeviceSecret("agent-a", fixedSecret)).toBe(true);
			await expect(service.reportGuardBatch(rawToken, raw)).rejects.toThrow("Guard v2 identity required");
			expect(store.getAudit(batch.events[0]?.eventId ?? "")).toBeNull();
			expect(store.getAudit(batch.events[1]?.eventId ?? "")).toBeNull();
			expect(store.getWalCursor("agent-a")).toEqual({ sequence: 0, signature: "" });
			expect(store.getGuardWalCursor("agent-a")).toEqual({ sequence: 0, signature: "" });
		} finally {
			clock.mockRestore();
			fixedSecret.fill(0);
			db.close();
		}
	});
	it("pages and streams only authorized agents' immutable audits without accumulating unrelated rows", async () => {
		const { db, store, token, service } = fixture();
		try {
			store.createAgent({
				id: "agent-b",
				hostname: "host-b",
				displayName: "host-b",
				osType: "linux",
				osDistro: "Linux",
				osArch: "amd64",
				agentVersion: "1",
				tokenId: token.id,
				deviceSecret: randomBytes(32),
			});
			for (let index = 1; index <= 4; index++) {
				const agentId = index === 2 ? "agent-b" : "agent-a";
				store.appendAudit({
					id: `audit-${index}`,
					agentId,
					hostname: agentId,
					eventType: "guard_detected_kill",
					severity: "critical",
					detailJson: JSON.stringify({ index }),
					occurredAt: 1_000 + index,
				});
			}
			expect(service.listAuditsVisible(["agent-a"], undefined, { limit: 2, offset: 0 }).map((row) => row.id)).toEqual([
				"audit-4",
				"audit-3",
			]);
			expect(service.listAuditsVisible(["agent-a"], undefined, { limit: 2, offset: 2 }).map((row) => row.id)).toEqual([
				"audit-1",
			]);
			expect(service.listAuditsVisible(["agent-a"], "agent-b")).toEqual([]);
			expect(service.listAuditsVisible([])).toEqual([]);
			let exported = "";
			for await (const chunk of service.exportAuditsVisible(["agent-a"])) exported += String(chunk);
			const rows = exported
				.trim()
				.split("\n")
				.map((line) => JSON.parse(line) as { id: string; agentId: string });
			expect(rows.map((row) => row.id)).toEqual(["audit-4", "audit-3", "audit-1"]);
			expect(rows.every((row) => row.agentId === "agent-a")).toBe(true);
			let checkedRows = 0;
			let stoppedExport = "";
			for await (const chunk of service.exportAuditsVisible(["agent-a"], undefined, () => ++checkedRows === 1)) {
				stoppedExport += String(chunk);
			}
			expect(checkedRows).toBe(2);
			expect(
				stoppedExport
					.trim()
					.split("\n")
					.map((line) => (JSON.parse(line) as { id: string }).id),
			).toEqual(["audit-4"]);
		} finally {
			db.close();
		}
	});
	it("migrates old Agent-owned Guard rows only into the isolated legacy byte budget", () => {
		const path = join(testDir(), "legacy-guard.db");
		const key = randomBytes(32);
		const first = openDatabase(path);
		const firstStore = createAgentStore(first, key);
		const token = firstStore.createToken({ label: "legacy", plainToken: "legacy-token" });
		firstStore.createAgent({
			id: "legacy-agent",
			hostname: "legacy",
			displayName: "legacy",
			osType: "linux",
			osDistro: "Linux",
			osArch: "amd64",
			agentVersion: "1",
			tokenId: token.id,
			deviceSecret: randomBytes(32),
		});
		const detailJson = JSON.stringify({
			reportSource: "guard_http",
			walSequence: 1,
			walSignature: "a".repeat(64),
			note: "测试",
		});
		firstStore.appendAudit({
			agentId: "legacy-agent",
			hostname: "legacy",
			eventType: "guard_detected_kill",
			severity: "critical",
			occurredAt: 1,
			detailJson,
		});
		first.exec("ALTER TABLE check_agents DROP COLUMN guard_wal_bytes");
		first.close();
		const reopened = openDatabase(path);
		try {
			const store = createAgentStore(reopened, key);
			expect(store.getWalUsage("legacy-agent")).toBe(0);
			const migrated = reopened
				.prepare("SELECT legacy_guard_wal_bytes,guard_wal_bytes,guard_quota_v2_migrated FROM check_agents WHERE id=?")
				.get("legacy-agent") as {
				legacy_guard_wal_bytes: number;
				guard_wal_bytes: number;
				guard_quota_v2_migrated: number;
			};
			expect(migrated).toEqual({
				legacy_guard_wal_bytes: Buffer.byteLength(detailJson),
				guard_wal_bytes: 0,
				guard_quota_v2_migrated: 1,
			});
			expect(store.listAudit("legacy-agent")).toHaveLength(1);
		} finally {
			reopened.close();
			key.fill(0);
		}
	});
	it("bounds legacy Agent-owned Guard evidence without spending the real Guard WAL budget", async () => {
		const { db, store, rawToken, deviceSecret, service } = fixture();
		try {
			const event = signedGuardEvent(deviceSecret, "agent-a", "guard-over-budget", Date.now(), { signal: "SIGKILL" });
			db.prepare("UPDATE check_agents SET legacy_guard_wal_bytes=? WHERE id=?").run(1024 * 1024 - 4, "agent-a");
			await expect(service.reportAbnormalExit(rawToken, event)).rejects.toThrow("legacy Guard audit quota exceeded");
			expect(store.getAudit(event.eventId)).toBeNull();
			expect(store.getWalCursor("agent-a")).toEqual({ sequence: 0, signature: "" });
			expect(store.getWalUsage("agent-a")).toBe(0);
			expect(store.getGuardWalCursor("agent-a")).toEqual({ sequence: 0, signature: "" });
		} finally {
			db.close();
		}
	});
	it("rejects a newly reported guard WAL event when its HMAC, predecessor or detail is altered", async () => {
		const { db, store, rawToken, deviceSecret, gateway, service } = fixture();
		try {
			const event = signedGuardEvent(deviceSecret, "agent-a", "guard-forgery", 1_700_000_000_002, {
				signal: "SIGKILL",
				exitCode: 137,
			});
			await expect(service.reportAbnormalExit(rawToken, { ...event, signature: "0".repeat(64) })).rejects.toThrow(
				"Invalid guard signature",
			);
			await expect(
				service.reportAbnormalExit(rawToken, { ...event, walPrevious: "1".repeat(64), walSequence: 2 }),
			).rejects.toThrow("Invalid guard signature");
			await expect(
				service.reportAbnormalExit(rawToken, { ...event, detail: { signal: "SIGTERM", exitCode: 0 } }),
			).rejects.toThrow("Invalid guard signature");
			expect(store.getAudit("guard-forgery")).toBeNull();
			expect((await service.reportAbnormalExit(rawToken, event))?.id).toBe("guard-forgery");
			expect(store.getAudit(event.eventId)).toMatchObject({ eventType: "legacy_guard_claim", severity: "info" });
			expect(store.getWalCursor("agent-a")).toEqual({ sequence: 0, signature: "" });
			expect(store.getGuardWalCursor("agent-a")).toEqual({ sequence: 0, signature: "" });
			expect(gateway.acceptSignedGuardWalCursor).not.toHaveBeenCalled();
		} finally {
			db.close();
		}
	});

	it("rejects every legacy host shutdown variant regardless of token, signature, source or sequence", async () => {
		const { db, store, rawToken, deviceSecret, service, gateway } = fixture();
		try {
			const valid = signedGuardEvent(
				deviceSecret,
				"agent-a",
				"shutdown-valid",
				Date.now(),
				{ source: "guard", signalOrAction: "systemd shutdown" },
				1,
				"",
				"host_shutdown",
			);
			await expect(service.reportAbnormalExit("wrong-token", valid)).rejects.toThrow("Guard v2 identity required");
			await expect(service.reportAbnormalExit(rawToken, { ...valid, signature: "0".repeat(64) })).rejects.toThrow(
				"Guard v2 identity required",
			);
			await expect(
				service.reportAbnormalExit(
					rawToken,
					signedGuardEvent(
						deviceSecret,
						"agent-a",
						"shutdown-source",
						Date.now(),
						{ source: "agent", signalOrAction: "systemd shutdown" },
						1,
						"",
						"host_shutdown",
					),
				),
			).rejects.toThrow("Guard v2 identity required");
			await expect(
				service.reportAbnormalExit(
					rawToken,
					signedGuardEvent(
						deviceSecret,
						"agent-a",
						"shutdown-stale",
						Date.now() - 6 * 60_000,
						{ source: "guard" },
						1,
						"",
						"host_shutdown",
					),
				),
			).rejects.toThrow("Guard v2 identity required");
			await expect(
				service.reportAbnormalExit(
					rawToken,
					signedGuardEvent(
						deviceSecret,
						"agent-a",
						"shutdown-skip",
						Date.now(),
						{ source: "guard" },
						2,
						"a".repeat(64),
						"host_shutdown",
					),
				),
			).rejects.toThrow("Guard v2 identity required");
			expect(store.getWalCursor("agent-a")).toEqual({ sequence: 0, signature: "" });
			expect(store.getWalUsage("agent-a")).toBe(0);
			expect(gateway.acceptSignedGuardWalCursor).not.toHaveBeenCalled();
			await expect(service.reportAbnormalExit(rawToken, valid)).rejects.toThrow("Guard v2 identity required");
			expect(store.getWalCursor("agent-a")).toEqual({ sequence: 0, signature: "" });
			expect(gateway.acceptSignedGuardWalCursor).not.toHaveBeenCalled();
			await expect(
				service.reportAbnormalExit(
					rawToken,
					signedGuardEvent(
						deviceSecret,
						"agent-a",
						"shutdown-wrong-predecessor",
						Date.now(),
						{ source: "guard" },
						2,
						"b".repeat(64),
						"host_shutdown",
					),
				),
			).rejects.toThrow("Guard v2 identity required");
			await expect(service.reportAbnormalExit(rawToken, valid)).rejects.toThrow("Guard v2 identity required");
			expect(gateway.acceptSignedGuardWalCursor).not.toHaveBeenCalled();
			expect(store.getAudit(valid.eventId)).toBeNull();
		} finally {
			db.close();
		}
	});

	it("rolls back a signed host shutdown audit and cursor when the durable quota is exhausted", async () => {
		const { db, store, service, gateway } = fixture();
		const guardSecret = randomBytes(32);
		try {
			expect(store.initializeGuardSecret("agent-a", guardSecret)).toBe(true);
			const event = signedGuardEvent(
				guardSecret,
				"agent-a",
				"shutdown-over-budget",
				Date.now(),
				{ source: "guard", bootId: "boot-a" },
				1,
				"",
				"host_shutdown",
			);
			store.updateAgent("agent-a", { lastBootId: "boot-a" });
			const v2Event = { ...event, guardKeyVersion: 2 as const };
			const guardBearer = createHmac("sha256", guardSecret).update("GUARD_HTTP_BEARER_V2").digest("hex");
			db.prepare("UPDATE check_agents SET guard_wal_bytes=? WHERE id=?").run(256 * 1024 * 1024 - 1, "agent-a");
			await expect(service.reportAbnormalExit(guardBearer, v2Event)).rejects.toThrow("quota exceeded");
			expect(store.getAudit(event.eventId)).toBeNull();
			expect(store.getGuardWalCursor("agent-a")).toEqual({ sequence: 0, signature: "" });
			expect(store.getWalCursor("agent-a")).toEqual({ sequence: 0, signature: "" });
			expect(gateway.acceptSignedGuardWalCursor).not.toHaveBeenCalled();
		} finally {
			guardSecret.fill(0);
			db.close();
		}
	});

	it("accepts bounded signed WAL batches with harmless overlap but never re-grants on replay", async () => {
		const { db, store, deviceSecret, service, gateway } = fixture();
		const guardSecret = randomBytes(32);
		const guardBearer = createHmac("sha256", guardSecret).update("GUARD_HTTP_BEARER_V2").digest("hex");
		const v2 = (...args: Parameters<typeof signedGuardEvent>) => ({
			...signedGuardEvent(...args),
			guardKeyVersion: 2 as const,
		});
		try {
			expect(store.initializeGuardSecret("agent-a", guardSecret)).toBe(true);
			store.updateAgent("agent-a", { lastBootId: "boot-a" });
			const guardSessionNonce = store.rotateGuardSessionNonce("agent-a");
			const first = v2(
				guardSecret,
				"agent-a",
				"batch-agent-stop",
				Date.now(),
				{ source: "agent", action: "SIGTERM" },
				1,
				"",
				"abnormal_exit_attempt",
			);
			const tail = v2(
				guardSecret,
				"agent-a",
				"batch-guard-shutdown",
				Date.now(),
				{ source: "guard", action: "systemd shutdown", bootId: "boot-a", guardSessionNonce },
				2,
				first.signature,
				"host_shutdown",
			);
			const prefix = { agentId: "agent-a", events: [first] };
			const full = { agentId: "agent-a", events: [first, tail] };
			expect(await service.reportGuardBatch(guardBearer, prefix)).toMatchObject({
				acceptedEvents: 1,
				cursor: { sequence: 1, signature: first.signature },
				graceGranted: false,
			});
			expect(gateway.acceptSignedGuardWalCursor).toHaveBeenLastCalledWith(
				"agent-a",
				"token-a",
				{ sequence: 0, signature: "" },
				{ sequence: 1, signature: first.signature },
				false,
			);
			const usageAfterPrefix = store.getWalUsage("agent-a");
			expect(await service.reportGuardBatch(guardBearer, prefix)).toMatchObject({
				acceptedEvents: 0,
				graceGranted: false,
			});
			expect(store.getWalUsage("agent-a")).toBe(usageAfterPrefix);
			expect(gateway.acceptSignedGuardWalCursor).toHaveBeenCalledTimes(1);
			expect(await service.reportGuardBatch(guardBearer, full)).toMatchObject({
				acceptedEvents: 1,
				cursor: { sequence: 2, signature: tail.signature },
				graceGranted: false,
			});
			expect(gateway.acceptSignedGuardWalCursor).toHaveBeenLastCalledWith(
				"agent-a",
				"token-a",
				{ sequence: 1, signature: first.signature },
				{ sequence: 2, signature: tail.signature },
				true,
			);
			const usageAfterTail = store.getWalUsage("agent-a");
			expect(usageAfterTail).toBeGreaterThan(usageAfterPrefix ?? 0);
			expect(await service.reportGuardBatch(guardBearer, full)).toMatchObject({
				acceptedEvents: 0,
				graceGranted: false,
			});
			expect(store.getWalUsage("agent-a")).toBe(usageAfterTail);
			expect(gateway.acceptSignedGuardWalCursor).toHaveBeenCalledTimes(2);
			const conflicting = v2(
				guardSecret,
				"agent-a",
				"batch-conflict",
				Date.now(),
				{ source: "guard" },
				2,
				first.signature,
				"host_shutdown",
			);
			await expect(
				service.reportGuardBatch(guardBearer, { agentId: "agent-a", events: [first, conflicting] }),
			).rejects.toThrow("Conflicting immutable Guard v2 WAL prefix");
			const gap = v2(
				guardSecret,
				"agent-a",
				"batch-gap",
				Date.now(),
				{ source: "guard" },
				4,
				"b".repeat(64),
				"host_shutdown",
			);
			await expect(service.reportGuardBatch(guardBearer, { agentId: "agent-a", events: [gap] })).rejects.toThrow(
				"durable cursor",
			);
			expect(store.getGuardWalCursor("agent-a")).toEqual({ sequence: 2, signature: tail.signature });
			expect(store.getWalCursor("agent-a")).toEqual({ sequence: 0, signature: "" });
		} finally {
			guardSecret.fill(0);
			deviceSecret.fill(0);
			db.close();
		}
	});

	it("rejects forged, duplicate-ID, oversized, and unauthenticated batches before any grace or write", async () => {
		const { db, store, service, gateway } = fixture();
		const guardSecret = randomBytes(32);
		const guardBearer = createHmac("sha256", guardSecret).update("GUARD_HTTP_BEARER_V2").digest("hex");
		try {
			expect(store.initializeGuardSecret("agent-a", guardSecret)).toBe(true);
			const first = {
				...signedGuardEvent(
					guardSecret,
					"agent-a",
					"batch-negative-one",
					Date.now(),
					{ source: "agent" },
					1,
					"",
					"abnormal_exit_attempt",
				),
				guardKeyVersion: 2 as const,
			};
			const second = {
				...signedGuardEvent(
					guardSecret,
					"agent-a",
					"batch-negative-two",
					Date.now(),
					{ source: "guard" },
					2,
					first.signature,
					"host_shutdown",
				),
				guardKeyVersion: 2 as const,
			};
			await expect(
				service.reportGuardBatch("wrong-token", { agentId: "agent-a", events: [first, second] }),
			).rejects.toThrow("Invalid Guard credential");
			await expect(
				service.reportGuardBatch(guardBearer, {
					agentId: "agent-a",
					events: [first, { ...second, signature: "0".repeat(64) }],
				}),
			).rejects.toThrow("Invalid Guard v2 signature");
			await expect(
				service.reportGuardBatch(guardBearer, {
					agentId: "agent-a",
					events: [first, { ...second, eventId: first.eventId }],
				}),
			).rejects.toThrow("duplicate");
			const oversizedDetail = {
				source: "agent",
				paddingA: "x".repeat(2_048),
				paddingB: "x".repeat(2_048),
				paddingC: "x".repeat(2_048),
			};
			const oversized = Array.from({ length: 128 }, (_, index) => ({
				...first,
				eventId: `batch-oversized-${index}`,
				walSequence: index + 1,
				detail: oversizedDetail,
			}));
			await expect(service.reportGuardBatch(guardBearer, { agentId: "agent-a", events: oversized })).rejects.toThrow(
				"Invalid guard WAL batch",
			);
			expect(store.getWalCursor("agent-a")).toEqual({ sequence: 0, signature: "" });
			expect(store.getGuardWalCursor("agent-a")).toEqual({ sequence: 0, signature: "" });
			expect(store.listAudit("agent-a")).toHaveLength(0);
			expect(gateway.acceptSignedGuardWalCursor).not.toHaveBeenCalled();
		} finally {
			guardSecret.fill(0);
			db.close();
		}
	});

	it("rolls back the entire bounded batch when a later event exhausts the WAL quota", async () => {
		const { db, store, service, gateway } = fixture();
		const guardSecret = randomBytes(32);
		const guardBearer = createHmac("sha256", guardSecret).update("GUARD_HTTP_BEARER_V2").digest("hex");
		try {
			expect(store.initializeGuardSecret("agent-a", guardSecret)).toBe(true);
			const first = {
				...signedGuardEvent(
					guardSecret,
					"agent-a",
					"batch-quota-one",
					Date.now(),
					{ source: "agent" },
					1,
					"",
					"abnormal_exit_attempt",
				),
				guardKeyVersion: 2 as const,
			};
			const tail = {
				...signedGuardEvent(
					guardSecret,
					"agent-a",
					"batch-quota-two",
					Date.now(),
					{ source: "guard" },
					2,
					first.signature,
					"host_shutdown",
				),
				guardKeyVersion: 2 as const,
			};
			const firstBytes = Buffer.byteLength(
				JSON.stringify({
					...first.detail,
					guardWalSequence: first.walSequence,
					guardWalPrevious: first.walPrevious,
					guardWalSignature: first.signature,
					guardKeyVersion: 2,
					reportSource: "guard_http_v2",
				}),
			);
			db.prepare("UPDATE check_agents SET guard_wal_bytes=? WHERE id=?").run(
				256 * 1024 * 1024 - firstBytes - 1,
				"agent-a",
			);
			await expect(
				service.reportGuardBatch(guardBearer, { agentId: "agent-a", events: [first, tail] }),
			).rejects.toThrow("quota exceeded");
			expect(store.getAudit(first.eventId)).toBeNull();
			expect(store.getAudit(tail.eventId)).toBeNull();
			expect(store.getWalCursor("agent-a")).toEqual({ sequence: 0, signature: "" });
			expect(store.getGuardWalCursor("agent-a")).toEqual({ sequence: 0, signature: "" });
			expect(gateway.acceptSignedGuardWalCursor).not.toHaveBeenCalled();
		} finally {
			guardSecret.fill(0);
			db.close();
		}
	});

	it("keeps the durable audit when optional IM alert delivery fails", async () => {
		const { db, store, onAlert, service } = fixture();
		const guardSecret = randomBytes(32);
		try {
			expect(store.initializeGuardSecret("agent-a", guardSecret)).toBe(true);
			onAlert.mockRejectedValueOnce(new Error("IM unavailable"));
			const stored = await service.reportAbnormalExit(
				createHmac("sha256", guardSecret).update("GUARD_HTTP_BEARER_V2").digest("hex"),
				{
					...signedGuardEvent(guardSecret, "agent-a", "guard-im-down", 1_700_000_000_001, { signal: "SIGKILL" }),
					guardKeyVersion: 2,
				},
			);
			expect(stored?.id).toBe("guard-im-down");
			expect(store.getAudit("guard-im-down")?.severity).toBe("critical");
			expect(onAlert).toHaveBeenCalledTimes(1);
		} finally {
			guardSecret.fill(0);
			db.close();
		}
	});

	it("binds a real Guard v2 event to its independent bearer and appends immutable critical audit once", async () => {
		const { db, store, onAlert, service } = fixture();
		const guardSecret = randomBytes(32);
		const guardBearer = createHmac("sha256", guardSecret).update("GUARD_HTTP_BEARER_V2").digest("hex");
		try {
			expect(store.initializeGuardSecret("agent-a", guardSecret)).toBe(true);
			store.updateAgent("agent-a", {
				lastBootId: "boot-agent-a",
				online: true,
				protectionState: "protected",
			});
			const guardSessionNonce = store.rotateGuardSessionNonce("agent-a");
			const event = {
				...signedGuardEvent(guardSecret, "agent-a", "guard-1", Date.now(), {
					bootId: "boot-agent-a",
					guardSessionNonce,
					source: "guard",
					signal: "SIGKILL",
					exitCode: 137,
				}),
				guardKeyVersion: 2 as const,
			};
			await expect(service.reportAbnormalExit("wrong-token", event)).rejects.toThrow("Invalid Guard credential");
			await expect(
				service.reportAbnormalExit(guardBearer, { ...event, detail: { password: "secret" } }),
			).rejects.toThrow("Invalid guard event");
			const stored = await service.reportAbnormalExit(guardBearer, event);
			expect(stored).toMatchObject({
				id: "guard-1",
				agentId: "agent-a",
				eventType: "guard_detected_kill",
				severity: "critical",
			});
			expect(store.getAgent("agent-a")).toMatchObject({
				protectionState: "abnormal_offline",
				online: false,
				stale: true,
			});
			expect(onAlert).toHaveBeenCalledTimes(1);
			expect(await service.reportAbnormalExit(guardBearer, event)).toBeNull();
			expect(onAlert).toHaveBeenCalledTimes(1);
			await expect(service.reportAbnormalExit(guardBearer, { ...event, signature: "b".repeat(64) })).rejects.toThrow();
			await expect(
				service.reportAbnormalExit(guardBearer, {
					...signedGuardEvent(guardSecret, "agent-a", "guard-1", event.occurredAt, { signal: "SIGTERM", exitCode: 0 }),
					guardKeyVersion: 2,
				}),
			).rejects.toThrow("Conflicting immutable Guard v2 WAL prefix");
			await expect(
				service.reportAbnormalExit(guardBearer, { ...event, walPrevious: "0".repeat(64) }),
			).rejects.toThrow();
			await expect(service.reportAbnormalExit(guardBearer, { ...event, walSequence: 2 })).rejects.toThrow();
			expect(() => db.exec("UPDATE agent_audit_events SET severity='info' WHERE id='guard-1'")).toThrow("append-only");
			expect(() => db.exec("DELETE FROM agent_audit_events WHERE id='guard-1'")).toThrow("append-only");
			expect(service.listAudits("agent-a")).toHaveLength(1);
		} finally {
			guardSecret.fill(0);
			db.close();
		}
	});

	it("issues and revokes bearer tokens, dispatches only bounded read-only requests", async () => {
		const { db, store, service, gateway } = fixture();
		try {
			const issued = service.issueToken("additional token");
			expect(issued.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
			expect(JSON.stringify(issued.tokenView)).not.toContain(issued.token);
			expect(store.authenticateToken(issued.token)?.id).toBe(issued.tokenView.id);
			expect(service.listTokens()).toHaveLength(2);
			expect(service.revokeToken(issued.tokenView.id)).toBe(true);
			expect(store.authenticateToken(issued.token)).toBeNull();
			expect(gateway.disconnectToken).toHaveBeenCalledWith(issued.tokenView.id);
			const sbomReceipt = await service.collectSbom("agent-a", ["os_pkg", "ports_procs"], "admin");
			expect(sbomReceipt).toMatchObject({
				ok: true,
				status: "completed",
				queued: false,
				resultBytes: 4,
			});
			expect(sbomReceipt).not.toHaveProperty("data");
			expect(await service.executeReadonly("agent-a", "port_listen_check", { port: 8080 }, "admin")).toMatchObject({
				ok: true,
				status: "completed",
				queued: false,
				resultBytes: 5,
			});
			expect(() => service.collectSbom("agent-a", ["os_pkg", "os_pkg"], "admin")).toThrow("Invalid SBOM request");
			expect(() => service.executeReadonly("agent-a", "config_grep", { password: "x" }, "admin")).toThrow(
				"Invalid readonly probe",
			);
		} finally {
			db.close();
		}
	});

	it("streams NDJSON audits and only whitelisted regular platform archives", async () => {
		const { db, store, service, downloadsDir } = fixture();
		try {
			store.appendAudit({
				agentId: "agent-a",
				hostname: "host-a",
				eventType: "tamper_detected",
				severity: "critical",
				detailJson: "{}",
				occurredAt: 100,
			});
			store.appendAudit({
				agentId: "agent-a",
				hostname: "host-a",
				eventType: "exit_code_wrong",
				severity: "high",
				detailJson: "{}",
				occurredAt: 200,
			});
			const lines: string[] = [];
			for await (const chunk of service.exportAudits("agent-a")) lines.push(Buffer.from(chunk).toString());
			const parsed = lines
				.join("")
				.trim()
				.split("\n")
				.map((line) => JSON.parse(line) as { eventType: string });
			expect(parsed.map((row) => row.eventType)).toEqual(["exit_code_wrong", "tamper_detected"]);
			writeFileSync(join(downloadsDir, "linux-amd64.zip"), Buffer.from("PK-safe-fixture"));
			const download = service.getDownload("linux-amd64");
			expect(download.filename).toBe("linux-amd64.zip");
			const chunks: Buffer[] = [];
			for await (const chunk of download.stream) chunks.push(Buffer.from(chunk));
			expect(Buffer.concat(chunks).toString()).toBe("PK-safe-fixture");
			expect(() => service.getDownload("../../etc/passwd")).toThrow("Unsupported agent platform");
		} finally {
			db.close();
		}
	});
});

describe("manager HTTP route integration", () => {
	it("accepts a continuous Guard-origin shutdown over the cookie-free bearer route as info", async () => {
		const dataDir = testDir();
		const config: ServerConfig = {
			port: 0,
			gatewayPort: null,
			host: "127.0.0.1",
			offline: true,
			tls: false,
			gateToken: "fixturegate123",
			check: false,
			dataDir,
			webuiDist: join(dataDir, "webui"),
			downloadsDir: join(dataDir, "downloads"),
		};
		const manager = createManagerServer(config);
		const token = "guard-shutdown-bearer-token-1234567890";
		const secret = randomBytes(32);
		const guardSecret = randomBytes(32);
		const guardBearer = createHmac("sha256", guardSecret).update("GUARD_HTTP_BEARER_V2").digest("hex");
		try {
			const ports = await manager.listen();
			const tokenRow = manager.store.createToken({ label: "fixture", plainToken: token });
			manager.store.createAgent({
				id: "shutdown-http-agent",
				hostname: "shutdown-host",
				displayName: "shutdown-host",
				osType: "linux",
				osDistro: "Kylin V10",
				osArch: "amd64",
				agentVersion: "1",
				tokenId: tokenRow.id,
				deviceSecret: secret,
				guardSecret,
				lastBootId: "boot-http",
			});
			const event = {
				...signedGuardEvent(
					guardSecret,
					"shutdown-http-agent",
					"shutdown-http-1",
					Date.now(),
					{ source: "guard", signalOrAction: "systemd shutdown", bootId: "boot-http" },
					1,
					"",
					"host_shutdown",
				),
				guardKeyVersion: 2 as const,
			};
			const response = await fetch(`http://127.0.0.1:${ports.port}/api/agents/v1/abnormal-exit`, {
				method: "POST",
				headers: { Authorization: `Bearer ${guardBearer}`, "Content-Type": "application/json" },
				body: JSON.stringify(event),
			});
			expect(response.status).toBe(202);
			expect(manager.store.getAudit(event.eventId)).toMatchObject({ eventType: "host_shutdown", severity: "info" });
			expect(manager.store.getGuardWalCursor("shutdown-http-agent")).toEqual({
				sequence: 1,
				signature: event.signature,
			});
			const middle = {
				...signedGuardEvent(
					guardSecret,
					"shutdown-http-agent",
					"shutdown-http-2",
					Date.now(),
					{ source: "agent", action: "shutdown" },
					2,
					event.signature,
					"abnormal_exit_attempt",
				),
				guardKeyVersion: 2 as const,
			};
			const tail = {
				...signedGuardEvent(
					guardSecret,
					"shutdown-http-agent",
					"shutdown-http-3",
					Date.now(),
					{ source: "guard", action: "systemd shutdown", bootId: "boot-http" },
					3,
					middle.signature,
					"host_shutdown",
				),
				guardKeyVersion: 2 as const,
			};
			const batched = await fetch(`http://127.0.0.1:${ports.port}/api/agents/v1/abnormal-exit`, {
				method: "POST",
				headers: { Authorization: `Bearer ${guardBearer}`, "Content-Type": "application/json" },
				body: JSON.stringify({ agentId: "shutdown-http-agent", events: [event, middle, tail] }),
			});
			expect(batched.status).toBe(202);
			expect(await batched.json()).toMatchObject({ ok: true, eventId: tail.eventId, acceptedEvents: 2 });
			expect(manager.store.getGuardWalCursor("shutdown-http-agent")).toEqual({
				sequence: 3,
				signature: tail.signature,
			});
			expect(manager.store.getWalCursor("shutdown-http-agent")).toEqual({ sequence: 0, signature: "" });
		} finally {
			await manager.close();
			secret.fill(0);
			guardSecret.fill(0);
		}
	});
	it("persists the per-agent high-severity IM budget across manager restart", async () => {
		const dataDir = testDir();
		const config: ServerConfig = {
			port: 0,
			gatewayPort: null,
			host: "127.0.0.1",
			offline: true,
			tls: false,
			gateToken: null,
			check: false,
			dataDir,
			webuiDist: join(dataDir, "webui"),
			downloadsDir: join(dataDir, "downloads"),
		};
		const notifications: string[] = [];
		const token = "durable-live-notification-token-1234567890";
		const secret = randomBytes(32);
		const guardSecret = randomBytes(32);
		const guardBearer = createHmac("sha256", guardSecret).update("GUARD_HTTP_BEARER_V2").digest("hex");
		let manager = createManagerServer(config, {
			notify: (event) => {
				notifications.push(event.id);
			},
		});
		try {
			await manager.listen();
			const tokenRow = manager.store.createToken({ label: "fixture", plainToken: token });
			manager.store.createAgent({
				id: "agent-live-budget",
				hostname: "host-budget",
				displayName: "host-budget",
				osType: "linux",
				osDistro: "Kylin V10",
				osArch: "amd64",
				agentVersion: "1",
				tokenId: tokenRow.id,
				deviceSecret: secret,
				guardSecret,
			});
			let previous = "";
			for (let index = 1; index <= 21; index++) {
				if (index === 21) {
					await manager.close();
					manager = createManagerServer(config, {
						notify: (event) => {
							notifications.push(event.id);
						},
					});
					await manager.listen();
				}
				const event = signedGuardEvent(
					guardSecret,
					"agent-live-budget",
					`live-${index}`,
					Date.now(),
					{ signalOrAction: "kill" },
					index,
					previous,
					"abnormal_exit_attempt",
				);
				await manager.audit.reportAbnormalExit(guardBearer, { ...event, guardKeyVersion: 2 });
				previous = event.signature;
			}
			expect(manager.store.listAudit("agent-live-budget", { limit: 50 })).toHaveLength(21);
			expect(notifications).toHaveLength(20);
			expect(notifications).toContain("live-1");
			expect(notifications).not.toContain("live-21");
		} finally {
			await manager.close();
			secret.fill(0);
			guardSecret.fill(0);
		}
	}, 20_000);
	it("does not suppress manager or Guard critical alerts after 20 independently signed high alerts", async () => {
		const dataDir = testDir();
		const config: ServerConfig = {
			port: 0,
			gatewayPort: null,
			host: "127.0.0.1",
			offline: true,
			tls: false,
			gateToken: null,
			check: false,
			dataDir,
			webuiDist: join(dataDir, "webui"),
			downloadsDir: join(dataDir, "downloads"),
		};
		const notifications: string[] = [];
		const token = "manager-disconnect-budget-token-1234567890";
		const secret = randomBytes(32);
		const guardSecret = randomBytes(32);
		const guardBearer = createHmac("sha256", guardSecret).update("GUARD_HTTP_BEARER_V2").digest("hex");
		const manager = createManagerServer(config, {
			notify: (event) => {
				notifications.push(event.id);
			},
		});
		try {
			await manager.listen();
			const tokenRow = manager.store.createToken({ label: "fixture", plainToken: token });
			manager.store.createAgent({
				id: "agent-manager-alert",
				hostname: "host-manager-alert",
				displayName: "host-manager-alert",
				osType: "linux",
				osDistro: "Kylin V10",
				osArch: "amd64",
				agentVersion: "1",
				tokenId: tokenRow.id,
				deviceSecret: secret,
				guardSecret,
			});
			manager.store.updateAgent("agent-manager-alert", {
				lastHeartbeatAt: Date.now() - 1_000,
				online: false,
				protectionState: "protected",
			});
			let previous = "";
			for (let index = 1; index <= 20; index++) {
				const event = signedGuardEvent(
					guardSecret,
					"agent-manager-alert",
					`agent-reported-${index}`,
					Date.now(),
					{ signalOrAction: "SIGTERM" },
					index,
					previous,
					"abnormal_exit_attempt",
				);
				await manager.audit.reportAbnormalExit(guardBearer, { ...event, guardKeyVersion: 2 });
				previous = event.signature;
			}
			expect(notifications).toHaveLength(20);
			await manager.gateway.sweepStale(Date.now() + AGENT_STALE_MS + 1_000);
			await vi.waitFor(() => expect(notifications).toHaveLength(21));
			const latest = manager.store.listAudit("agent-manager-alert", { limit: 1 })[0];
			expect(latest?.eventType).toBe("abnormal_offline");
			expect(latest && notifications.includes(latest.id)).toBeTruthy();
			for (const index of [21, 22]) {
				const event = signedGuardEvent(
					guardSecret,
					"agent-manager-alert",
					`agent-critical-${index}`,
					Date.now(),
					{ signalOrAction: "SIGKILL" },
					index,
					previous,
				);
				await manager.audit.reportAbnormalExit(guardBearer, { ...event, guardKeyVersion: 2 });
				previous = event.signature;
			}
			expect(notifications).toContain("agent-critical-21");
			expect(notifications).toContain("agent-critical-22");
			expect(notifications).toHaveLength(23);
		} finally {
			await manager.close();
			secret.fill(0);
			guardSecret.fill(0);
		}
	});
	it("keeps admin routes behind gate/session while guard bearer ingress remains cookie-free", async () => {
		const dataDir = testDir();
		const config: ServerConfig = {
			port: 0,
			gatewayPort: null,
			host: "127.0.0.1",
			offline: true,
			tls: false,
			gateToken: "fixturegate123",
			check: false,
			dataDir,
			webuiDist: join(dataDir, "webui"),
			downloadsDir: join(dataDir, "downloads"),
		};
		const notify = vi.fn(async () => undefined);
		const manager = createManagerServer(config, { notify });
		try {
			const ports = await manager.listen();
			const base = `http://127.0.0.1:${ports.port}`;
			const hidden = await fetch(`${base}/api/agents`);
			expect(hidden.status).toBe(404);
			const entry = await fetch(`${base}/fixturegate123`, { redirect: "manual" });
			expect(entry.status).toBe(302);
			const gate = entry.headers.get("set-cookie")?.split(";")[0];
			expect(gate).toBeTruthy();
			const setup = await fetch(`${base}/api/auth/setup`, {
				method: "POST",
				headers: { Cookie: gate ?? "", "Content-Type": "application/json" },
				body: JSON.stringify({ username: "admin", password: "strong-password-123" }),
			});
			expect(setup.status).toBe(201);
			const session = setup.headers.get("set-cookie")?.split(";")[0];
			const cookies = `${gate}; ${session}`;
			expect((await fetch(`${base}/api/agents`, { headers: { Cookie: gate ?? "" } })).status).toBe(401);
			const enroll = await fetch(`${base}/api/agents/enroll`, {
				method: "POST",
				headers: { Cookie: cookies, "Content-Type": "application/json" },
				body: JSON.stringify({
					agentId: "agent-http",
					hostname: "host-http",
					osType: "linux",
					osDistro: "Kylin V10",
					osArch: "amd64",
					agentVersion: "1.0.0",
					label: "enrollment",
				}),
			});
			expect(enroll.status).toBe(201);
			const provision = (await enroll.json()) as {
				token: string;
				deviceSecret: string;
				guardSecret: string;
				agent: { id: string };
			};
			expect(Buffer.from(provision.deviceSecret, "base64")).toHaveLength(32);
			expect(Buffer.from(provision.guardSecret, "base64")).toHaveLength(32);
			expect(provision.agent.id).toBe("agent-http");
			const list = await fetch(`${base}/api/agents`, { headers: { Cookie: cookies } });
			expect(list.status).toBe(200);
			const listBody = JSON.stringify(await list.json());
			expect(listBody).not.toContain(provision.deviceSecret);
			expect(listBody).not.toContain(provision.guardSecret);
			const guardSecret = Buffer.from(provision.guardSecret, "base64");
			const guardBearer = createHmac("sha256", guardSecret).update("GUARD_HTTP_BEARER_V2").digest("hex");
			const event = {
				...signedGuardEvent(guardSecret, "agent-http", "http-kill-1", Date.now(), { signal: "SIGKILL", exitCode: 137 }),
				guardKeyVersion: 2 as const,
			};
			const guard = await fetch(`${base}/api/agents/v1/abnormal-exit`, {
				method: "POST",
				headers: {
					Authorization: `Bearer ${guardBearer}`,
					"Content-Type": "application/json",
				},
				body: JSON.stringify(event),
			});
			expect(guard.status).toBe(202);
			expect(notify).toHaveBeenCalledTimes(1);
			const audits = await fetch(`${base}/api/agents/audits?agentId=agent-http`, { headers: { Cookie: cookies } });
			expect(audits.status).toBe(200);
			expect(JSON.stringify(await audits.json())).toContain("guard_detected_kill");
			const withoutToken = await fetch(`${base}/api/agents/v1/abnormal-exit`, {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify(event),
			});
			expect(withoutToken.status).toBe(401);
			const invalidToken = await fetch(`${base}/api/agents/v1/abnormal-exit`, {
				method: "POST",
				headers: { Authorization: `Bearer ${"x".repeat(43)}`, "Content-Type": "application/json" },
				body: JSON.stringify(event),
			});
			expect(invalidToken.status).toBe(401);
			const malformed = await fetch(`${base}/api/agents/v1/abnormal-exit`, {
				method: "POST",
				headers: { Authorization: `Bearer ${guardBearer}`, "Content-Type": "application/json" },
				body: JSON.stringify({ ...event, detail: { deviceSecret: "must-not-log" } }),
			});
			expect(malformed.status).toBe(400);

			// While agent is still abnormally offline, ack-abnormal must refuse with 409.
			const ackWhileOffline = await fetch(`${base}/api/agents/agent-http/ack-abnormal`, {
				method: "POST",
				headers: { Cookie: cookies, Origin: base, "Content-Type": "application/json" },
				body: "{}",
			});
			expect(ackWhileOffline.status).toBe(409);

			// Once auto-restarted and reconnected (simulated via store online/protected), abnormalMarked MUST persist until acknowledged.
			const detailAfterKill = await fetch(`${base}/api/agents/agent-http`, { headers: { Cookie: cookies } });
			const detailJson = (await detailAfterKill.json()) as {
				agent: { abnormalMarked: boolean; abnormalCount: number };
			};
			expect(detailJson.agent.abnormalMarked).toBe(true);
			expect(detailJson.agent.abnormalCount).toBeGreaterThanOrEqual(1);
		} finally {
			await manager.close();
		}
	});

	it("preserves abnormalMarked after auto-restart reconnection and clears only after explicit admin acknowledgment", async () => {
		const { db, store, service } = fixture();
		const guardSecret = randomBytes(32);
		const guardBearer = createHmac("sha256", guardSecret).update("GUARD_HTTP_BEARER_V2").digest("hex");
		try {
			expect(store.initializeGuardSecret("agent-a", guardSecret)).toBe(true);
			store.updateAgent("agent-a", {
				lastBootId: "boot-agent-a",
				online: true,
				protectionState: "protected",
			});
			const guardSessionNonce = store.rotateGuardSessionNonce("agent-a");
			const now = Date.now();
			const killEvent = {
				...signedGuardEvent(guardSecret, "agent-a", "kill-auto-restart-1", now, {
					bootId: "boot-agent-a",
					guardSessionNonce,
					killerApp: "任务管理器 (Taskmgr.exe)",
					signalOrAction: "exit_code_1",
					source: "guard",
				}),
				guardKeyVersion: 2 as const,
			};
			await service.reportAbnormalExit(guardBearer, killEvent);
			expect(service.getAgentDetail("agent-a").agent).toMatchObject({
				online: false,
				protectionState: "abnormal_offline",
				abnormalMarked: true,
				abnormalRecovered: false,
			});
			// Cannot acknowledge while still offline
			expect(() => service.acknowledgeAbnormal("agent-a")).toThrow("仍处于未授权离线状态");

			// Simulate sentinel-guard automatically restarting sentinel-agent on the host and reconnecting online
			store.updateAgent("agent-a", { online: true, stale: false, protectionState: "protected" });
			const recovered = service.getAgentDetail("agent-a").agent;
			expect(recovered.online).toBe(true);
			expect(recovered.protectionState).toBe("protected");
			expect(recovered.abnormalMarked).toBe(true);
			expect(recovered.abnormalRecovered).toBe(true);
			expect(recovered.killerApp).toBe("任务管理器 (Taskmgr.exe)");
			expect(recovered.offlineReason).toContain("已在主机自动重启恢复");

			// Admin explicitly acknowledges the abnormal incident -> mark clears, audit stays immutable
			const acked = service.acknowledgeAbnormal("agent-a");
			expect(acked.abnormalMarked).toBe(false);
			expect(acked.abnormalRecovered).toBe(false);
			expect(acked.offlineReason).toBe("运行正常");
			expect(service.listAudits("agent-a")).toHaveLength(1);
		} finally {
			guardSecret.fill(0);
			db.close();
		}
	});
});
