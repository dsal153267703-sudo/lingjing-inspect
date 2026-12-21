import { createHmac } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { request as httpsRequest, type IncomingHttpHeaders } from "node:https";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import ExcelJS from "exceljs";
import { afterEach, describe, expect, it } from "vitest";
import { parseServerConfig } from "../src/config.js";
import { openDatabase } from "../src/db.js";
import { createInventoryStore } from "../src/inventory-store.js";
import { createManagerServer, type ManagerInstance } from "../src/server.js";

const repoRoot = resolve(fileURLToPath(new URL("../../../", import.meta.url)));

interface HttpReply {
	status: number;
	headers: IncomingHttpHeaders;
	body: unknown;
	raw: Buffer;
}

interface Fixture {
	dir: string;
	manager: ManagerInstance;
	origin: string;
}

const fixtures: Fixture[] = [];

function removeFixtureDir(dir: string): void {
	if (!existsSync(dir)) return;
	const actual = realpathSync(dir);
	const relativePath = relative(realpathSync(repoRoot), actual);
	if (!relativePath || relativePath === ".." || relativePath.startsWith(`..${sep}`) || isAbsolute(relativePath)) {
		throw new Error("Refusing to remove external test directory");
	}
	rmSync(actual, { recursive: true, force: true });
}

async function startManagerOnDir(dir: string): Promise<Fixture> {
	const config = parseServerConfig(["--no-gate"], { SENTINEL_DATA_DIR: dir });
	config.gateToken = null;
	config.port = 0;
	config.host = "127.0.0.1";
	config.webuiDist = join(dir, "webui");
	mkdirSync(config.webuiDist, { recursive: true });
	writeFileSync(join(config.webuiDist, "index.html"), "<!doctype html><title>Test</title>");
	const manager = createManagerServer(config);
	const { port } = await manager.listen();
	const fixture: Fixture = { dir, manager, origin: `https://127.0.0.1:${port}` };
	fixtures.push(fixture);
	return fixture;
}

function cookiePair(headers: IncomingHttpHeaders): string {
	const setCookie = headers["set-cookie"];
	if (!setCookie) return "";
	const list = Array.isArray(setCookie) ? setCookie : [setCookie];
	return list.map((line) => line.split(";")[0] ?? "").join("; ");
}

async function req(
	origin: string,
	method: string,
	path: string,
	options: { cookie?: string; body?: unknown; headers?: Record<string, string> } = {},
): Promise<HttpReply> {
	const base = new URL(origin);
	const payload = options.body === undefined ? undefined : Buffer.from(JSON.stringify(options.body), "utf8");
	return await new Promise<HttpReply>((resolveReply, reject) => {
		const headers: Record<string, string> = { ...(options.headers ?? {}) };
		if (options.cookie) headers.cookie = options.cookie;
		if (payload) {
			if (!headers["content-type"]) headers["content-type"] = "application/json";
			headers["content-length"] = String(payload.length);
		}
		let settled = false;
		const request = httpsRequest(
			{
				hostname: base.hostname,
				port: base.port,
				path,
				method,
				rejectUnauthorized: false,
				headers,
			},
			(response) => {
				const chunks: Buffer[] = [];
				response.on("data", (chunk: Buffer) => chunks.push(chunk));
				response.on("end", () => {
					if (settled) return;
					settled = true;
					const raw = Buffer.concat(chunks);
					let body: unknown = raw.toString("utf8");
					if (response.headers["content-type"]?.includes("application/json")) {
						try {
							body = JSON.parse(raw.toString("utf8"));
						} catch {
							/* keep raw text */
						}
					}
					resolveReply({ status: response.statusCode ?? 0, headers: response.headers, body, raw });
				});
			},
		);
		request.on("error", (err) => {
			if (settled) return;
			settled = true;
			reject(err);
		});
		if (payload) request.write(payload);
		request.end();
	});
}

function signGuardHttpEvent(
	secret: Buffer,
	input: {
		agentId: string;
		eventId: string;
		eventType: string;
		occurredAt: number;
		detail: Record<string, string | number | boolean | null>;
		walSequence: number;
		walPrevious: string;
	},
) {
	const sortedDetail = Object.fromEntries(
		Object.entries(input.detail).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
	);
	const payload = JSON.stringify({
		seq: input.walSequence,
		prev: input.walPrevious,
		agentId: input.agentId,
		eventId: input.eventId,
		eventType: input.eventType,
		occurredAt: input.occurredAt,
		detail: sortedDetail,
	}).replace(/[<>&\u2028\u2029]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`);
	const signature = createHmac("sha256", secret).update("SENTINEL-AUDIT-v1\n").update(payload).digest("hex");
	return { ...input, signature };
}

afterEach(async () => {
	while (fixtures.length > 0) {
		const item = fixtures.pop();
		if (!item) continue;
		try {
			await item.manager.close();
		} finally {
			removeFixtureDir(item.dir);
		}
	}
});

describe("R7 targeted verification for newly added features (criticality controls, ack-abnormal, guard events, restart continuity)", () => {
	it(
		"Pillar 1 & 2: two-user RBAC, boundary checks, Chinese Excel export, and concurrent SLA for system criticality & ack-abnormal",
		{ timeout: 30_000 },
		async () => {
			const dir = mkdtempSync(join(repoRoot, ".r7-audit-"));
			const f = await startManagerOnDir(dir);

			const setup = await req(f.origin, "POST", "/api/auth/setup", {
				body: { username: "admin", password: "AdminStrongPassword!2026" },
			});
			expect(setup.status).toBe(201);
			const adminCookie = cookiePair(setup.headers);

			// Create 3 business systems covering core / important / normal
			const sysAFull = (
				(
					await req(f.origin, "POST", "/api/inventory/systems", {
						cookie: adminCookie,
						body: {
							code: "R7-SYS-A-FULL",
							name: "账务清结算核心",
							department: "核心金融部",
							criticality: "core",
							env: "prod",
							techStack: ["Java", "Tomcat"],
						},
					})
				).body as { id: string }
			).id;
			const sysARestricted = (
				(
					await req(f.origin, "POST", "/api/inventory/systems", {
						cookie: adminCookie,
						body: {
							code: "R7-SYS-A-COMP",
							name: "门户中台系统",
							department: "平台部",
							criticality: "important",
							env: "staging",
						},
					})
				).body as { id: string }
			).id;
			const sysB = (
				(
					await req(f.origin, "POST", "/api/inventory/systems", {
						cookie: adminCookie,
						body: {
							code: "R7-SYS-B",
							name: "内部办公知识库",
							department: "行政部",
							criticality: "normal",
							env: "test",
						},
					})
				).body as { id: string }
			).id;

			// Seed components on sysARestricted so user_alpha is component-restricted there
			const db = openDatabase(join(dir, "sentinel.db"));
			let compRestricted1 = "";
			try {
				const inv = createInventoryStore(db);
				compRestricted1 = inv.createComponent({
					systemId: sysARestricted,
					source: "manual",
					ecosystem: "maven",
					name: "spring-web",
					version: "5.3.20",
				}).id;
				inv.createComponent({
					systemId: sysARestricted,
					source: "manual",
					ecosystem: "maven",
					name: "netty-core",
					version: "4.1.90",
				});
			} finally {
				db.close();
			}

			// Enroll agents on sysAFull, sysARestricted, and sysB
			const enrollAFull = (
				await req(f.origin, "POST", "/api/agents/enroll", {
					cookie: adminCookie,
					body: {
						agentId: "r7-agent-a-full",
						hostname: "core-fin-01",
						label: "r7-tok-a-full",
						osType: "linux",
						osDistro: "Kylin V10",
						osArch: "amd64",
						agentVersion: "1.0.0",
						systemId: sysAFull,
					},
				})
			).body as { token: string; deviceSecret: string; guardSecret: string };
			await req(f.origin, "POST", "/api/agents/enroll", {
				cookie: adminCookie,
				body: {
					agentId: "r7-agent-a-comp",
					hostname: "portal-mid-01",
					label: "r7-tok-a-comp",
					osType: "linux",
					osDistro: "Ubuntu 24.04",
					osArch: "amd64",
					agentVersion: "1.0.0",
					systemId: sysARestricted,
				},
			});
			await req(f.origin, "POST", "/api/agents/enroll", {
				cookie: adminCookie,
				body: {
					agentId: "r7-agent-b",
					hostname: "oa-wiki-01",
					label: "r7-tok-b",
					osType: "windows",
					osDistro: "Windows Server 2022",
					osArch: "amd64",
					agentVersion: "1.0.0",
					systemId: sysB,
				},
			});

			// Create two normal users:
			// User Alpha: broad Agent permissions, full access to sysAFull, component-restricted on sysARestricted, NO access to sysB
			expect(
				(
					await req(f.origin, "POST", "/api/users", {
						cookie: adminCookie,
						body: {
							username: "r7_user_alpha",
							displayName: "测试普通用户Alpha",
							password: "AlphaUserPass!2026",
							role: "user",
							permissions: [
								"dashboard:view",
								"inventory:read",
								"inventory:write",
								"agents:read",
								"agents:manage",
								"exit_audit:read",
								"exit_audit:approve",
							],
							assignedSystemIds: [sysAFull, sysARestricted],
							assignedComponentIds: [compRestricted1],
						},
					})
				).status,
			).toBe(201);
			// User Beta: broad Agent permissions assigned ONLY sysB; role still forbids final approval
			expect(
				(
					await req(f.origin, "POST", "/api/users", {
						cookie: adminCookie,
						body: {
							username: "r7_user_beta",
							displayName: "测试普通用户Beta",
							password: "BetaUserPass!2026",
							role: "user",
							permissions: [
								"dashboard:view",
								"inventory:read",
								"agents:read",
								"agents:manage",
								"exit_audit:read",
								"exit_audit:approve",
							],
							assignedSystemIds: [sysB],
						},
					})
				).status,
			).toBe(201);

			const alphaCookie = cookiePair(
				(
					await req(f.origin, "POST", "/api/auth/login", {
						body: { username: "r7_user_alpha", password: "AlphaUserPass!2026" },
					})
				).headers,
			);
			const betaCookie = cookiePair(
				(
					await req(f.origin, "POST", "/api/auth/login", {
						body: { username: "r7_user_beta", password: "BetaUserPass!2026" },
					})
				).headers,
			);
			for (const [cookie, agentId] of [
				[alphaCookie, "r7-agent-a-full"],
				[betaCookie, "r7-agent-b"],
			] as const) {
				expect(
					(
						await req(f.origin, "POST", `/api/agents/${agentId}/exit-approve`, {
							cookie,
							body: { reason: "普通用户不应批准退出" },
						})
					).status,
				).toBe(403);
				expect(
					(
						await req(f.origin, "POST", `/api/agents/${agentId}/offline-code`, {
							cookie,
							body: { reason: "普通用户不应签发离线码", challenge: "ABC123" },
						})
					).status,
				).toBe(403);
				expect((await req(f.origin, "POST", `/api/agents/${agentId}/ack-abnormal`, { cookie })).status).toBe(403);
			}
			const adminOffline = await req(f.origin, "POST", "/api/agents/r7-agent-a-full/offline-code", {
				cookie: adminCookie,
				body: { reason: "受控测试签发", challenge: "ABC123" },
			});
			expect(adminOffline.status).toBe(200);
			expect((adminOffline.body as { code: string }).code).toMatch(/^\d{8}$/);

			// --- Unauth / vertical / horizontal / component-scope / CSRF / validation checks on PATCH /api/inventory/systems/:id ---
			expect(
				(await req(f.origin, "PATCH", `/api/inventory/systems/${sysAFull}`, { body: { criticality: "normal" } }))
					.status,
			).toBe(401);
			expect(
				(
					await req(f.origin, "PATCH", `/api/inventory/systems/${sysB}`, {
						cookie: betaCookie,
						body: { criticality: "core" },
					})
				).status,
			).toBe(403);
			expect(
				(
					await req(f.origin, "PATCH", `/api/inventory/systems/${sysB}`, {
						cookie: alphaCookie,
						body: { criticality: "core" },
					})
				).status,
			).toBe(403);
			expect(
				(
					await req(f.origin, "PATCH", `/api/inventory/systems/${sysARestricted}`, {
						cookie: alphaCookie,
						body: { criticality: "core" },
					})
				).status,
			).toBe(403);
			expect(
				(
					await req(f.origin, "PATCH", "/api/inventory/systems/nonexistent-r7-id", {
						cookie: alphaCookie,
						body: { criticality: "core" },
					})
				).status,
			).toBe(403);
			expect(
				(
					await req(f.origin, "PATCH", `/api/inventory/systems/${sysAFull}`, {
						cookie: alphaCookie,
						headers: { origin: "https://external.example" },
						body: { criticality: "important" },
					})
				).status,
			).toBe(403);
			// Input validation: invalid criticality, unknown field, duplicate code -> 400 / 409 (never 500)
			expect(
				(
					await req(f.origin, "PATCH", `/api/inventory/systems/${sysAFull}`, {
						cookie: alphaCookie,
						body: { criticality: "super_critical" },
					})
				).status,
			).toBe(400);
			expect(
				(
					await req(f.origin, "PATCH", `/api/inventory/systems/${sysAFull}`, {
						cookie: alphaCookie,
						body: { criticality: "important", unexpectedField: true },
					})
				).status,
			).toBe(400);
			expect(
				(
					await req(f.origin, "PATCH", `/api/inventory/systems/${sysAFull}`, {
						cookie: alphaCookie,
						body: { code: "R7-SYS-B" },
					})
				).status,
			).toBe(409);

			// Valid criticality transitions for User Alpha on full-access sysAFull: core -> important -> normal -> core
			for (const nextCrit of ["important", "normal", "core"] as const) {
				const res = await req(f.origin, "PATCH", `/api/inventory/systems/${sysAFull}`, {
					cookie: alphaCookie,
					body: { criticality: nextCrit, env: "prod" },
				});
				expect(res.status).toBe(200);
				expect((res.body as { criticality: string }).criticality).toBe(nextCrit);
			}

			// Verify Excel export renders Chinese labels 核心系统 / 重要系统 / 非核心系统
			const exp = await req(f.origin, "GET", "/api/inventory/export", { cookie: adminCookie });
			expect(exp.status).toBe(200);
			const wb = new ExcelJS.Workbook();
			await wb.xlsx.load(exp.raw as unknown as ArrayBuffer);
			const sheet1 = wb.getWorksheet("资产问题总览");
			const exportedLevels: string[] = [];
			sheet1?.eachRow((row, idx) => {
				if (idx > 1) exportedLevels.push(String(row.getCell(4).value ?? ""));
			});
			expect(exportedLevels).toContain("核心系统");
			expect(exportedLevels).toContain("重要系统");
			expect(exportedLevels).toContain("非核心系统");

			// --- Protocol isolation + ack-abnormal RBAC, body-size limit & flow checks ---
			const secretA = Buffer.from(enrollAFull.deviceSecret, "base64");
			const now = Date.now();
			// Disallowed eventType (trying to forge exit_authorized via guard HTTP) -> 400
			const forgedAuth = signGuardHttpEvent(secretA, {
				agentId: "r7-agent-a-full",
				eventId: "r7-forged-exit-auth",
				eventType: "exit_authorized",
				occurredAt: now,
				detail: { source: "guard" },
				walSequence: 1,
				walPrevious: "",
			});
			expect(
				(
					await req(f.origin, "POST", "/api/agents/v1/abnormal-exit", {
						headers: { authorization: `Bearer ${enrollAFull.token}` },
						body: forgedAuth,
					})
				).status,
			).toBe(400);
			// Cross-agent impersonation using token A to report for agent B -> 401
			const crossAgentEv = signGuardHttpEvent(secretA, {
				agentId: "r7-agent-b",
				eventId: "r7-cross-agent",
				eventType: "abnormal_offline",
				occurredAt: now,
				detail: { source: "guard", signalOrAction: "offline_watchdog_restart" },
				walSequence: 1,
				walPrevious: "",
			});
			expect(
				(
					await req(f.origin, "POST", "/api/agents/v1/abnormal-exit", {
						headers: { authorization: `Bearer ${enrollAFull.token}` },
						body: crossAgentEv,
					})
				).status,
			).toBe(401);
			// Future timestamp (>5 min skew) -> 400
			const futureEv = signGuardHttpEvent(secretA, {
				agentId: "r7-agent-a-full",
				eventId: "r7-future-ev",
				eventType: "abnormal_offline",
				occurredAt: now + 10 * 60_000,
				detail: { source: "guard", signalOrAction: "offline_watchdog_restart" },
				walSequence: 1,
				walPrevious: "",
			});
			expect(
				(
					await req(f.origin, "POST", "/api/agents/v1/abnormal-exit", {
						headers: { authorization: `Bearer ${enrollAFull.token}` },
						body: futureEv,
					})
				).status,
			).toBe(400);

			// Legacy Agent-owned signing is retained as evidence, never as independent Guard authority.
			const validEv1 = signGuardHttpEvent(secretA, {
				agentId: "r7-agent-a-full",
				eventId: "r7-valid-offline-1",
				eventType: "abnormal_offline",
				occurredAt: now,
				detail: { source: "guard", signalOrAction: "offline_watchdog_restart" },
				walSequence: 1,
				walPrevious: "",
			});
			expect(
				(
					await req(f.origin, "POST", "/api/agents/v1/abnormal-exit", {
						headers: { authorization: `Bearer ${enrollAFull.token}` },
						body: validEv1,
					})
				).status,
			).toBe(202);
			// WAL sequence rollback/fork -> 409
			const forkedEv = signGuardHttpEvent(secretA, {
				agentId: "r7-agent-a-full",
				eventId: "r7-forked-seq1",
				eventType: "tamper_detected",
				occurredAt: now + 100,
				detail: { source: "guard", signalOrAction: "heartbeat_stale" },
				walSequence: 1,
				walPrevious: "",
			});
			expect(
				(
					await req(f.origin, "POST", "/api/agents/v1/abnormal-exit", {
						headers: { authorization: `Bearer ${enrollAFull.token}` },
						body: forkedEv,
					})
				).status,
			).toBe(409);
			expect(f.manager.store.getAudit(validEv1.eventId)).toMatchObject({
				eventType: "legacy_guard_claim",
				severity: "info",
			});
			expect(f.manager.store.getAgent("r7-agent-a-full")?.protectionState).toBe("protected");
			const guardKey = Buffer.from(enrollAFull.guardSecret, "base64");
			const guardBearer = createHmac("sha256", guardKey).update("GUARD_HTTP_BEARER_V2").digest("hex");
			const actualGuardEvent = signGuardHttpEvent(guardKey, {
				agentId: "r7-agent-a-full",
				eventId: "r7-independently-signed-offline",
				eventType: "abnormal_offline",
				occurredAt: Date.now(),
				detail: { source: "guard", signalOrAction: "offline_watchdog_restart" },
				walSequence: 1,
				walPrevious: "",
			});
			expect(
				(
					await req(f.origin, "POST", "/api/agents/v1/abnormal-exit", {
						headers: { authorization: `Bearer ${guardBearer}` },
						body: { ...actualGuardEvent, guardKeyVersion: 2 },
					})
				).status,
			).toBe(202);
			guardKey.fill(0);
			expect(f.manager.store.getAudit(actualGuardEvent.eventId)).toMatchObject({
				eventType: "abnormal_offline",
				severity: "critical",
			});

			// ack-abnormal checks: unauth 401, oversized admin payload 413, both ordinary users 403, admin while offline 409
			expect((await req(f.origin, "POST", "/api/agents/r7-agent-a-full/ack-abnormal")).status).toBe(401);
			expect(
				(
					await req(f.origin, "POST", "/api/agents/r7-agent-a-full/ack-abnormal", {
						cookie: adminCookie,
						body: { pad: "x".repeat(5000) },
					})
				).status,
			).toBe(413);
			expect(
				(await req(f.origin, "POST", "/api/agents/r7-agent-a-full/ack-abnormal", { cookie: betaCookie })).status,
			).toBe(403);
			expect(
				(await req(f.origin, "POST", "/api/agents/r7-agent-a-comp/ack-abnormal", { cookie: alphaCookie })).status,
			).toBe(403);
			expect((await req(f.origin, "POST", "/api/agents/r7-agent-b/ack-abnormal", { cookie: alphaCookie })).status).toBe(
				403,
			);
			expect(
				(await req(f.origin, "POST", "/api/agents/r7-agent-a-full/ack-abnormal", { cookie: alphaCookie })).status,
			).toBe(403);
			expect(
				(await req(f.origin, "POST", "/api/agents/r7-agent-a-full/ack-abnormal", { cookie: adminCookie })).status,
			).toBe(409);

			// Simulate auto-restart recovery -> online/protected retains abnormalMarked=true until an administrator acknowledges
			f.manager.store.updateAgent("r7-agent-a-full", {
				online: true,
				stale: false,
				protectionState: "protected",
				lastHeartbeatAt: Date.now(),
			});
			const beforeAck = (await req(f.origin, "GET", "/api/agents/r7-agent-a-full", { cookie: alphaCookie })).body as {
				agent: { abnormalMarked: boolean; abnormalRecovered: boolean };
			};
			expect(beforeAck.agent.abnormalMarked).toBe(true);
			expect(beforeAck.agent.abnormalRecovered).toBe(true);

			const ackRes = await req(f.origin, "POST", "/api/agents/r7-agent-a-full/ack-abnormal", { cookie: adminCookie });
			expect(ackRes.status).toBe(200);
			expect((ackRes.body as { agent: { abnormalMarked: boolean } }).agent.abnormalMarked).toBe(false);

			// Concurrent performance check on new endpoints (30 concurrent requests)
			const latencies: number[] = [];
			const t0 = performance.now();
			const results = await Promise.all(
				Array.from({ length: 30 }, (_, idx) => {
					const start = performance.now();
					const call =
						idx % 3 === 0
							? req(f.origin, "PATCH", `/api/inventory/systems/${sysAFull}`, {
									cookie: alphaCookie,
									body: { criticality: idx % 2 === 0 ? "core" : "important" },
								})
							: idx % 3 === 1
								? req(f.origin, "GET", "/api/dashboard/summary", { cookie: alphaCookie })
								: req(f.origin, "GET", "/api/agents", { cookie: betaCookie });
					return call.then((res) => {
						latencies.push(performance.now() - start);
						return res.status;
					});
				}),
			);
			const totalMs = performance.now() - t0;
			latencies.sort((a, b) => a - b);
			const p50 = latencies[Math.floor(latencies.length * 0.5)] ?? 0;
			const p95 = latencies[Math.floor(latencies.length * 0.95)] ?? 0;
			console.log(
				`[R7 PERF] 30 concurrent new-feature requests: total=${totalMs.toFixed(1)}ms, p50=${p50.toFixed(1)}ms, p95=${p95.toFixed(1)}ms`,
			);
			expect(results.every((code) => code === 200)).toBe(true);
			expect(p95).toBeLessThan(1000);
		},
	);

	it(
		"Pillar 4: Manager restart preserves updated criticality, abnormalAckedAt, and flags unrecovered offline agents",
		{ timeout: 30_000 },
		async () => {
			const dir = mkdtempSync(join(repoRoot, ".r7-restart-"));
			const f1 = await startManagerOnDir(dir);
			const setup = await req(f1.origin, "POST", "/api/auth/setup", {
				body: { username: "admin", password: "AdminStrongPassword!2026" },
			});
			const adminCookie = cookiePair(setup.headers);

			const sysId = (
				(
					await req(f1.origin, "POST", "/api/inventory/systems", {
						cookie: adminCookie,
						body: {
							code: "R7-PERSIST-1",
							name: "持久化测试系统",
							department: "研发部",
							criticality: "core",
							env: "prod",
						},
					})
				).body as { id: string }
			).id;
			expect(
				(
					await req(f1.origin, "PATCH", `/api/inventory/systems/${sysId}`, {
						cookie: adminCookie,
						body: { criticality: "normal", env: "staging", remark: "已调整为非核心系统" },
					})
				).status,
			).toBe(200);

			// Enroll two agents: agent-acked (recovered & acked) and agent-stale (left offline without permit)
			const e1 = (
				await req(f1.origin, "POST", "/api/agents/enroll", {
					cookie: adminCookie,
					body: {
						agentId: "r7-persist-acked",
						hostname: "host-acked",
						label: "tok-acked",
						osType: "linux",
						osDistro: "Kylin V10",
						osArch: "amd64",
						agentVersion: "1.0.0",
						systemId: sysId,
					},
				})
			).body as { token: string; deviceSecret: string; guardSecret: string };
			await req(f1.origin, "POST", "/api/agents/enroll", {
				cookie: adminCookie,
				body: {
					agentId: "r7-persist-unrecovered",
					hostname: "host-unrecovered",
					label: "tok-unrecovered",
					osType: "linux",
					osDistro: "Kylin V10",
					osArch: "amd64",
					agentVersion: "1.0.0",
					systemId: sysId,
				},
			});

			const ev = signGuardHttpEvent(Buffer.from(e1.deviceSecret, "base64"), {
				agentId: "r7-persist-acked",
				eventId: "r7-persist-kill-1",
				eventType: "guard_detected_kill",
				occurredAt: Date.now() - 2000,
				detail: { source: "guard", signalOrAction: "signal_killed" },
				walSequence: 1,
				walPrevious: "",
			});
			expect(
				(
					await req(f1.origin, "POST", "/api/agents/v1/abnormal-exit", {
						headers: { authorization: `Bearer ${e1.token}` },
						body: ev,
					})
				).status,
			).toBe(202);
			expect(f1.manager.store.getAudit(ev.eventId)).toMatchObject({
				eventType: "legacy_guard_claim",
				severity: "info",
			});
			f1.manager.store.updateAgent("r7-persist-acked", {
				online: true,
				stale: false,
				protectionState: "protected",
				lastHeartbeatAt: Date.now(),
			});
			expect(
				(await req(f1.origin, "POST", "/api/agents/r7-persist-acked/ack-abnormal", { cookie: adminCookie })).status,
			).toBe(200);
			// Mark second agent as previously connected, then offline without authorization (as after clean Manager shutdown)
			f1.manager.store.updateAgent("r7-persist-unrecovered", {
				online: false,
				stale: false,
				protectionState: "protected",
				lastHeartbeatAt: Date.now() - 5000,
			});

			// Restart Manager cleanly on the exact same dataDir
			await f1.manager.close();
			fixtures.pop();
			const f2 = await startManagerOnDir(dir);
			const relogin = await req(f2.origin, "POST", "/api/auth/login", {
				body: { username: "admin", password: "AdminStrongPassword!2026" },
			});
			expect(relogin.status).toBe(200);
			const adminCookie2 = cookiePair(relogin.headers);

			// 1) System criticality & env persisted across restart
			const sysAfter = (await req(f2.origin, "GET", `/api/inventory/systems/${sysId}`, { cookie: adminCookie2 }))
				.body as { criticality: string; env: string; remark: string };
			expect(sysAfter.criticality).toBe("normal");
			expect(sysAfter.env).toBe("staging");
			expect(sysAfter.remark).toBe("已调整为非核心系统");

			// 2) Acked abnormal mark stays cleared after restart while audit remains immutable
			f2.manager.store.updateAgent("r7-persist-acked", { online: true, protectionState: "protected" });
			const ackedAfter = (await req(f2.origin, "GET", "/api/agents/r7-persist-acked", { cookie: adminCookie2 }))
				.body as { agent: { abnormalMarked: boolean; abnormalAckedAt: number }; audits: unknown[] };
			expect(ackedAfter.agent.abnormalMarked).toBe(false);
			expect(ackedAfter.agent.abnormalAckedAt).toBeGreaterThan(0);
			expect(ackedAfter.audits.length).toBe(1);

			// 3) Unrecovered offline agent gets flagged abnormal_offline after post-restart stale window
			await f2.manager.gateway.sweepStale(Date.now() + 40_000);
			const unrecAfter = (await req(f2.origin, "GET", "/api/agents/r7-persist-unrecovered", { cookie: adminCookie2 }))
				.body as { agent: { protectionState: string; abnormalMarked: boolean; offlineReason: string } };
			expect(unrecAfter.agent.protectionState).toBe("abnormal_offline");
			expect(unrecAfter.agent.abnormalMarked).toBe(true);
			expect(unrecAfter.agent.offlineReason).toContain("未获");
		},
	);
});
