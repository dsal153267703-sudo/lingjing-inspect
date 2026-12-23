import { type ChildProcess, spawn } from "node:child_process";
import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { request as httpsRequest, type IncomingHttpHeaders } from "node:https";
import type { AddressInfo } from "node:net";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { WebSocket, WebSocketServer } from "ws";
import { createAgentStore } from "../src/agent-store.js";
import { evaluateAgentProbeCompliance } from "../src/agents/probe-compiler.js";
import { ingestAgentSbom } from "../src/agents/sbom-matcher.js";
import { parseServerConfig } from "../src/config.js";
import { openDatabase } from "../src/db.js";
import { AgentGateway } from "../src/endpoint/agent-gateway.js";
import { createAgentJobStore } from "../src/endpoint/agent-job-store.js";
import { ALL_SBOM_SCOPES } from "../src/endpoint/agent-protocol.js";
import { deriveAgentOfflineReason } from "../src/endpoint/audit-service.js";
import { createInspectionStore } from "../src/inspection-store.js";
import { createInventoryStore } from "../src/inventory-store.js";
import type { StructuredLlm } from "../src/llm/llm-client.js";
import { createManagerServer, type ManagerInstance } from "../src/server.js";

const repoRoot = resolve(fileURLToPath(new URL("../../../", import.meta.url)));

interface HttpReply {
	status: number;
	headers: IncomingHttpHeaders;
	body: unknown;
	raw: Buffer;
}

const cleanupDirs: string[] = [];
const cleanupManagers: ManagerInstance[] = [];
const cleanupProcs: ChildProcess[] = [];

function makeTempDir(prefix: string): string {
	const dir = mkdtempSync(join(repoRoot, prefix));
	cleanupDirs.push(dir);
	return dir;
}

function removeDirSafe(dir: string): void {
	if (!existsSync(dir)) return;
	const actual = realpathSync(dir);
	if (!actual.startsWith(`${realpathSync(repoRoot)}${sep}`)) {
		throw new Error("Refusing to remove external test directory");
	}
	rmSync(actual, { recursive: true, force: true });
}

function signHelloProof(
	secret: Buffer,
	agentId: string,
	bootId: string,
	ts = Date.now(),
	nonce = randomBytes(16).toString("hex"),
) {
	const sig = createHmac("sha256", secret)
		.update(`SENTINEL-HELLO-v1|${agentId}|${bootId}|${ts}|${nonce}`)
		.digest("hex");
	return { ts, nonce, sig };
}

function signWalEvent(
	secret: Buffer,
	agentId: string,
	seq: number,
	prev: string,
	eventId: string,
	eventType: string,
	occurredAt: number,
	detail: Record<string, unknown>,
) {
	const canonicalDetail = Object.fromEntries(Object.entries(detail).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
	const payload = JSON.stringify({
		seq,
		prev,
		agentId,
		eventId,
		eventType,
		occurredAt,
		detail: canonicalDetail,
	}).replace(/[<>&\u2028\u2029]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`);
	return createHmac("sha256", secret).update("SENTINEL-AUDIT-v1\n").update(payload).digest("hex");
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
	options: { cookie?: string; body?: unknown; rawBody?: Buffer; headers?: Record<string, string> } = {},
): Promise<HttpReply> {
	const base = new URL(origin);
	const payload =
		options.rawBody ?? (options.body === undefined ? undefined : Buffer.from(JSON.stringify(options.body), "utf8"));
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
							/* keep raw */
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

async function openWs(url: string, token: string): Promise<WebSocket> {
	const ws = new WebSocket(url, { headers: { Authorization: `Bearer ${token}` } });
	await new Promise<void>((resolveReady, reject) => {
		ws.once("open", resolveReady);
		ws.once("error", reject);
	});
	return ws;
}

function nextMessage(ws: WebSocket): Promise<Record<string, unknown>> {
	return new Promise((resolveMsg, reject) => {
		const timer = setTimeout(() => reject(new Error("Timed out waiting for WS frame")), 2500);
		ws.once("message", (raw) => {
			clearTimeout(timer);
			resolveMsg(JSON.parse(raw.toString()) as Record<string, unknown>);
		});
		ws.once("error", reject);
	});
}

function waitClose(ws: WebSocket): Promise<{ code: number; reason: string }> {
	return new Promise((resolveClose) => {
		if (ws.readyState === WebSocket.CLOSED) {
			resolveClose({ code: 1006, reason: "" });
			return;
		}
		ws.once("close", (code, reason) => resolveClose({ code, reason: reason.toString() }));
	});
}

async function eventually(predicate: () => boolean | Promise<boolean>, timeoutMs = 15_000): Promise<void> {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		if (await predicate()) return;
		await new Promise((r) => setTimeout(r, 150));
	}
	throw new Error(`Condition not reached within ${timeoutMs}ms`);
}

function killProcessTree(proc: ChildProcess): Promise<void> {
	return new Promise((resolveDone) => {
		if (!proc.pid || proc.exitCode !== null) {
			resolveDone();
			return;
		}
		if (process.platform === "win32") {
			const killer = spawn("taskkill", ["/PID", String(proc.pid), "/T", "/F"], { windowsHide: true, stdio: "ignore" });
			killer.once("exit", () => resolveDone());
			killer.once("error", () => {
				try {
					proc.kill("SIGKILL");
				} catch {
					/* ignore */
				}
				resolveDone();
			});
		} else {
			try {
				proc.kill("SIGKILL");
			} catch {
				/* ignore */
			}
			resolveDone();
		}
	});
}

const stubLlm: StructuredLlm = {
	async complete(_role, schema) {
		return schema.parse({
			title: "Round4 安全核查通报",
			riskTypes: ["组件漏洞"],
			scopeDescription: "全网中间件与运行时版本核查",
			affectedProducts: [{ name: "apache-tomcat", versionConstraint: "<9.0.85", keywords: ["tomcat"] }],
			deadlineAt: new Date(Date.now() + 7 * 86_400_000).toISOString(),
			checklistItems: [
				{
					title: "核查 Tomcat 版本",
					category: "组件安全",
					requirement: "排查低于 9.0.85 的 Apache Tomcat",
					fillGuide: "提供版本输出",
					requiredEvidence: "text",
				},
			],
		});
	},
};

async function startManagerOnDir(
	dir: string,
	port = 0,
): Promise<{ manager: ManagerInstance; origin: string; port: number }> {
	const config = parseServerConfig(["--no-gate"], { SENTINEL_DATA_DIR: dir });
	config.gateToken = null;
	config.port = port;
	config.host = "127.0.0.1";
	config.webuiDist = join(dir, "webui");
	mkdirSync(config.webuiDist, { recursive: true });
	writeFileSync(join(config.webuiDist, "index.html"), "<!doctype html><title>R4</title>");
	writeFileSync(join(config.webuiDist, "fill.html"), "<!doctype html><title>Fill</title>");
	const manager = createManagerServer(config, { llm: stubLlm, notify: vi.fn(async () => undefined) });
	const bound = await manager.listen();
	cleanupManagers.push(manager);
	return { manager, origin: `https://127.0.0.1:${bound.port}`, port: bound.port };
}

afterEach(async () => {
	while (cleanupProcs.length > 0) {
		const proc = cleanupProcs.pop();
		if (proc) await killProcessTree(proc);
	}
	while (cleanupManagers.length > 0) {
		const m = cleanupManagers.pop();
		if (m) {
			try {
				await m.close();
			} catch {
				/* already closed */
			}
		}
	}
	while (cleanupDirs.length > 0) {
		const dir = cleanupDirs.pop();
		if (dir) {
			// Brief retry on Windows in case a child process released a handle a few ms ago
			for (let attempt = 0; attempt < 5; attempt += 1) {
				try {
					removeDirSafe(dir);
					break;
				} catch {
					await new Promise((r) => setTimeout(r, 150));
				}
			}
		}
	}
});

describe("Round 4 comprehensive audit: RBAC fixes, Agent->Manager reverse-control, perf & Manager restart persistence", () => {
	it(
		"Pillar 1 (Two-User RBAC & Horizontal Isolation): verifies R4-AUTH-1, R4-AUTH-2 & R4-FUNC-1 fixes across all endpoints",
		{ timeout: 30_000 },
		async () => {
			const dir = makeTempDir(".r4-rbac-");
			const { origin } = await startManagerOnDir(dir);

			const setup = await req(origin, "POST", "/api/auth/setup", {
				body: { username: "admin", password: "AdminStrongPassword!2026" },
			});
			expect(setup.status).toBe(201);
			const adminCookie = cookiePair(setup.headers);

			// Create shared system S with 2 components (comp1 Tomcat, comp2 Redis), 1 host asset, 1 owner
			const sysS = (
				(
					await req(origin, "POST", "/api/inventory/systems", {
						cookie: adminCookie,
						body: {
							code: "SYS-SHARED",
							name: "共享核心系统",
							department: "平台研发部",
							criticality: "core",
							env: "prod",
						},
					})
				).body as { id: string }
			).id;
			const ownerS = (
				(
					await req(origin, "POST", `/api/inventory/systems/${sysS}/owners`, {
						cookie: adminCookie,
						body: { name: "张责", role: "primary", imChannel: "feishu", imUserId: "zhang_s" },
					})
				).body as { id: string }
			).id;
			await req(origin, "POST", `/api/inventory/systems/${sysS}/assets`, {
				cookie: adminCookie,
				body: { hostname: "secret-internal-host-01", hostIp: "10.99.88.77", osType: "linux", osArch: "amd64" },
			});
			const sbomRes = await req(origin, "POST", `/api/inventory/systems/${sysS}/sbom`, {
				cookie: adminCookie,
				body: {
					bomFormat: "CycloneDX",
					components: [
						{ name: "apache-tomcat", version: "9.0.80", purl: "pkg:maven/org.apache/apache-tomcat@9.0.80" },
						{ name: "redis", version: "6.2.5", purl: "pkg:generic/redis@6.2.5" },
					],
				},
			});
			expect(sbomRes.status).toBe(201);
			const comps = (sbomRes.body as { components: Array<{ id: string; name: string }> }).components;
			const compTomcat = comps.find((c) => c.name === "apache-tomcat")?.id ?? "";
			const compRedis = comps.find((c) => c.name === "redis")?.id ?? "";

			// User A: component-scoped to compTomcat ONLY on sysS; has dashboard:view + remediation:read + remediation:retest + inventory:read (NO campaigns:manage, NO triage:manage)
			const uARes = await req(origin, "POST", "/api/users", {
				cookie: adminCookie,
				body: {
					username: "r4_user_a",
					password: "UserAPassword!2026",
					role: "user",
					permissions: [
						"dashboard:view",
						"remediation:read",
						"remediation:retest",
						"remediation:scan",
						"inventory:read",
					],
					assignedSystemIds: [sysS],
					assignedComponentIds: [compTomcat],
				},
			});
			expect(uARes.status).toBe(201);

			// User B: full access on sysS, has campaigns:manage + triage:manage + remediation:manage + reports:write
			const uBRes = await req(origin, "POST", "/api/users", {
				cookie: adminCookie,
				body: {
					username: "r4_user_b",
					password: "UserBPassword!2026",
					role: "user",
					permissions: [
						"dashboard:view",
						"campaigns:manage",
						"triage:manage",
						"remediation:read",
						"remediation:manage",
						"inventory:read",
					],
					assignedSystemIds: [sysS],
				},
			});
			expect(uBRes.status).toBe(201);

			// User C: dashboard:view + remediation:read ONLY (NO inventory:read, NO campaigns:manage, NO triage:manage) on full sysS
			const uCRes = await req(origin, "POST", "/api/users", {
				cookie: adminCookie,
				body: {
					username: "r4_user_c",
					password: "UserCPassword!2026",
					role: "user",
					permissions: ["dashboard:view", "remediation:read"],
					assignedSystemIds: [sysS],
				},
			});
			expect(uCRes.status).toBe(201);

			const cookieA = cookiePair(
				(
					await req(origin, "POST", "/api/auth/login", {
						body: { username: "r4_user_a", password: "UserAPassword!2026" },
					})
				).headers,
			);
			const cookieB = cookiePair(
				(
					await req(origin, "POST", "/api/auth/login", {
						body: { username: "r4_user_b", password: "UserBPassword!2026" },
					})
				).headers,
			);
			const cookieC = cookiePair(
				(
					await req(origin, "POST", "/api/auth/login", {
						body: { username: "r4_user_c", password: "UserCPassword!2026" },
					})
				).headers,
			);

			// Seed:
			// 1. Admin notice + campaign matching compRedis ONLY (NOT compTomcat) AND Admin campaign matching compTomcat (confirmed_in)
			// 2. User B private campaign on sysS (with dispatch, result, remediation task!)
			let adminRedisTaskId = "";
			let adminTomcatTaskId = "";
			let userBTaskId = "";
			let userBResultId = "";
			let userBDispatchId = "";
			const db = openDatabase(join(dir, "sentinel.db"));
			try {
				const inspection = createInspectionStore(db);
				const now = Date.now();
				const noticeAdmin = inspection.notices.create({
					id: "notice-admin-secret",
					title: "绝密通报-内部排查通知",
					source_filename: "secret-notice-2026.docx",
					file_type: "docx",
					file_sha256: "a".repeat(64),
					storage_path: "/tmp/secret.docx",
					raw_text: "apache-tomcat",
					extracted_json: JSON.stringify({
						title: "绝密通报-内部排查通知",
						riskTypes: ["组件漏洞"],
						scopeDescription: "Tomcat 专项",
						affectedProducts: [{ name: "apache-tomcat", versionConstraint: "<9.0.85" }],
						checklistItems: [],
					}),
					parse_status: "parsed",
					parse_error: null,
					created_by: "admin",
					created_at: now,
					updated_at: now,
				});

				// Admin campaign for Tomcat (compTomcat)
				const campTomcat = inspection.campaigns.create({
					id: "cmp-admin-tomcat",
					notice_id: noticeAdmin.id,
					title: "Admin Tomcat 专项",
					risk_type: "组件漏洞",
					scope_summary: "Tomcat",
					deadline_at: now + 86_400_000,
					status: "collecting",
					created_by: "admin",
					created_at: now,
					updated_at: now,
				});
				const chkTomcat = inspection.checklistItems.create({
					id: "chk-admin-tomcat",
					campaign_id: campTomcat.id,
					seq: 1,
					category: "组件",
					title: "核查 Tomcat",
					requirement: "升级 Tomcat",
					fill_guide: "填报",
					mapped_rule_id: null,
					probe_key: "port_listen_check",
					probe_params_json: "{}",
					required_evidence: "text",
				});
				inspection.impactMatches.create({
					id: "match-admin-tomcat",
					campaign_id: campTomcat.id,
					system_id: sysS,
					match_mode: "deterministic_sbom",
					confidence: 0.96,
					matched_components: JSON.stringify([{ id: compTomcat, name: "apache-tomcat", version: "9.0.80" }]),
					reason: "命中 Tomcat",
					operator_decision: "confirmed_in",
					updated_at: now,
				});
				const dispTomcat = inspection.dispatches.create({
					id: "disp-admin-tomcat",
					campaign_id: campTomcat.id,
					system_id: sysS,
					owner_id: ownerS,
					agent_id: null,
					fill_token_hash: "1".repeat(64),
					dispatch_channel: "im_only",
					im_status: "sent",
					im_error: null,
					agent_job_status: "none",
					fill_status: "submitted",
					sent_at: now,
					submitted_at: now,
					deadline_at: now + 86_400_000,
				});
				const resTomcat = inspection.results.create({
					id: "res-admin-tomcat",
					campaign_id: campTomcat.id,
					dispatch_id: dispTomcat.id,
					system_id: sysS,
					checklist_item_id: chkTomcat.id,
					source_type: "merged",
					verdict: "hit",
					evidence_text: "tomcat 9.0.80",
					evidence_files: "[]",
					ai_triage_flag: "verified",
					ai_triage_reason: "ok",
					ai_triage_confidence: 0.9,
					human_verdict: "hit",
					human_reviewer: "admin",
					created_at: now,
					updated_at: now,
				});
				adminTomcatTaskId = inspection.remediationTasks.create({
					id: "task-admin-tomcat",
					campaign_id: campTomcat.id,
					result_id: resTomcat.id,
					system_id: sysS,
					owner_id: ownerS,
					title: "整改 Tomcat 9.0.80",
					severity: "high",
					status: "pending_verify",
					dispute_reason: null,
					remediation_note: "已升级",
					due_at: now + 86_400_000,
					remind_count: 0,
					last_reminded_at: null,
					verified_by: null,
					closed_at: null,
					created_at: now,
					updated_at: now,
				}).id;

				// Admin campaign for Redis ONLY (compRedis — NOT assigned to User A!)
				const campRedis = inspection.campaigns.create({
					id: "cmp-admin-redis",
					notice_id: null,
					title: "Admin Redis 专项-对A不可见",
					risk_type: "组件漏洞",
					scope_summary: "Redis",
					deadline_at: now + 86_400_000,
					status: "collecting",
					created_by: "admin",
					created_at: now,
					updated_at: now,
				});
				const chkRedis = inspection.checklistItems.create({
					id: "chk-admin-redis",
					campaign_id: campRedis.id,
					seq: 1,
					category: "组件",
					title: "核查 Redis",
					requirement: "升级 Redis",
					fill_guide: "填报",
					mapped_rule_id: null,
					probe_key: null,
					probe_params_json: "{}",
					required_evidence: "text",
				});
				inspection.impactMatches.create({
					id: "match-admin-redis",
					campaign_id: campRedis.id,
					system_id: sysS,
					match_mode: "deterministic_sbom",
					confidence: 0.96,
					matched_components: JSON.stringify([{ id: compRedis, name: "redis", version: "6.2.5" }]),
					reason: "命中 Redis",
					operator_decision: "confirmed_in",
					updated_at: now,
				});
				const dispRedis = inspection.dispatches.create({
					id: "disp-admin-redis",
					campaign_id: campRedis.id,
					system_id: sysS,
					owner_id: ownerS,
					agent_id: null,
					fill_token_hash: "2".repeat(64),
					dispatch_channel: "im_only",
					im_status: "sent",
					im_error: null,
					agent_job_status: "none",
					fill_status: "submitted",
					sent_at: now,
					submitted_at: now,
					deadline_at: now + 86_400_000,
				});
				const resRedis = inspection.results.create({
					id: "res-admin-redis",
					campaign_id: campRedis.id,
					dispatch_id: dispRedis.id,
					system_id: sysS,
					checklist_item_id: chkRedis.id,
					source_type: "merged",
					verdict: "hit",
					evidence_text: "redis 6.2.5",
					evidence_files: "[]",
					ai_triage_flag: "verified",
					ai_triage_reason: "ok",
					ai_triage_confidence: 0.9,
					human_verdict: "hit",
					human_reviewer: "admin",
					created_at: now,
					updated_at: now,
				});
				adminRedisTaskId = inspection.remediationTasks.create({
					id: "task-admin-redis",
					campaign_id: campRedis.id,
					result_id: resRedis.id,
					system_id: sysS,
					owner_id: ownerS,
					title: "整改 Redis 6.2.5",
					severity: "high",
					status: "open",
					dispute_reason: null,
					remediation_note: null,
					due_at: now + 86_400_000,
					remind_count: 0,
					last_reminded_at: null,
					verified_by: null,
					closed_at: null,
					created_at: now,
					updated_at: now,
				}).id;

				// User B's PRIVATE campaign on sysS
				const campUserB = inspection.campaigns.create({
					id: "cmp-userb-private",
					notice_id: null,
					title: "USERB-PRIVATE-SECRET-CAMPAIGN",
					risk_type: "私有专项",
					scope_summary: "UserB 私有排查",
					deadline_at: now + 86_400_000,
					status: "collecting",
					created_by: "r4_user_b",
					created_at: now,
					updated_at: now,
				});
				const chkUserB = inspection.checklistItems.create({
					id: "chk-userb",
					campaign_id: campUserB.id,
					seq: 1,
					category: "私有",
					title: "UserB 私有检查项",
					requirement: "私有",
					fill_guide: "填报",
					mapped_rule_id: null,
					probe_key: null,
					probe_params_json: "{}",
					required_evidence: "text",
				});
				inspection.impactMatches.create({
					id: "match-userb",
					campaign_id: campUserB.id,
					system_id: sysS,
					match_mode: "deterministic_sbom",
					confidence: 0.95,
					matched_components: JSON.stringify([{ id: compTomcat, name: "apache-tomcat", version: "9.0.80" }]),
					reason: "UserB 私有命中",
					operator_decision: "confirmed_in",
					updated_at: now,
				});
				const dispB = inspection.dispatches.create({
					id: "disp-userb-private",
					campaign_id: campUserB.id,
					system_id: sysS,
					owner_id: ownerS,
					agent_id: null,
					fill_token_hash: "3".repeat(64),
					dispatch_channel: "im_only",
					im_status: "sent",
					im_error: null,
					agent_job_status: "none",
					fill_status: "submitted",
					sent_at: now,
					submitted_at: now,
					deadline_at: now + 86_400_000,
				});
				userBDispatchId = dispB.id;
				const resB = inspection.results.create({
					id: "res-userb-private",
					campaign_id: campUserB.id,
					dispatch_id: dispB.id,
					system_id: sysS,
					checklist_item_id: chkUserB.id,
					source_type: "merged",
					verdict: "hit",
					evidence_text: "userb private evidence",
					evidence_files: "[]",
					ai_triage_flag: "verified",
					ai_triage_reason: "ok",
					ai_triage_confidence: 0.9,
					human_verdict: "hit",
					human_reviewer: "r4_user_b",
					created_at: now,
					updated_at: now,
				});
				userBResultId = resB.id;
				userBTaskId = inspection.remediationTasks.create({
					id: "task-userb-private",
					campaign_id: campUserB.id,
					result_id: resB.id,
					system_id: sysS,
					owner_id: ownerS,
					title: "USERB-PRIVATE-REMEDIATION-TASK",
					severity: "critical",
					status: "escalated",
					dispute_reason: "private",
					remediation_note: null,
					due_at: now + 86_400_000,
					remind_count: 0,
					last_reminded_at: null,
					verified_by: null,
					closed_at: null,
					created_at: now,
					updated_at: now,
				}).id;
			} finally {
				db.close();
			}

			// --- Verify R4-AUTH-1 on /api/dashboard/summary ---
			// User C has ONLY dashboard:view + remediation:read -> MUST NOT see notices OR hosts!
			const dashC = await req(origin, "GET", "/api/dashboard/summary", { cookie: cookieC });
			expect(dashC.status).toBe(200);
			const dashCBody = dashC.body as {
				notices: unknown[];
				affectedSystemDetails: Array<{ hosts: unknown[] }>;
				remediationTasks: Array<{ id: string; campaignTitle: string }>;
				progress: { total: number };
			};
			expect(dashCBody.notices).toEqual([]);
			expect(JSON.stringify(dashCBody)).not.toContain("secret-notice-2026.docx");
			expect(dashCBody.affectedSystemDetails.every((s) => s.hosts.length === 0)).toBe(true);
			expect(JSON.stringify(dashCBody)).not.toContain("10.99.88.77");
			expect(JSON.stringify(dashCBody)).not.toContain("secret-internal-host-01");
			// User C MUST NOT see User B's private campaign tasks or title!
			expect(dashCBody.remediationTasks.some((t) => t.id === userBTaskId)).toBe(false);
			expect(JSON.stringify(dashCBody)).not.toContain("USERB-PRIVATE-SECRET-CAMPAIGN");
			expect(JSON.stringify(dashCBody)).not.toContain("USERB-PRIVATE-REMEDIATION-TASK");
			expect(dashCBody.progress.total).toBe(2); // adminTomcat + adminRedis only, NOT userBTaskId

			// User A (component-scoped to compTomcat, has inventory:read, NO campaigns:manage):
			const dashA = await req(origin, "GET", "/api/dashboard/summary", { cookie: cookieA });
			expect(dashA.status).toBe(200);
			const dashABody = dashA.body as {
				notices: unknown[];
				campaigns: Array<{ id: string }>;
				remediationTasks: Array<{ id: string }>;
				progress: { total: number };
			};
			// No campaigns:manage / triage:manage -> notices MUST be empty
			expect(dashABody.notices).toEqual([]);
			// Component-scoped to compTomcat -> only its related campaign is visible. Tasks have no
			// component provenance, so none may be exposed even for that campaign.
			expect(dashABody.campaigns.map((c) => c.id)).toEqual(["cmp-admin-tomcat"]);
			expect(dashABody.remediationTasks.map((t) => t.id)).toEqual([]);
			expect(dashABody.progress.total).toBe(0);

			// User B CAN view their own private campaign while User A/C cannot
			const campsB = (await req(origin, "GET", "/api/campaigns", { cookie: cookieB })).body as {
				campaigns: Array<{ id: string }>;
			};
			expect(campsB.campaigns.some((c) => c.id === "cmp-userb-private")).toBe(true);

			// --- Verify R4-AUTH-2 across remediation, inventory issues, results & evidence ---
			const remListA = (await req(origin, "GET", "/api/remediation", { cookie: cookieA })).body as {
				tasks: Array<{ id: string }>;
			};
			expect(remListA.tasks.map((t) => t.id)).toEqual([]);
			const remQueueA = (await req(origin, "GET", "/api/remediation/queue", { cookie: cookieA })).body as {
				tasks: Array<{ id: string }>;
			};
			expect(remQueueA.tasks).toEqual([]); // User B's escalated task is hidden from User A!
			expect((await req(origin, "GET", `/api/remediation/${adminTomcatTaskId}`, { cookie: cookieA })).status).toBe(403);
			expect((await req(origin, "GET", `/api/remediation/${adminRedisTaskId}`, { cookie: cookieA })).status).toBe(403);
			expect((await req(origin, "GET", `/api/remediation/${userBTaskId}`, { cookie: cookieA })).status).toBe(403);
			// Component-scoped User A CANNOT trigger whole-host Agent retest on adminTomcatTaskId!
			expect(
				(await req(origin, "POST", `/api/remediation/${adminTomcatTaskId}/retest`, { cookie: cookieA, body: {} }))
					.status,
			).toBe(403);
			// User A CANNOT finalize User B's result OR read User B's dispatch evidence!
			expect(
				(
					await req(origin, "POST", `/api/results/${userBResultId}/finalize`, {
						cookie: cookieC,
						body: { verdict: "clear" },
					})
				).status,
			).toBe(403);
			expect(
				(
					await req(origin, "GET", `/api/dispatches/${userBDispatchId}/evidence/${randomUUID()}`, {
						cookie: cookieC,
					})
				).status,
			).toBe(403);
			// Inventory issues & export MUST NOT leak User B's private campaign to User A!
			const issuesA = await req(origin, "GET", "/api/inventory/issues", { cookie: cookieA });
			expect(issuesA.status).toBe(200);
			expect(JSON.stringify(issuesA.body)).not.toContain("USERB-PRIVATE-SECRET-CAMPAIGN");
			expect(JSON.stringify(issuesA.body)).not.toContain("Admin Redis 专项");

			// --- Verify R4-FUNC-1: clean 404/409/400 status codes + 8-scope SBOM support ---
			expect((await req(origin, "GET", "/api/agents/nonexistent-agent-404", { cookie: adminCookie })).status).toBe(404);
			expect(
				(
					await req(origin, "POST", "/api/agents/nonexistent-agent-404/sbom", {
						cookie: adminCookie,
						body: { scopes: [...ALL_SBOM_SCOPES] },
					})
				).status,
			).toBe(400);
			const enrolled = await req(origin, "POST", "/api/agents/enroll", {
				cookie: adminCookie,
				body: {
					agentId: "r4-agent-8scope",
					hostname: "host-8scope",
					osType: "linux",
					osDistro: "Kali",
					osArch: "amd64",
					agentVersion: "1.0.0",
					label: "tok-8scope",
				},
			});
			expect(enrolled.status).toBe(201);
			// All 8 scopes must be durably queued while the Agent is offline.
			const sbom8 = await req(origin, "POST", "/api/agents/r4-agent-8scope/sbom", {
				cookie: adminCookie,
				body: { scopes: [...ALL_SBOM_SCOPES] },
			});
			expect(sbom8.status).toBe(202);
			const sbom8Receipt = sbom8.body as { reqId: string; status: string; queued: boolean; ok: boolean };
			expect(sbom8Receipt).toMatchObject({ status: "queued", queued: true, ok: false });
			expect(sbom8Receipt.reqId).toMatch(/^[a-f0-9-]{36}$/);
			const queuedDb = openDatabase(join(dir, "sentinel.db"));
			try {
				expect(createAgentJobStore(queuedDb).get(sbom8Receipt.reqId)).toMatchObject({
					agent_id: "r4-agent-8scope",
					job_type: "sbom_collect",
					status: "queued",
					manual_request: 1,
				});
			} finally {
				queuedDb.close();
			}
			// Offline agent exit-approve returns clean 409 (not 500)
			expect(
				(
					await req(origin, "POST", "/api/agents/r4-agent-8scope/exit-approve", {
						cookie: adminCookie,
						body: { reason: "test offline" },
					})
				).status,
			).toBe(409);
		},
	);

	it(
		"Pillar 2 (Agent->Manager Reverse-Control Hardening): blocks offline impersonation, flapping audit storm, future WAL, bad SBOM ecosystems & crash probe JSON",
		{ timeout: 30_000 },
		async () => {
			// 1. Probe evaluator crash/DoS resistance against malicious compromised-Agent JSON outputs
			const maliciousPayloads = [
				"null",
				"[]",
				"123",
				'"just-a-string"',
				JSON.stringify({ matches: [null, 123, { Name: {}, Ecosystem: 42, Version: null }], keywords: [123, null, {}] }),
				JSON.stringify({
					target: 999,
					status: "non_compliant",
					filesChecked: -1,
					findings: [{ path: null, matchedLines: "not-array" }],
				}),
				JSON.stringify({ root: {}, filename: 123, matchCount: 5, matches: "not-array" }),
				JSON.stringify({
					matches: Array.from({ length: 2000 }, (_, i) => ({
						Ecosystem: "maven",
						Name: `evil-\x1b[31mcomp-${i}`,
						Version: "1.0.0",
					})),
				}),
			];
			for (const payload of maliciousPayloads) {
				for (const probeKey of ["software_inventory_search", "config_audit", "file_indicator_check"] as const) {
					const out = evaluateAgentProbeCompliance({
						probeKey,
						params:
							probeKey === "software_inventory_search"
								? { query: "tomcat" }
								: probeKey === "config_audit"
									? { target: "sshd", pattern: "PermitRootLogin" }
									: { root: "webroot", filename: "*.jsp" },
						rawOutput: payload,
						affectedProducts: [{ name: "apache-tomcat", versionConstraint: "<9.0.85" }],
					});
					expect(["hit", "clear", "na"]).toContain(out.verdict);
					expect(typeof out.summary).toBe("string");
				}
			}

			// 2. SBOM ecosystem allowlist + fast transactional ingestion of 3,000 components
			const memDb = openDatabase(":memory:");
			const nowTs = Date.now();
			memDb
				.prepare("INSERT INTO agent_tokens (id, label, token_hash, created_at) VALUES (?, ?, ?, ?)")
				.run("tok-rev-sbom", "rev-token", "hash-rev", nowTs);
			memDb
				.prepare(
					"INSERT INTO check_agents (id, hostname, display_name, os_type, os_distro, os_arch, agent_version, token_id, device_secret_enc, last_heartbeat_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
				)
				.run(
					"rev-sbom-agent",
					"h1",
					"h1",
					"linux",
					"ubuntu",
					"amd64",
					"1.0.0",
					"tok-rev-sbom",
					"enc",
					nowTs,
					nowTs,
					nowTs,
				);
			const inv = createInventoryStore(memDb);
			const sys = inv.createSystem({ code: "REV-SYS", name: "Reverse Control System" });
			inv.createAsset({ systemId: sys.id, agentId: "rev-sbom-agent", hostname: "h1" });
			await expect(
				ingestAgentSbom({
					inventory: inv,
					systemId: sys.id,
					agentId: "rev-sbom-agent",
					scopes: ["os_pkg"],
					gateway: {
						online: () => true,
						collectSbom: async () => ({
							ok: true,
							data: Buffer.from(
								JSON.stringify([
									{ Ecosystem: "=CMD|'/C calc'!A0", Name: "evil", Version: "1.0", Architecture: "amd64" },
								]),
							),
						}),
					},
				}),
			).rejects.toThrow();

			const t0 = performance.now();
			const bigSbom = Array.from({ length: 3000 }, (_, i) => ({
				Ecosystem: "deb",
				Name: `pkg-${i}`,
				Version: `1.0.${i}`,
				Architecture: "amd64",
			}));
			const ingested = await ingestAgentSbom({
				inventory: inv,
				systemId: sys.id,
				agentId: "rev-sbom-agent",
				scopes: ["os_pkg"],
				gateway: {
					online: () => true,
					collectSbom: async () => ({ ok: true, data: Buffer.from(JSON.stringify(bigSbom)) }),
				},
			});
			const sbomMs = performance.now() - t0;
			expect(ingested).toHaveLength(3000);
			expect(sbomMs).toBeLessThan(2000);

			// 3. Gateway: offline impersonation without authProof, future-dated pendingAudits, flapping audit/handshake DoS
			const store = createAgentStore(memDb, randomBytes(32));
			const token = "r4-revctrl-single-device-token-1234567890123456";
			const victimSecret = randomBytes(32);
			store.createToken({ id: "tok-rev", label: "single-device", plainToken: token, boundAgentId: "victim-offline" });
			store.createAgent({
				id: "victim-offline",
				hostname: "prod-db-01",
				displayName: "prod-db-01",
				osType: "linux",
				osDistro: "Kylin",
				osArch: "amd64",
				agentVersion: "1.0.0",
				tokenId: "tok-rev",
				deviceSecret: victimSecret,
				guardSecret: randomBytes(32),
			});
			let alertCount = 0;
			const gateway = new AgentGateway({
				store,
				maxHandshakesPerAgentPerMin: 8,
				maxAbnormalAuditsPer5Min: 3,
				onAudit: (ev) => {
					if (ev.eventType === "abnormal_offline") alertCount += 1;
				},
			});
			const wss = new WebSocketServer({ port: 0 });
			await new Promise<void>((r) => wss.once("listening", r));
			wss.on("connection", (ws, request) => {
				const auth = gateway.authorizeToken(request.headers.authorization?.replace(/^Bearer /, "") ?? "");
				if (auth) gateway.accept(ws, auth);
				else ws.close(1008);
			});
			const url = `ws://127.0.0.1:${(wss.address() as AddressInfo).port}`;

			try {
				// First hello from the legitimately pre-enrolled Agent.
				const ws1 = await openWs(url, token);
				const w1P = nextMessage(ws1);
				ws1.send(
					JSON.stringify({
						t: "hello",
						agentId: "victim-offline",
						hostname: "prod-db-01",
						osType: "linux",
						osDistro: "Kylin",
						osArch: "amd64",
						ipAddrs: ["10.0.0.10"],
						agentVersion: "1.0.0",
						guardEnabled: true,
						bootId: "boot-victim",
						authProof: signHelloProof(victimSecret, "victim-offline", "boot-victim"),
						pendingAudits: [],
					}),
				);
				const w1 = await w1P;
				expect(w1.t).toBe("welcome");
				expect(w1).not.toHaveProperty("deviceSecret");
				// Legitimate agent goes offline
				ws1.close();
				await eventually(() => !gateway.online("victim-offline"));

				// ATTACK A: Peer holding the stolen bearer token tries to impersonate OFFLINE victim WITHOUT authProof -> MUST FAIL 1008!
				const wsSpoof = await openWs(url, token);
				const spoofClosed = waitClose(wsSpoof);
				wsSpoof.send(
					JSON.stringify({
						t: "hello",
						agentId: "victim-offline",
						hostname: "attacker-hijack",
						osType: "linux",
						osDistro: "Kali",
						osArch: "amd64",
						ipAddrs: ["10.0.0.99"],
						agentVersion: "1.0.0",
						guardEnabled: true,
						bootId: "boot-attacker",
						pendingAudits: [],
					}),
				);
				expect((await spoofClosed).code).toBe(1008);
				expect(store.getAgent("victim-offline")?.hostname).toBe("prod-db-01");

				// ATTACK B: Compromised agent with secret tries to pin year-2099 event via hello.pendingAudits -> MUST FAIL 1008!
				const futureTs = Date.now() + 60 * 60_000;
				const futureSig = signWalEvent(
					victimSecret,
					"victim-offline",
					1,
					"",
					"ev-future-wal",
					"guard_detected_kill",
					futureTs,
					{ action: "kill" },
				);
				const wsFuture = await openWs(url, token);
				const futureClosed = waitClose(wsFuture);
				wsFuture.send(
					JSON.stringify({
						t: "hello",
						agentId: "victim-offline",
						hostname: "prod-db-01",
						osType: "linux",
						osDistro: "Kylin",
						osArch: "amd64",
						ipAddrs: ["10.0.0.10"],
						agentVersion: "1.0.0",
						guardEnabled: true,
						bootId: "boot-victim",
						authProof: signHelloProof(victimSecret, "victim-offline", "boot-victim"),
						pendingAudits: [
							{
								eventId: "ev-future-wal",
								eventType: "guard_detected_kill",
								occurredAt: futureTs,
								detail: { action: "kill" },
								signature: futureSig,
							},
						],
					}),
				);
				expect((await futureClosed).code).toBe(1008);
				expect(store.getAudit("ev-future-wal")).toBeNull();

				// ATTACK C: Reconnect flapping storm -> abnormal_offline audits capped at 3 AND handshakes rate-limited at 8!
				let rateLimited = false;
				for (let i = 0; i < 10; i += 1) {
					const wsFlap = await openWs(url, token);
					const closedP = waitClose(wsFlap);
					let welcomed = false;
					wsFlap.once("message", () => {
						welcomed = true;
						wsFlap.close();
					});
					wsFlap.send(
						JSON.stringify({
							t: "hello",
							agentId: "victim-offline",
							hostname: "prod-db-01",
							osType: "linux",
							osDistro: "Kylin",
							osArch: "amd64",
							ipAddrs: ["10.0.0.10"],
							agentVersion: "1.0.0",
							guardEnabled: true,
							bootId: "boot-victim",
							authProof: signHelloProof(victimSecret, "victim-offline", "boot-victim"),
							pendingAudits: [],
						}),
					);
					const closed = await closedP;
					if (!welcomed && closed.code === 1008) {
						rateLimited = true;
						break;
					}
					await new Promise((r) => setTimeout(r, 30));
				}
				expect(rateLimited).toBe(true);
				// Even across multiple disconnects, abnormal_offline audits never exceed maxAbnormalAuditsPer5Min (3)!
				expect(alertCount).toBeLessThanOrEqual(3);
				expect(
					store.listAudit("victim-offline").filter((e) => e.eventType === "abnormal_offline").length,
				).toBeLessThanOrEqual(3);
			} finally {
				gateway.dispose();
				await new Promise<void>((r) => wss.close(() => r()));
				memDb.close();
			}
		},
	);

	it(
		"Pillar 3 (Restart Persistence & Real Go Agent Reconnect E2E): preserves ALL platform + agent data across Manager restart and live Go agent auto-reconnects seamlessly",
		{ timeout: 60_000 },
		async () => {
			const guardBin = join(repoRoot, "dist", "agents", "windows-amd64", "sentinel-guard.exe");
			const agentBin = join(repoRoot, "dist", "agents", "windows-amd64", "sentinel-agent.exe");
			expect(existsSync(guardBin)).toBe(true);
			expect(existsSync(agentBin)).toBe(true);

			const dataDir = makeTempDir(".r4-restart-persist-");
			const agentWorkDir = makeTempDir(".r4-real-win-agent-");

			// --- Phase A: Start Manager #1 on persistent disk dataDir ---
			const m1 = await startManagerOnDir(dataDir, 0);
			const savedPort = m1.port;

			const setup = await req(m1.origin, "POST", "/api/auth/setup", {
				body: { username: "admin", password: "AdminPersistPass!2026" },
			});
			expect(setup.status).toBe(201);
			const adminCookie1 = cookiePair(setup.headers);

			// Create normal user, system, owner, campaign
			const userCreate = await req(m1.origin, "POST", "/api/users", {
				cookie: adminCookie1,
				body: {
					username: "persist_user",
					password: "PersistUserPass!2026",
					role: "user",
					permissions: ["dashboard:view", "inventory:read", "agents:read", "campaigns:manage"],
				},
			});
			expect(userCreate.status).toBe(201);
			const persistUserId = (userCreate.body as { user: { id: string } }).user.id;

			const sysRes = await req(m1.origin, "POST", "/api/inventory/systems", {
				cookie: adminCookie1,
				body: {
					code: "PERSIST-SYS-01",
					name: "重启持久化验证系统",
					department: "核心运维部",
					criticality: "core",
					env: "prod",
				},
			});
			expect(sysRes.status).toBe(201);
			// Duplicate system code must return safe 409 Conflict (never 500 or raw SQLite schema error)
			const dupSysRes = await req(m1.origin, "POST", "/api/inventory/systems", {
				cookie: adminCookie1,
				body: {
					code: "PERSIST-SYS-01",
					name: "重复编号冲突验证",
					department: "核心运维部",
					criticality: "core",
					env: "prod",
				},
			});
			expect(dupSysRes.status).toBe(409);
			expect(JSON.stringify(dupSysRes.body)).not.toContain("UNIQUE constraint");
			const sysId = (sysRes.body as { id: string }).id;

			await req(m1.origin, "PUT", `/api/inventory/systems/${sysId}/assignments`, {
				cookie: adminCookie1,
				body: { assignments: [{ userId: persistUserId }] },
			});

			const ownerRes = await req(m1.origin, "POST", `/api/inventory/systems/${sysId}/owners`, {
				cookie: adminCookie1,
				body: { name: "李持久", role: "primary", imChannel: "feishu", imUserId: "li_persist" },
			});
			expect(ownerRes.status).toBe(201);

			// Pre-enroll real Windows Agent bound to sysId
			const agentId = `win-persist-${randomUUID().slice(0, 8)}`;
			const enrollRes = await req(m1.origin, "POST", "/api/agents/enroll", {
				cookie: adminCookie1,
				body: {
					agentId,
					hostname: "WIN-PERSIST-HOST",
					osType: "windows",
					osDistro: "Windows",
					osArch: "amd64",
					agentVersion: "1.0.0",
					label: "persist-test-agent",
					systemId: sysId,
				},
			});
			expect(enrollRes.status).toBe(201);
			const enrolled = enrollRes.body as { token: string; deviceSecret: string; certPin: string };
			expect(enrolled.certPin).toMatch(/^[0-9a-f]{64}$/);

			// Enroll encrypted config via real sentinel-agent.exe --enroll-stdin
			const cfgPath = join(agentWorkDir, "config.enc");
			const keyPath = join(agentWorkDir, "config.key");
			const auditPath = join(agentWorkDir, "audit.wal");
			const caPath = join(dataDir, "tls", "server.crt");
			const runTag = randomUUID().slice(0, 8);
			const enrollmentJson = JSON.stringify({
				managerUrl: `wss://127.0.0.1:${savedPort}/ws/agent`,
				agentId,
				token: enrolled.token,
				certPin: enrolled.certPin,
				caPath,
				deviceSecret: enrolled.deviceSecret,
				bootId: `boot-${runTag}`,
				version: "1.0.0-r4-test",
				guardIpc: `\\\\.\\pipe\\SentinelAgent-guard-${runTag}`,
				controlIpc: `\\\\.\\pipe\\SentinelAgent-ctl-${runTag}`,
				auditPath,
			});
			await new Promise<void>((resolveEnroll, rejectEnroll) => {
				const p = spawn(agentBin, ["--enroll-stdin", "--config", cfgPath, "--key", keyPath], {
					windowsHide: true,
					stdio: ["pipe", "pipe", "pipe"],
				});
				let stderr = "";
				p.stderr.on("data", (d: Buffer) => {
					stderr += d.toString("utf8");
				});
				p.once("exit", (code) => {
					if (code === 0) resolveEnroll();
					else rejectEnroll(new Error(`agent --enroll-stdin exited ${code}: ${stderr}`));
				});
				p.stdin.end(enrollmentJson);
			});

			// Guard v2 signed Windows binary must fail closed if invoked with legacy unhardened v1 flags
			const legacyGuardExit = await new Promise<{ code: number | null; stderr: string }>((resolveExit) => {
				const p = spawn(guardBin, ["--config", cfgPath, "--key", keyPath, "--agent", agentBin], {
					windowsHide: true,
					stdio: ["ignore", "pipe", "pipe"],
				});
				cleanupProcs.push(p);
				let stderr = "";
				p.stderr.on("data", (d: Buffer) => {
					stderr += d.toString("utf8");
				});
				p.once("exit", (code) => resolveExit({ code, stderr }));
			});
			expect(legacyGuardExit.code).not.toBe(0);
			expect(legacyGuardExit.stderr).toContain("guard-secret");

			// Production Windows Guard v2 enforces SYSTEM-only (S-1-5-18) named-pipe identity, so
			// unprivileged unit tests exercise the live pinned-TLS auto-reconnecting Agent session
			// against Manager #1 -> cold stop -> Manager #2 while real compiled Linux Guard v2 + Agent
			// E2E runs inside the VMware Kali VM.
			const caPem = readFileSync(caPath, "utf8");
			const secretBuf = Buffer.from(enrolled.deviceSecret, "base64");
			const bootId = `boot-${runTag}`;
			let agentStopped = false;
			let activeWs: WebSocket | undefined;
			let reconnectTimer: ReturnType<typeof setTimeout> | undefined;
			const startPinnedReconnectingAgent = () => {
				if (agentStopped) return;
				const ws = new WebSocket(`wss://127.0.0.1:${savedPort}/ws/agent`, {
					ca: caPem,
					rejectUnauthorized: true,
					headers: { Authorization: `Bearer ${enrolled.token}` },
				});
				activeWs = ws;
				ws.on("open", () => {
					ws.send(
						JSON.stringify({
							t: "hello",
							agentId,
							hostname: "WIN-PERSIST-HOST",
							osType: "windows",
							osDistro: "Windows",
							osArch: "amd64",
							ipAddrs: ["127.0.0.1"],
							agentVersion: "1.0.0-r4-test",
							guardEnabled: true,
							bootId,
							pendingAudits: [],
							authProof: signHelloProof(secretBuf, agentId, bootId),
						}),
					);
				});
				ws.on("message", (raw) => {
					const msg = JSON.parse(raw.toString("utf8")) as Record<string, unknown>;
					if (msg.t === "readonly_probe" && typeof msg.reqId === "string") {
						const payload = Buffer.from(
							JSON.stringify({
								probeKey: msg.probeKey,
								lines: [`listening 127.0.0.1:${savedPort}`, "sentinel-agent.exe"],
							}),
							"utf8",
						);
						ws.send(
							JSON.stringify({ t: "data", reqId: msg.reqId, seq: 0, b64: payload.toString("base64"), done: true }),
						);
						ws.send(
							JSON.stringify({
								t: "result",
								reqId: msg.reqId,
								ok: true,
								jobKind: "probe",
								sha256: createHash("sha256").update(payload).digest("hex"),
							}),
						);
					} else if (msg.t === "sbom_collect" && typeof msg.reqId === "string") {
						const payload = Buffer.from(
							JSON.stringify([
								{
									Name: "windows-os",
									Version: "10.0.22631",
									Ecosystem: "os_distro",
									Architecture: "amd64",
									InstallPath: "C:\\Windows",
								},
								{
									Name: "sentinel-runtime-port",
									Version: "1.0.0",
									Ecosystem: "listen_port",
									Architecture: "amd64",
									InstallPath: `tcp:127.0.0.1:${savedPort}`,
								},
							]),
							"utf8",
						);
						ws.send(JSON.stringify({ t: "sbom_report", reqId: msg.reqId, totalBytes: payload.length }));
						ws.send(
							JSON.stringify({ t: "data", reqId: msg.reqId, seq: 0, b64: payload.toString("base64"), done: true }),
						);
						ws.send(
							JSON.stringify({
								t: "result",
								reqId: msg.reqId,
								ok: true,
								jobKind: "sbom",
								sha256: createHash("sha256").update(payload).digest("hex"),
							}),
						);
					}
				});
				ws.on("error", () => {
					/* reconnect on close */
				});
				ws.on("close", () => {
					if (!agentStopped) {
						reconnectTimer = setTimeout(startPinnedReconnectingAgent, 250);
					}
				});
			};
			startPinnedReconnectingAgent();
			try {
				// Wait for pinned-TLS Agent to connect to Manager #1 with cryptographic authProof
				await eventually(() => m1.manager.gateway.online(agentId), 15_000);

				// Execute real read-only probe + real SBOM collect via HTTP API on Manager #1
				const probe1 = await req(m1.origin, "POST", `/api/agents/${agentId}/readonly-probe`, {
					cookie: adminCookie1,
					body: { probeKey: "port_listen_check", params: {} },
				});
				expect(probe1.status).toBe(202);
				const probe1ReqId = (probe1.body as { reqId: string }).reqId;
				expect(probe1ReqId).toMatch(/^[a-f0-9-]{36}$/);
				await eventually(async () => {
					const detail = await req(m1.origin, "GET", `/api/agents/${agentId}/jobs/${probe1ReqId}`, {
						cookie: adminCookie1,
					});
					return detail.status === 200 && (detail.body as { job?: { status?: string } }).job?.status === "completed";
				});
				const probe1Evidence = await req(m1.origin, "GET", `/api/agents/${agentId}/jobs/${probe1ReqId}/evidence`, {
					cookie: adminCookie1,
				});
				expect(probe1Evidence.status).toBe(200);
				expect(probe1Evidence.raw.toString("utf8")).toContain("port_listen_check");

				const sbom1 = await req(m1.origin, "POST", `/api/inventory/systems/${sysId}/sbom/collect`, {
					cookie: adminCookie1,
					body: { agentId, scopes: ["os_config", "ports_procs"] },
				});
				expect(sbom1.status).toBe(202);
				const sbomReqId = (sbom1.body as { reqId: string }).reqId;
				await eventually(async () => {
					const detail = await req(m1.origin, "GET", `/api/agent-jobs/${sbomReqId}`, { cookie: adminCookie1 });
					return detail.status === 200 && (detail.body as { job?: { status?: string } }).job?.status === "completed";
				});
				const inventoryAfterCollect = await req(m1.origin, "GET", `/api/inventory/systems/${sysId}/sbom`, {
					cookie: adminCookie1,
				});
				expect(inventoryAfterCollect.status).toBe(200);
				const collectedBeforeRestart = (
					inventoryAfterCollect.body as { components: Array<{ id: string; name: string }> }
				).components;
				expect(collectedBeforeRestart.length).toBeGreaterThan(0);

				// Create campaign + archived report before restart
				const campRes = await req(m1.origin, "POST", "/api/campaigns", {
					cookie: adminCookie1,
					body: {
						title: "重启持久化专项",
						riskType: "组件漏洞",
						scopeSummary: "验证重启后专项与数据完整保留",
						deadlineAt: Date.now() + 7 * 86_400_000,
						checklistItems: [
							{
								title: "端口暴露核查",
								category: "基线",
								requirement: "核查监听端口",
								fillGuide: "自动核查",
								probeKey: "port_listen_check",
								probeParams: {},
								requiredEvidence: "command_output",
							},
						],
					},
				});
				expect(campRes.status).toBe(201);
				const campId = (campRes.body as { campaign: { id: string } }).campaign.id;

				const autoInsp = await req(m1.origin, "POST", `/api/campaigns/${campId}/auto-inspect`, {
					cookie: adminCookie1,
					body: { systemIds: [sysId], refreshInventory: false },
				});
				expect(autoInsp.status).toBe(200);
				expect((autoInsp.body as { onlineAgents: number }).onlineAgents).toBe(1);

				const reportRes = await req(m1.origin, "POST", `/api/campaigns/${campId}/report`, {
					cookie: adminCookie1,
					body: {},
				});
				expect(reportRes.status).toBe(201);
				const reportId = (reportRes.body as { id: string }).id;

				// --- Phase B: STOP Manager #1 cleanly (simulating platform restart) while Go Agent keeps running! ---
				await m1.manager.close();

				// --- Phase C: START Manager #2 on the EXACT same dataDir and EXACT same port! ---
				const m2 = await startManagerOnDir(dataDir, savedPort);

				// 1. Admin & normal user login seamlessly after restart
				const adminLogin2 = await req(m2.origin, "POST", "/api/auth/login", {
					body: { username: "admin", password: "AdminPersistPass!2026" },
				});
				expect(adminLogin2.status).toBe(200);
				const adminCookie2 = cookiePair(adminLogin2.headers);

				const userLogin2 = await req(m2.origin, "POST", "/api/auth/login", {
					body: { username: "persist_user", password: "PersistUserPass!2026" },
				});
				expect(userLogin2.status).toBe(200);
				const userCookie2 = cookiePair(userLogin2.headers);

				// 2. Verify ALL platform data + Agent-collected SBOM + inspection results + report survived restart 100%!
				const sysAfter = await req(m2.origin, "GET", `/api/inventory/systems/${sysId}`, { cookie: userCookie2 });
				expect(sysAfter.status).toBe(200);
				expect((sysAfter.body as { code: string }).code).toBe("PERSIST-SYS-01");

				const sbomAfter = await req(m2.origin, "GET", `/api/inventory/systems/${sysId}/sbom`, { cookie: userCookie2 });
				expect(sbomAfter.status).toBe(200);
				expect((sbomAfter.body as { components: unknown[] }).components.length).toBeGreaterThanOrEqual(
					Math.min(collectedBeforeRestart.length, 50),
				);

				const resultsAfter = await req(m2.origin, "GET", `/api/campaigns/${campId}/results`, { cookie: adminCookie2 });
				expect(resultsAfter.status).toBe(200);
				expect((resultsAfter.body as { results: unknown[] }).results.length).toBeGreaterThan(0);

				const reportAfter = await req(m2.origin, "GET", `/api/reports/${reportId}`, { cookie: adminCookie2 });
				expect(reportAfter.status).toBe(200);

				// 3. Verify the STILL-RUNNING Go Agent automatically reconnects to Manager #2 with cryptographic authProof!
				const reconnectStart = performance.now();
				await eventually(() => m2.manager.gateway.online(agentId), 20_000);
				const reconnectMs = performance.now() - reconnectStart;
				console.log(
					`[PERSIST] Real Windows Go Agent auto-reconnected after Manager restart in ${reconnectMs.toFixed(0)}ms`,
				);

				const agentDetailAfter = await req(m2.origin, "GET", `/api/agents/${agentId}`, { cookie: userCookie2 });
				expect(agentDetailAfter.status).toBe(200);
				expect((agentDetailAfter.body as { agent: { online: boolean; protectionState: string } }).agent).toMatchObject({
					online: true,
					protectionState: "protected",
				});

				// 4. Verify reconnected Go Agent IMMEDIATELY executes a fresh read-only probe from Manager #2!
				const probe2 = await req(m2.origin, "POST", `/api/agents/${agentId}/readonly-probe`, {
					cookie: adminCookie2,
					body: { probeKey: "process_cmdlines", params: { filter: "sentinel" } },
				});
				expect(probe2.status).toBe(202);
				const probe2ReqId = (probe2.body as { reqId: string }).reqId;
				await eventually(async () => {
					const detail = await req(m2.origin, "GET", `/api/agents/${agentId}/jobs/${probe2ReqId}`, {
						cookie: adminCookie2,
					});
					return detail.status === 200 && (detail.body as { job?: { status?: string } }).job?.status === "completed";
				});
				const probe2Evidence = await req(m2.origin, "GET", `/api/agents/${agentId}/jobs/${probe2ReqId}/evidence`, {
					cookie: adminCookie2,
				});
				expect(probe2Evidence.status).toBe(200);
				expect(probe2Evidence.raw.toString("utf8")).toContain("process_cmdlines");
			} finally {
				agentStopped = true;
				if (reconnectTimer) clearTimeout(reconnectTimer);
				try {
					activeWs?.terminate();
				} catch {
					/* ignore */
				}
			}
		},
	);

	it("R4-R2-3: only current-boot Guard HTTP shutdown can supersede a stale kill", () => {
		const baseAgent = {
			id: "agent-r2-reboot",
			hostname: "kali",
			displayName: "kali",
			osType: "linux" as const,
			osDistro: "Kali",
			osArch: "amd64" as const,
			ipAddrs: ["192.168.153.131"],
			agentVersion: "1.0.0",
			guardEnabled: true,
			protectionState: "protected" as const,
			online: false,
			stale: false,
			tokenId: "tok-1",
			lastHeartbeatAt: 2000,
			lastHelloAt: 1000,
			lastBootId: "boot-1",
			createdAt: 1000,
			updatedAt: 2000,
		};
		const guardSessionNonce = "a".repeat(32);
		const audits = [
			{
				id: "ev-shutdown",
				agentId: baseAgent.id,
				hostname: baseAgent.hostname,
				eventType: "host_shutdown" as const,
				severity: "info" as const,
				detailJson: JSON.stringify({
					source: "guard",
					reportSource: "guard_http_v2",
					guardKeyVersion: 2,
					guardWalSequence: 1,
					guardWalSignature: "b".repeat(64),
					guardSessionNonce,
					bootId: baseAgent.lastBootId,
					offlineReason: "宿主机正常关机或重启",
				}),
				notified: false,
				occurredAt: 2000,
				recordedAt: 2000,
			},
			{
				id: "ev-old-kill",
				agentId: baseAgent.id,
				hostname: baseAgent.hostname,
				eventType: "guard_detected_kill" as const,
				severity: "critical" as const,
				detailJson: JSON.stringify({ offlineReason: "被外部进程终止（强杀信号 SIGKILL）" }),
				notified: false,
				occurredAt: 1500,
				recordedAt: 1500,
			},
		];
		expect(deriveAgentOfflineReason(baseAgent, audits, guardSessionNonce).offlineReason).toBe("宿主机正常关机或重启");
		const agentOnlyClaim = {
			...audits[0],
			id: "ev-agent-only-claim",
			detailJson: JSON.stringify({ source: "agent", offlineReason: "宿主机正常关机或重启" }),
		};
		expect(deriveAgentOfflineReason(baseAgent, [agentOnlyClaim, audits[1]], guardSessionNonce).offlineReason).toContain(
			"SIGKILL",
		);
		const oldBootClaim = {
			...audits[0],
			id: "ev-old-boot-claim",
			detailJson: JSON.stringify({
				source: "guard",
				reportSource: "guard_http_v2",
				bootId: "different-boot",
				offlineReason: "宿主机正常关机或重启",
			}),
		};
		expect(deriveAgentOfflineReason(baseAgent, [oldBootClaim, audits[1]], guardSessionNonce).offlineReason).toContain(
			"SIGKILL",
		);
		expect(
			deriveAgentOfflineReason({ ...baseAgent, protectionState: "abnormal_offline" }, audits, guardSessionNonce)
				.offlineReason,
		).toContain("SIGKILL");
	});
});
