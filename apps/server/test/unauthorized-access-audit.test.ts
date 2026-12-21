import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { request as httpsRequest, type IncomingHttpHeaders } from "node:https";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { WebSocket } from "ws";
import { parseServerConfig } from "../src/config.js";
import { openDatabase } from "../src/db.js";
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

interface Fixture {
	dir: string;
	manager: ManagerInstance;
	origin: string;
	gateToken: string | null;
}

const fixtures: Fixture[] = [];

function removeFixtureDir(dir: string): void {
	if (!existsSync(dir)) return;
	const actual = realpathSync(dir);
	if (!actual.startsWith(`${realpathSync(repoRoot)}${sep}`)) {
		throw new Error("Refusing to remove external test directory");
	}
	rmSync(actual, { recursive: true, force: true });
}

const stubLlm: StructuredLlm = {
	async complete(_role, schema) {
		return schema.parse({
			title: "专项漏洞核查通知",
			riskTypes: ["组件漏洞"],
			scopeDescription: "全网中间件核查",
			affectedProducts: [{ name: "apache-tomcat", versionConstraint: "<9.0.85", keywords: ["tomcat"] }],
			deadlineAt: new Date(Date.now() + 7 * 86_400_000).toISOString(),
			checklistItems: [
				{
					title: "核查 Tomcat 版本",
					category: "组件安全",
					requirement: "排查并升级低于 9.0.85 的版本",
					fillGuide: "提交版本号截图",
					requiredEvidence: "text",
				},
			],
		});
	},
};

async function startFixture(options: { gateToken?: string | null; withDownloads?: boolean } = {}): Promise<Fixture> {
	const dir = mkdtempSync(join(repoRoot, ".unauth-audit-"));
	let manager: ManagerInstance | undefined;
	try {
		const args = options.gateToken ? [] : ["--no-gate"];
		const config = parseServerConfig(args, { SENTINEL_DATA_DIR: dir });
		config.gateToken = options.gateToken ?? null;
		config.port = 0;
		config.host = "127.0.0.1";
		config.webuiDist = join(dir, "webui");
		mkdirSync(config.webuiDist, { recursive: true });
		writeFileSync(join(config.webuiDist, "index.html"), "<!doctype html><title>Test</title>");
		writeFileSync(join(config.webuiDist, "fill.html"), "<!doctype html><title>Fill</title>");
		if (options.withDownloads) {
			config.downloadsDir = join(dir, "downloads");
			mkdirSync(config.downloadsDir, { recursive: true });
			writeFileSync(
				join(config.downloadsDir, "windows-amd64.zip"),
				Buffer.from(`PK\x05\x06${"\0".repeat(18)}`, "binary"),
			);
		}
		manager = createManagerServer(config, { llm: stubLlm });
		const { port } = await manager.listen();
		const value = { dir, manager, origin: `https://127.0.0.1:${port}`, gateToken: options.gateToken ?? null };
		fixtures.push(value);
		return value;
	} catch (error) {
		try {
			await manager?.close();
		} finally {
			removeFixtureDir(dir);
		}
		throw error;
	}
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
		let phase: "connecting" | "reading" = "connecting";
		const request = httpsRequest(
			{
				hostname: base.hostname,
				port: base.port,
				path,
				method,
				rejectUnauthorized: false,
				agent: false,
				headers,
			},
			(response) => {
				phase = "reading";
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
			reject(
				new Error(`${method} ${path} ${phase} reusedSocket=${request.reusedSocket}: ${err.message}`, { cause: err }),
			);
		});
		if (payload) request.write(payload);
		request.end();
	});
}

async function openWs(
	origin: string,
	path: string,
	headers: Record<string, string> = {},
): Promise<{ ok: true; ws: WebSocket } | { ok: false; statusCode: number | undefined }> {
	const wsOrigin = origin.replace(/^https:/, "wss:");
	return await new Promise((resolveResult) => {
		const ws = new WebSocket(`${wsOrigin}${path}`, {
			rejectUnauthorized: false,
			headers: { origin, ...headers },
		});
		ws.once("open", () => resolveResult({ ok: true, ws }));
		ws.once("unexpected-response", (_req, res) => {
			ws.terminate();
			resolveResult({ ok: false, statusCode: res.statusCode });
		});
		ws.once("error", () => {
			resolveResult({ ok: false, statusCode: undefined });
		});
	});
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

describe("Exhaustive unauthorized-access audit (unauthenticated + two normal users)", () => {
	it(
		"blocks unauthenticated, forged, logged-out, and disabled-user access across EVERY protected endpoint & WS",
		{ timeout: 30_000 },
		async () => {
			const f = await startFixture({ withDownloads: true });
			const setup = await req(f.origin, "POST", "/api/auth/setup", {
				body: { username: "admin", password: "AdminStrongPassword!2026" },
			});
			expect(setup.status).toBe(201);
			const adminCookie = cookiePair(setup.headers);

			// Create a normal user, log in, then log out & test revoked cookie
			const created = await req(f.origin, "POST", "/api/users", {
				cookie: adminCookie,
				body: {
					username: "temp_unauth_user",
					password: "TempUserPass!2026",
					role: "user",
					permissions: ["dashboard:view", "inventory:read"],
				},
			});
			expect(created.status).toBe(201);
			const userId = (created.body as { user: { id: string } }).user.id;
			const loginRes = await req(f.origin, "POST", "/api/auth/login", {
				body: { username: "temp_unauth_user", password: "TempUserPass!2026" },
			});
			expect(loginRes.status).toBe(200);
			const userCookie = cookiePair(loginRes.headers);
			expect((await req(f.origin, "GET", "/api/dashboard/summary", { cookie: userCookie })).status).toBe(200);

			// Logout immediately revokes session server-side
			expect((await req(f.origin, "POST", "/api/auth/logout", { cookie: userCookie })).status).toBe(200);
			expect((await req(f.origin, "GET", "/api/dashboard/summary", { cookie: userCookie })).status).toBe(401);

			// Re-login, then admin disables account -> existing cookie immediately fails 401
			const login2 = await req(f.origin, "POST", "/api/auth/login", {
				body: { username: "temp_unauth_user", password: "TempUserPass!2026" },
			});
			const cookie2 = cookiePair(login2.headers);
			expect(
				(await req(f.origin, "PATCH", `/api/users/${userId}`, { cookie: adminCookie, body: { enabled: false } }))
					.status,
			).toBe(200);
			expect((await req(f.origin, "GET", "/api/dashboard/summary", { cookie: cookie2 })).status).toBe(401);

			// Probe EVERY protected HTTP route without auth -> MUST return 401
			const protectedRoutes: Array<[string, string, unknown?]> = [
				["POST", "/api/auth/logout", {}],
				["GET", "/api/users"],
				["POST", "/api/users", { username: "x", password: "X".repeat(16), role: "user" }],
				["PATCH", `/api/users/${userId}`, { enabled: true }],
				["DELETE", `/api/users/${userId}`],
				["GET", "/api/dashboard/summary"],
				["GET", "/api/models"],
				[
					"PUT",
					"/api/models",
					{ version: 1, models: [], roles: { extractor: null, matcher: null, triage: null, reporter: null } },
				],
				["POST", "/api/models/test", { modelIdRef: "x" }],
				["GET", "/api/settings/im"],
				["PUT", "/api/settings/im", { webhooks: [], apps: [] }],
				["GET", "/api/agents"],
				["GET", "/api/agents/agent-1"],
				["POST", "/api/agents/enroll", {}],
				["GET", "/api/agents/tokens"],
				["POST", "/api/agents/tokens", { label: "t" }],
				["POST", "/api/agents/tokens/tok-1/revoke", {}],
				["POST", "/api/agents/agent-1/sbom", { scopes: ["os_pkg"] }],
				["POST", "/api/agents/agent-1/readonly-probe", { probeKey: "process_cmdlines", params: {} }],
				["POST", "/api/agents/agent-1/ack-abnormal", {}],
				["POST", "/api/agents/agent-1/exit-approve", { reason: "x" }],
				["POST", "/api/agents/agent-1/offline-code", { reason: "x", challenge: "ABCDEF" }],
				["GET", "/api/agents/audits"],
				["GET", "/api/agents/audits/export"],
				["GET", "/api/agents/manual"],
				["POST", "/api/agents/v1/abnormal-exit", {}],
				["GET", "/api/agents/v1/downloads/windows-amd64"],
				["GET", "/api/inventory/assignable"],
				["GET", "/api/inventory/issues"],
				["GET", "/api/inventory/sbom-template"],
				["GET", "/api/inventory/export"],
				["GET", "/api/inventory/systems"],
				["POST", "/api/inventory/systems", { code: "S1", name: "S1" }],
				["GET", "/api/inventory/systems/sys-1"],
				["PATCH", "/api/inventory/systems/sys-1", { name: "S2" }],
				["DELETE", "/api/inventory/systems/sys-1"],
				["GET", "/api/inventory/systems/sys-1/assignments"],
				["PUT", "/api/inventory/systems/sys-1/assignments", { assignments: [] }],
				["GET", "/api/inventory/systems/sys-1/owners"],
				["POST", "/api/inventory/systems/sys-1/owners", { name: "O", imChannel: "feishu", imUserId: "u" }],
				["GET", "/api/inventory/systems/sys-1/assets"],
				["POST", "/api/inventory/systems/sys-1/assets", { hostname: "h" }],
				["GET", "/api/inventory/systems/sys-1/sbom"],
				["POST", "/api/inventory/systems/sys-1/sbom", { bomFormat: "CycloneDX", components: [] }],
				["POST", "/api/inventory/systems/sys-1/sbom/collect", { agentId: "a1" }],
				["GET", "/api/inventory/owners/o1"],
				["PATCH", "/api/inventory/owners/o1", { name: "O2" }],
				["DELETE", "/api/inventory/owners/o1"],
				["GET", "/api/inventory/assets/a1"],
				["PATCH", "/api/inventory/assets/a1", { hostname: "h2" }],
				["DELETE", "/api/inventory/assets/a1"],
				["GET", "/api/inventory/components/c1"],
				["DELETE", "/api/inventory/components/c1"],
				["GET", "/api/rules"],
				["POST", "/api/rules", { category: "c", title: "t", description: "d", probeKey: null, tags: [] }],
				["GET", "/api/rules/r1"],
				["DELETE", "/api/rules/r1"],
				["POST", "/api/rules/sync-from-notices", {}],
				["POST", "/api/rules/import-bundle", {}],
				["GET", "/api/notices"],
				["POST", "/api/notices", {}],
				["GET", "/api/notices/n1"],
				["GET", "/api/campaigns"],
				["POST", "/api/campaigns", {}],
				["GET", "/api/campaigns/c1"],
				["POST", "/api/campaigns/c1/match", {}],
				["GET", "/api/campaigns/c1/matches"],
				["POST", "/api/campaigns/c1/matches/m1/decision", { decision: "confirmed_in" }],
				["POST", "/api/campaigns/c1/dispatch", { systemId: "sys-1" }],
				["GET", "/api/campaigns/c1/dispatches"],
				["GET", "/api/campaigns/c1/results"],
				["POST", "/api/campaigns/c1/triage", {}],
				["GET", "/api/campaigns/c1/ledger"],
				["POST", "/api/campaigns/c1/report", {}],
				["POST", "/api/results/res-1/finalize", { verdict: "hit" }],
				["GET", "/api/dispatches/d1/evidence/00000000-0000-0000-0000-000000000000"],
				["GET", "/api/reports"],
				["GET", "/api/reports/rep-1"],
				["PATCH", "/api/reports/rep-1", { title: "x" }],
				["GET", "/api/reports/rep-1/export?format=docx"],
				["POST", "/api/reports/rep-1/export", { format: "docx" }],
				["GET", "/api/remediation"],
				["GET", "/api/remediation/progress"],
				["GET", "/api/remediation/queue"],
				["POST", "/api/remediation/scan", {}],
				["GET", "/api/remediation/t1"],
				["POST", "/api/remediation/t1/submit", { ownerId: "o1", note: "done" }],
				["POST", "/api/remediation/t1/dispute", { ownerId: "o1", reason: "fp" }],
				["POST", "/api/remediation/t1/escalate", { reason: "esc" }],
				["POST", "/api/remediation/t1/retest", {}],
				["POST", "/api/remediation/t1/finalize", { verdict: "verified_closed", reason: "ok" }],
				["POST", "/api/remediation/t1/resolve", { verdict: "open", reason: "ok" }],
			];

			for (const [method, path, body] of protectedRoutes) {
				const res = await req(f.origin, method, path, body !== undefined ? { body } : {});
				expect(res.status, `Unauthenticated ${method} ${path} should be 401`).toBe(401);
			}

			// Unauthenticated WebSockets must be rejected
			const wsConsole = await openWs(f.origin, "/ws/console");
			expect(wsConsole.ok).toBe(false);
			const wsAgent = await openWs(f.origin, "/ws/agent");
			expect(wsAgent.ok).toBe(false);
			expect(wsAgent.statusCode).toBe(401);

			// Protocol-relative //api/users must NOT bypass /api/ handling into 200 static page
			const doubleSlash = await req(f.origin, "GET", "//api/users");
			expect(doubleSlash.status).not.toBe(200);
		},
	);

	it(
		"detects horizontal & vertical unauthorized access gaps between two normal users across campaigns, notices, dashboard, components, reports, downloads & WS",
		{ timeout: 30_000 },
		async () => {
			const f = await startFixture({ gateToken: "GateSecretToken2026XYZ", withDownloads: true });
			// Unlock gate cookie
			const gateRes = await req(f.origin, "GET", "/GateSecretToken2026XYZ");
			expect(gateRes.status).toBe(302);
			const gateCookie = cookiePair(gateRes.headers);

			const setup = await req(f.origin, "POST", "/api/auth/setup", {
				cookie: gateCookie,
				body: { username: "admin", password: "AdminStrongPassword!2026" },
			});
			expect(setup.status).toBe(201);
			const adminCookie = `${gateCookie}; ${cookiePair(setup.headers)}`;

			// Seed two systems + owners + agents + components
			const sysA = (
				(
					await req(f.origin, "POST", "/api/inventory/systems", {
						cookie: adminCookie,
						body: { code: "UA-SYS-A", name: "财务核心系统A", department: "财务部", criticality: "core", env: "prod" },
					})
				).body as { id: string }
			).id;
			const sysB = (
				(
					await req(f.origin, "POST", "/api/inventory/systems", {
						cookie: adminCookie,
						body: {
							code: "UA-SYS-B",
							name: "营销门户系统B",
							department: "营销部",
							criticality: "important",
							env: "prod",
						},
					})
				).body as { id: string }
			).id;

			const ownerA = (
				(
					await req(f.origin, "POST", `/api/inventory/systems/${sysA}/owners`, {
						cookie: adminCookie,
						body: { name: "赵财务", role: "primary", imChannel: "feishu", imUserId: "ou_fin_a" },
					})
				).body as { id: string }
			).id;
			const ownerB = (
				(
					await req(f.origin, "POST", `/api/inventory/systems/${sysB}/owners`, {
						cookie: adminCookie,
						body: { name: "钱营销", role: "primary", imChannel: "feishu", imUserId: "ou_mkt_b" },
					})
				).body as { id: string }
			).id;

			await req(f.origin, "POST", "/api/agents/enroll", {
				cookie: adminCookie,
				body: {
					agentId: "ua-agent-a",
					hostname: "fin-host-a",
					label: "TokenA",
					osType: "linux",
					osDistro: "Ubuntu 24.04",
					osArch: "amd64",
					agentVersion: "1.0.0",
					systemId: sysA,
				},
			});
			await req(f.origin, "POST", "/api/agents/enroll", {
				cookie: adminCookie,
				body: {
					agentId: "ua-agent-b",
					hostname: "mkt-host-b",
					label: "TokenB",
					osType: "linux",
					osDistro: "Ubuntu 24.04",
					osArch: "amd64",
					agentVersion: "1.0.0",
					systemId: sysB,
				},
			});

			const db = openDatabase(join(f.dir, "sentinel.db"));
			let compA1 = "";
			let compA2 = "";
			let compB1 = "";
			let cmpOnlyA = "";
			try {
				const inv = createInventoryStore(db);
				const insp = createInspectionStore(db);
				compA1 = inv.createComponent({
					systemId: sysA,
					agentId: "ua-agent-a",
					source: "manual",
					ecosystem: "maven",
					name: "apache-tomcat",
					version: "9.0.80",
				}).id;
				compA2 = inv.createComponent({
					systemId: sysA,
					agentId: "ua-agent-a",
					source: "manual",
					ecosystem: "maven",
					name: "secret-internal-lib",
					version: "2.1.0",
				}).id;
				compB1 = inv.createComponent({
					systemId: sysB,
					agentId: "ua-agent-b",
					source: "manual",
					ecosystem: "rpm",
					name: "nginx",
					version: "1.24.0",
				}).id;

				f.manager.store.appendAudit({
					agentId: "ua-agent-a",
					hostname: "fin-host-a",
					eventType: "abnormal_exit_attempt",
					severity: "critical",
					detailJson: JSON.stringify({ signalOrAction: "SIGKILL" }),
					occurredAt: Date.now(),
				});

				const now = Date.now();
				const cA = insp.campaigns.create({
					id: "cmp-only-sys-a",
					notice_id: null,
					title: "财务部机密专项A",
					risk_type: "高危漏洞",
					scope_summary: "仅财务部核心系统A可见",
					deadline_at: now + 86_400_000,
					status: "collecting",
					created_by: "admin",
					created_at: now - 1000,
					updated_at: now - 1000,
				});
				cmpOnlyA = cA.id;
				const chk = insp.checklistItems.create({
					id: "chk-a-1",
					campaign_id: cA.id,
					seq: 1,
					category: "组件核查",
					title: "检查 Tomcat 版本",
					requirement: "升级至 9.0.85+",
					fill_guide: "截图",
					mapped_rule_id: null,
					probe_key: null,
					probe_params_json: "{}",
					required_evidence: "text",
				});
				insp.impactMatches.create({
					id: "match-only-sys-a",
					campaign_id: cA.id,
					system_id: sysA,
					match_mode: "deterministic_sbom",
					confidence: 0.96,
					matched_components: "[]",
					reason: "命中财务部 Tomcat",
					operator_decision: "confirmed_in",
					updated_at: now,
				});
				const dA = insp.dispatches.create({
					id: "disp-only-sys-a",
					campaign_id: cA.id,
					system_id: sysA,
					owner_id: ownerA,
					agent_id: "ua-agent-a",
					fill_token_hash: "c".repeat(64),
					dispatch_channel: "im_and_agent",
					im_status: "sent",
					im_error: null,
					agent_job_status: "done",
					fill_status: "submitted",
					sent_at: now,
					submitted_at: now,
					deadline_at: now + 86_400_000,
				});
				const rA = insp.results.create({
					id: "res-only-sys-a",
					campaign_id: cA.id,
					dispatch_id: dA.id,
					system_id: sysA,
					checklist_item_id: chk.id,
					source_type: "merged",
					verdict: "hit",
					evidence_text: "tomcat 9.0.80 hit",
					evidence_files: "[]",
					ai_triage_flag: "verified",
					ai_triage_reason: "命中",
					ai_triage_confidence: 0.95,
					human_verdict: "hit",
					human_reviewer: "admin",
					created_at: now,
					updated_at: now,
				});
				insp.remediationTasks.create({
					id: "task-only-sys-a",
					campaign_id: cA.id,
					result_id: rA.id,
					system_id: sysA,
					owner_id: ownerA,
					title: "财务部 Tomcat 紧急升级",
					severity: "critical",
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
				});
			} finally {
				db.close();
			}

			// Create Normal User A (assigned sysA with ONLY compA1, plus inventory:delete & dashboard:view & campaigns:manage & reports:write)
			const createA = await req(f.origin, "POST", "/api/users", {
				cookie: adminCookie,
				body: {
					username: "audit_user_a",
					displayName: "普通用户A",
					password: "AuditUserAPass!2026",
					role: "user",
					permissions: [
						"dashboard:view",
						"inventory:read",
						"inventory:delete",
						"campaigns:manage",
						"reports:read",
						"reports:write",
					],
					assignedSystemIds: [sysA],
					assignedComponentIds: [compA1],
				},
			});
			// Create Normal User B (assigned ONLY sysB, broad ops perms: campaigns:manage, triage:manage, remediation:read, reports:read/write, agents:read)
			const createB = await req(f.origin, "POST", "/api/users", {
				cookie: adminCookie,
				body: {
					username: "audit_user_b",
					displayName: "普通用户B",
					password: "AuditUserBPass!2026",
					role: "user",
					permissions: [
						"dashboard:view",
						"inventory:read",
						"campaigns:manage",
						"triage:manage",
						"remediation:read",
						"reports:read",
						"reports:write",
						"agents:read",
					],
					assignedSystemIds: [sysB],
				},
			});
			// Create Minimal User C (ONLY dashboard:view, NO agents/audits/remediation/inventory permissions)
			const createC = await req(f.origin, "POST", "/api/users", {
				cookie: adminCookie,
				body: {
					username: "audit_user_c",
					displayName: "最小权限用户C",
					password: "AuditUserCPass!2026",
					role: "user",
					permissions: ["dashboard:view"],
					assignedSystemIds: [sysA],
				},
			});
			// Create Zero-Permission User D (permissions: [])
			const createD = await req(f.origin, "POST", "/api/users", {
				cookie: adminCookie,
				body: {
					username: "audit_user_d",
					displayName: "零权限用户D",
					password: "AuditUserDPass!2026",
					role: "user",
					permissions: [],
					assignedSystemIds: [sysA],
				},
			});
			expect(createA.status).toBe(201);
			expect(createB.status).toBe(201);
			expect(createC.status).toBe(201);
			expect(createD.status).toBe(201);
			const userAId = (createA.body as { user: { id: string } }).user.id;
			const userBId = (createB.body as { user: { id: string } }).user.id;

			const loginA = await req(f.origin, "POST", "/api/auth/login", {
				cookie: gateCookie,
				body: { username: "audit_user_a", password: "AuditUserAPass!2026" },
			});
			const loginB = await req(f.origin, "POST", "/api/auth/login", {
				cookie: gateCookie,
				body: { username: "audit_user_b", password: "AuditUserBPass!2026" },
			});
			const loginC = await req(f.origin, "POST", "/api/auth/login", {
				cookie: gateCookie,
				body: { username: "audit_user_c", password: "AuditUserCPass!2026" },
			});
			const loginD = await req(f.origin, "POST", "/api/auth/login", {
				cookie: gateCookie,
				body: { username: "audit_user_d", password: "AuditUserDPass!2026" },
			});
			const sessionOnlyB = cookiePair(loginB.headers);
			const cookieA = `${gateCookie}; ${cookiePair(loginA.headers)}`;
			const cookieB = `${gateCookie}; ${sessionOnlyB}`;
			const cookieC = `${gateCookie}; ${cookiePair(loginC.headers)}`;
			const cookieD = `${gateCookie}; ${cookiePair(loginD.headers)}`;

			// --- [V1] User B (assigned ONLY sysB) MUST NOT see Admin's sysA-only campaign or User A's private campaign! ---
			const userACampRes = await req(f.origin, "POST", "/api/campaigns", {
				cookie: cookieA,
				body: {
					title: "用户A私有排查专项",
					riskType: "组件漏洞",
					scopeSummary: "仅用户A可见",
					deadlineAt: Date.now() + 86_400_000,
					checklistItems: [
						{
							title: "核查项A",
							category: "基线",
							requirement: "检查",
							fillGuide: "填写",
							requiredEvidence: "text",
						},
					],
				},
			});
			expect(userACampRes.status).toBe(201);
			const userACampId = (userACampRes.body as { campaign: { id: string } }).campaign.id;

			const bCampaignList = await req(f.origin, "GET", "/api/campaigns", { cookie: cookieB });
			expect(bCampaignList.status).toBe(200);
			const bCampIds = (bCampaignList.body as { campaigns: Array<{ id: string }> }).campaigns.map((c) => c.id);
			expect(bCampIds).not.toContain(cmpOnlyA);
			expect(bCampIds).not.toContain(userACampId);
			expect((await req(f.origin, "GET", `/api/campaigns/${cmpOnlyA}`, { cookie: cookieB })).status).toBe(403);
			expect((await req(f.origin, "GET", `/api/campaigns/${userACampId}`, { cookie: cookieB })).status).toBe(403);

			// --- [V2] Campaign sub-routes MUST reject User B accessing sysA-only or User A's campaign (403, no existence oracle!) ---
			expect(
				(await req(f.origin, "POST", `/api/campaigns/${userACampId}/match`, { cookie: cookieB, body: {} })).status,
			).toBe(403);
			expect((await req(f.origin, "GET", `/api/campaigns/${cmpOnlyA}/matches`, { cookie: cookieB })).status).toBe(403);
			expect(
				(
					await req(f.origin, "POST", `/api/campaigns/${cmpOnlyA}/dispatch`, {
						cookie: cookieB,
						body: { systemId: sysB },
					})
				).status,
			).toBe(403);
			expect((await req(f.origin, "GET", `/api/campaigns/${cmpOnlyA}/dispatches`, { cookie: cookieB })).status).toBe(
				403,
			);
			expect((await req(f.origin, "GET", `/api/campaigns/${cmpOnlyA}/results`, { cookie: cookieB })).status).toBe(403);
			expect(
				(await req(f.origin, "POST", `/api/campaigns/${cmpOnlyA}/triage`, { cookie: cookieB, body: {} })).status,
			).toBe(403);
			expect((await req(f.origin, "GET", `/api/campaigns/${cmpOnlyA}/ledger`, { cookie: cookieB })).status).toBe(403);
			expect(
				(await req(f.origin, "POST", `/api/campaigns/${cmpOnlyA}/report`, { cookie: cookieB, body: {} })).status,
			).toBe(403);
			// Non-existent campaign also returns 403 for normal user (no 404 vs 403 existence oracle)
			expect(
				(await req(f.origin, "GET", "/api/campaigns/nonexistent-cmp-999/ledger", { cookie: cookieB })).status,
			).toBe(403);

			// --- [V3] Notices: User A uploads a notice WITHOUT rules:write -> MUST NOT mutate check_rules, MUST NOT leak storage_path, and User B MUST NOT read/use it! ---
			const rulesBefore = (
				(await req(f.origin, "GET", "/api/rules", { cookie: adminCookie })).body as { rules: unknown[] }
			).rules.length;
			const uploadNoticeA = await req(f.origin, "POST", "/api/notices", {
				cookie: cookieA,
				headers: { "x-filename": "secret-fin-notice.txt", "content-type": "text/plain" },
				rawBody: Buffer.from("财务部机密排查通知：请排查 apache-tomcat < 9.0.85", "utf8"),
			});
			expect(uploadNoticeA.status).toBe(201);
			expect(JSON.stringify(uploadNoticeA.body)).not.toContain("storage_path");
			const noticeAId = (uploadNoticeA.body as { record: { id: string } }).record.id;
			const rulesAfter = (
				(await req(f.origin, "GET", "/api/rules", { cookie: adminCookie })).body as { rules: unknown[] }
			).rules.length;
			expect(rulesAfter).toBe(rulesBefore);

			// User B MUST NOT see User A's notice in list, detail, dashboard, or reference it when creating a campaign
			const bNotices = (await req(f.origin, "GET", "/api/notices", { cookie: cookieB })).body as {
				notices: Array<{ id: string }>;
			};
			expect(bNotices.notices.map((n) => n.id)).not.toContain(noticeAId);
			expect((await req(f.origin, "GET", `/api/notices/${noticeAId}`, { cookie: cookieB })).status).toBe(403);
			expect(
				(
					await req(f.origin, "POST", "/api/campaigns", {
						cookie: cookieB,
						body: {
							noticeId: noticeAId,
							title: "窃取通知专项",
							riskType: "漏洞",
							scopeSummary: "试图窃取用户A通知",
							deadlineAt: Date.now() + 86_400_000,
						},
					})
				).status,
			).toBe(403);
			const bDash = (await req(f.origin, "GET", "/api/dashboard/summary", { cookie: cookieB })).body as {
				notices: Array<{ id: string }>;
			};
			expect(bDash.notices.map((n) => n.id)).not.toContain(noticeAId);

			// --- [V4] Minimal User C (ONLY dashboard:view) MUST NOT leak raw audits/agents/progress/details via dashboard or /api/remediation/progress ---
			expect((await req(f.origin, "GET", "/api/remediation/progress", { cookie: cookieC })).status).toBe(403);
			const cDash = (await req(f.origin, "GET", "/api/dashboard/summary", { cookie: cookieC })).body as {
				notices: unknown[];
				agents: unknown[];
				audits: unknown[];
				affectedSystems: number;
				affectedSystemDetails: unknown[];
				remediationTasks: unknown[];
				progress: { total: number };
			};
			expect(cDash.notices).toEqual([]);
			expect(cDash.agents).toEqual([]);
			expect(cDash.audits).toEqual([]);
			expect(cDash.affectedSystems).toBe(0);
			expect(cDash.affectedSystemDetails).toEqual([]);
			expect(cDash.remediationTasks).toEqual([]);
			expect(cDash.progress.total).toBe(0);

			// --- [V6 & V7] ?campaignId= filter MUST reject inaccessible campaigns on inventory/issues, inventory/export, remediation/* ---
			expect(
				(await req(f.origin, "GET", `/api/inventory/issues?campaignId=${cmpOnlyA}`, { cookie: cookieB })).status,
			).toBe(403);
			expect(
				(await req(f.origin, "GET", `/api/inventory/export?campaignId=${cmpOnlyA}`, { cookie: cookieB })).status,
			).toBe(403);
			expect(
				(await req(f.origin, "GET", "/api/inventory/export?campaignId=nonexistent-999", { cookie: cookieB })).status,
			).toBe(403);
			expect((await req(f.origin, "GET", `/api/remediation?campaignId=${cmpOnlyA}`, { cookie: cookieB })).status).toBe(
				403,
			);
			expect(
				(await req(f.origin, "GET", `/api/remediation/progress?campaignId=${cmpOnlyA}`, { cookie: cookieB })).status,
			).toBe(403);
			expect(
				(await req(f.origin, "GET", `/api/remediation/queue?campaignId=${cmpOnlyA}`, { cookie: cookieB })).status,
			).toBe(403);

			// --- [V8] Over-broad cross-module permissions tightened ---
			// User B has campaigns:manage but NO rules:read -> GET /api/rules MUST return 403
			expect((await req(f.origin, "GET", "/api/rules", { cookie: cookieB })).status).toBe(403);
			// User C (dashboard:view only) has NO inventory/remediation/campaigns/agents perms -> all return 403
			expect((await req(f.origin, "GET", "/api/inventory/issues", { cookie: cookieC })).status).toBe(403);
			expect((await req(f.origin, "GET", "/api/inventory/sbom-template", { cookie: cookieC })).status).toBe(403);
			expect((await req(f.origin, "GET", "/api/agents", { cookie: cookieC })).status).toBe(403);
			expect((await req(f.origin, "GET", "/api/agents/manual", { cookie: cookieC })).status).toBe(403);

			// --- [V8b] POST /api/agents/:id/ack-abnormal RBAC, scope isolation & CSRF checks ---
			expect((await req(f.origin, "POST", "/api/agents/ua-agent-a/ack-abnormal", { cookie: cookieA })).status).toBe(
				403,
			);
			expect((await req(f.origin, "POST", "/api/agents/ua-agent-a/ack-abnormal", { cookie: cookieB })).status).toBe(
				403,
			);
			expect((await req(f.origin, "POST", "/api/agents/ua-agent-b/ack-abnormal", { cookie: cookieB })).status).toBe(
				403,
			);
			expect(
				(
					await req(f.origin, "POST", "/api/agents/ua-agent-a/ack-abnormal", {
						cookie: adminCookie,
						headers: { origin: "https://untrusted.example" },
					})
				).status,
			).toBe(403);
			// Grant User B agents:manage + exit_audit:read on sysB only -> MUST still be blocked on ua-agent-a (sysA)
			expect(
				(
					await req(f.origin, "PATCH", `/api/users/${userBId}`, {
						cookie: adminCookie,
						body: {
							permissions: [
								"dashboard:view",
								"inventory:read",
								"campaigns:manage",
								"triage:manage",
								"remediation:read",
								"reports:read",
								"reports:write",
								"agents:read",
								"agents:manage",
								"exit_audit:read",
							],
						},
					})
				).status,
			).toBe(200);
			expect((await req(f.origin, "POST", "/api/agents/ua-agent-a/ack-abnormal", { cookie: cookieB })).status).toBe(
				403,
			);

			// --- [V8c] Multi-tenant dashboard audit scoping: noisy events on sysA MUST NOT crowd out sysB alerts ---
			const baseTs = Date.now() - 10_000;
			f.manager.store.appendAudit({
				agentId: "ua-agent-b",
				hostname: "mkt-host-b",
				eventType: "abnormal_offline",
				severity: "critical",
				detailJson: JSON.stringify({ reason: "websocket_closed" }),
				occurredAt: baseTs,
			});
			for (let i = 0; i < 510; i += 1) {
				f.manager.store.appendAudit({
					agentId: "ua-agent-a",
					hostname: "fin-host-a",
					eventType: "abnormal_exit_attempt",
					severity: "high",
					detailJson: JSON.stringify({ signalOrAction: `SIGTERM-${i}` }),
					occurredAt: baseTs + 1000 + i,
				});
			}
			const bScopedDash = (await req(f.origin, "GET", "/api/dashboard/summary", { cookie: cookieB })).body as {
				audits: Array<{ agentId: string }>;
				agents: Array<{ id: string; abnormalMarked: boolean }>;
			};
			expect(bScopedDash.audits.some((ev) => ev.agentId === "ua-agent-b")).toBe(true);
			expect(bScopedDash.audits.every((ev) => ev.agentId === "ua-agent-b")).toBe(true);
			expect(bScopedDash.agents.find((a) => a.id === "ua-agent-b")?.abnormalMarked).toBe(true);

			// --- [V10] /api/agents/v1/downloads/:platform MUST enforce gate cookie + Cache-Control: no-store for console session auth ---
			// Session cookie WITHOUT gate cookie MUST be rejected (401) when gate is enabled!
			const dlNoGate = await req(f.origin, "GET", "/api/agents/v1/downloads/windows-amd64", { cookie: sessionOnlyB });
			expect(dlNoGate.status).toBe(401);
			// With gate + session cookie -> 200 with Cache-Control: no-store
			const dlOk = await req(f.origin, "GET", "/api/agents/v1/downloads/windows-amd64", { cookie: cookieB });
			expect(dlOk.status).toBe(200);
			expect(dlOk.headers["cache-control"]).toBe("no-store");
			// Invalid platform returns 400 (not 500)
			const dlBad = await req(f.origin, "GET", "/api/agents/v1/downloads/bogus-os", { cookie: cookieB });
			expect(dlBad.status).toBe(400);

			// --- [V11] /ws/console MUST reject zero-permission User D ---
			const wsD = await openWs(f.origin, "/ws/console", { cookie: cookieD });
			expect(wsD.ok).toBe(false);

			// --- [V5 & V9] Component-restricted User A (assigned ONLY compA1 of [compA1, compA2]):
			//   1) MUST NOT delete parent sysA (which contains unassigned compA2!)
			//   2) After deleting compA1, MUST NOT fall back to seeing unassigned compA2! ---
			expect((await req(f.origin, "DELETE", `/api/inventory/systems/${sysA}`, { cookie: cookieA })).status).toBe(403);
			expect((await req(f.origin, "DELETE", `/api/inventory/components/${compA1}`, { cookie: cookieA })).status).toBe(
				200,
			);
			const afterDelComps = await req(f.origin, "GET", `/api/inventory/systems/${sysA}/sbom`, { cookie: cookieA });
			if (afterDelComps.status === 200) {
				const ids = (afterDelComps.body as { components: Array<{ id: string }> }).components.map((c) => c.id);
				expect(ids).not.toContain(compA2);
			} else {
				expect(afterDelComps.status).toBe(403);
			}
			expect((await req(f.origin, "GET", `/api/inventory/components/${compA2}`, { cookie: cookieA })).status).toBe(403);

			// --- [V15] Report revocation & deleted-creator protection ---
			// User B creates a report for a campaign covering sysB; then admin revokes sysB from User B -> User B MUST lose access to that report!
			const cmpBRes = await req(f.origin, "POST", "/api/campaigns", {
				cookie: adminCookie,
				body: {
					title: "营销部专项B",
					riskType: "组件漏洞",
					scopeSummary: "仅营销部系统B",
					deadlineAt: Date.now() + 86_400_000,
					checklistItems: [
						{
							title: "核查 Nginx",
							category: "组件",
							requirement: "检查版本",
							fillGuide: "填写",
							requiredEvidence: "text",
						},
					],
				},
			});
			const cmpBId = (cmpBRes.body as { campaign: { id: string } }).campaign.id;
			const db2 = openDatabase(join(f.dir, "sentinel.db"));
			try {
				createInspectionStore(db2).impactMatches.create({
					id: "match-only-sys-b",
					campaign_id: cmpBId,
					system_id: sysB,
					match_mode: "deterministic_sbom",
					confidence: 0.95,
					matched_components: "[]",
					reason: "命中营销部 Nginx",
					operator_decision: "confirmed_in",
					updated_at: Date.now(),
				});
			} finally {
				db2.close();
			}
			const bRepRes = await req(f.origin, "POST", `/api/campaigns/${cmpBId}/report`, { cookie: cookieB, body: {} });
			expect(bRepRes.status).toBe(201);
			const bRepId = (bRepRes.body as { id: string }).id;
			expect((await req(f.origin, "GET", `/api/reports/${bRepId}`, { cookie: cookieB })).status).toBe(200);

			// Admin revokes sysB from User B and assigns sysB to User A -> User B MUST NOT read/export old sysB report!
			expect(
				(
					await req(f.origin, "PATCH", `/api/users/${userBId}`, {
						cookie: adminCookie,
						body: { assignedSystemIds: [] },
					})
				).status,
			).toBe(200);
			expect((await req(f.origin, "GET", `/api/reports/${bRepId}`, { cookie: cookieB })).status).toBe(403);
			expect(
				(await req(f.origin, "GET", `/api/reports/${bRepId}/export?format=docx`, { cookie: cookieB })).status,
			).toBe(403);

			// Admin assigns sysB to User A, then DELETES User B -> User B's normal-user report MUST NOT leak to User A as if it were an admin report!
			expect(
				(
					await req(f.origin, "PATCH", `/api/users/${userAId}`, {
						cookie: adminCookie,
						body: { assignedSystemIds: [sysB], assignedComponentIds: [] },
					})
				).status,
			).toBe(200);
			expect((await req(f.origin, "DELETE", `/api/users/${userBId}`, { cookie: adminCookie })).status).toBe(200);
			expect((await req(f.origin, "GET", `/api/reports/${bRepId}`, { cookie: cookieA })).status).toBe(403);
			expect(compB1).toBeTruthy();
			expect(ownerB).toBeTruthy();
		},
	);
});
