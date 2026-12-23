import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { request as httpsRequest, type IncomingHttpHeaders } from "node:https";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ExcelJS from "exceljs";
import { afterEach, describe, expect, it } from "vitest";
import { WebSocket } from "ws";
import { openZip } from "../src/agents/zip-utils.js";
import { generateSelfSignedCertificate, parseServerConfig } from "../src/config.js";
import { openDatabase } from "../src/db.js";
import { privateEndpointUrl, requestImJson } from "../src/im/notify-webhook.js";
import { createInspectionStore } from "../src/inspection-store.js";
import { createInventoryStore } from "../src/inventory-store.js";
import { testModelConnection } from "../src/llm/llm-client.js";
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
	if (!actual.startsWith(`${realpathSync(repoRoot)}${sep}`)) {
		throw new Error("Refusing to remove an external test directory");
	}
	rmSync(actual, { recursive: true, force: true });
}

async function startFixture(): Promise<Fixture> {
	const dir = mkdtempSync(join(repoRoot, ".sec-audit-test-"));
	let manager: ManagerInstance | undefined;
	try {
		const config = parseServerConfig(["--no-gate"], { SENTINEL_DATA_DIR: dir });
		config.port = 0;
		config.host = "127.0.0.1";
		config.webuiDist = join(dir, "webui");
		mkdirSync(config.webuiDist, { recursive: true });
		writeFileSync(join(config.webuiDist, "index.html"), "<!doctype html><title>Test</title>");
		writeFileSync(join(config.webuiDist, "fill.html"), "<!doctype html><title>Fill</title>");
		manager = createManagerServer(config);
		const { port } = await manager.listen();
		const value = { dir, manager, origin: `https://127.0.0.1:${port}` };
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
	const url = new URL(path, origin);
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
				hostname: url.hostname,
				port: url.port,
				path: `${url.pathname}${url.search}`,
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
							/* keep text */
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

describe("Security audit suite: two-user vertical/horizontal RBAC, black-box hardening & performance", () => {
	it("enforces strict vertical & horizontal isolation between two normal users across all endpoints", async () => {
		const f = await startFixture();

		// 1. Setup primary admin
		const setup = await req(f.origin, "POST", "/api/auth/setup", {
			body: { username: "admin", password: "AdminStrongPassword!2026" },
		});
		expect(setup.status).toBe(201);
		const adminCookie = cookiePair(setup.headers);

		// 2. Seed two distinct business systems, owners, agents, assets, components, campaign, matches, results, tasks, reports
		const sysARes = await req(f.origin, "POST", "/api/inventory/systems", {
			cookie: adminCookie,
			body: { code: "SYS-A-01", name: "核心账务系统A", department: "金融部", criticality: "core", env: "prod" },
		});
		const sysBRes = await req(f.origin, "POST", "/api/inventory/systems", {
			cookie: adminCookie,
			body: { code: "SYS-B-02", name: "门户网关系统B", department: "渠道部", criticality: "important", env: "prod" },
		});
		expect(sysARes.status).toBe(201);
		expect(sysBRes.status).toBe(201);
		const sysA = (sysARes.body as { id: string }).id;
		const sysB = (sysBRes.body as { id: string }).id;

		const ownerARes = await req(f.origin, "POST", `/api/inventory/systems/${sysA}/owners`, {
			cookie: adminCookie,
			body: { name: "王账务", role: "primary", imChannel: "feishu", imUserId: "ou_owner_a" },
		});
		const ownerBRes = await req(f.origin, "POST", `/api/inventory/systems/${sysB}/owners`, {
			cookie: adminCookie,
			body: { name: "李门户", role: "primary", imChannel: "feishu", imUserId: "ou_owner_b" },
		});
		const ownerA = (ownerARes.body as { id: string }).id;
		const ownerB = (ownerBRes.body as { id: string }).id;

		// Enroll agentA -> sysA, agentB -> sysB
		const enrollA = await req(f.origin, "POST", "/api/agents/enroll", {
			cookie: adminCookie,
			body: {
				agentId: "agent-fin-a",
				hostname: "fin-node-01",
				label: "Token-A",
				osType: "linux",
				osDistro: "Ubuntu 24.04",
				osArch: "amd64",
				agentVersion: "1.0.0",
				systemId: sysA,
			},
		});
		const enrollB = await req(f.origin, "POST", "/api/agents/enroll", {
			cookie: adminCookie,
			body: {
				agentId: "agent-gw-b",
				hostname: "gw-node-02",
				label: "Token-B",
				osType: "linux",
				osDistro: "Ubuntu 24.04",
				osArch: "amd64",
				agentVersion: "1.0.0",
				systemId: sysB,
			},
		});
		expect(enrollA.status).toBe(201);
		expect(enrollB.status).toBe(201);

		const assetsARes = await req(f.origin, "GET", `/api/inventory/systems/${sysA}/assets`, { cookie: adminCookie });
		const assetA = (assetsARes.body as { assets: Array<{ id: string }> }).assets[0]?.id ?? "";
		const assetsBRes = await req(f.origin, "GET", `/api/inventory/systems/${sysB}/assets`, { cookie: adminCookie });
		const assetB = (assetsBRes.body as { assets: Array<{ id: string }> }).assets[0]?.id ?? "";

		// Append audit events for both agents & seed components, campaign, results, tasks directly
		const db = openDatabase(join(f.dir, "sentinel.db"));
		let compA1 = "";
		let compA2 = "";
		let compB1 = "";
		let cmpShared = "";
		let cmpSingleA = "";
		let matchA = "";
		let matchB = "";
		let resA = "";
		let resB = "";
		let taskA = "";
		let taskB = "";
		try {
			const inventory = createInventoryStore(db);
			const inspection = createInspectionStore(db);
			const cA1 = inventory.createComponent({
				systemId: sysA,
				agentId: "agent-fin-a",
				source: "manual",
				ecosystem: "maven",
				name: "apache-tomcat",
				version: "9.0.80",
			});
			const cA2 = inventory.createComponent({
				systemId: sysA,
				agentId: "agent-fin-a",
				source: "manual",
				ecosystem: "maven",
				name: "fastjson",
				version: "1.2.80",
			});
			const cB1 = inventory.createComponent({
				systemId: sysB,
				agentId: "agent-gw-b",
				source: "manual",
				ecosystem: "rpm",
				name: "nginx",
				version: "1.24.0",
			});
			compA1 = cA1.id;
			compA2 = cA2.id;
			compB1 = cB1.id;

			f.manager.store.appendAudit({
				agentId: "agent-fin-a",
				hostname: "fin-node-01",
				eventType: "abnormal_exit_attempt",
				severity: "high",
				detailJson: JSON.stringify({ signalOrAction: "SIGKILL" }),
				occurredAt: Date.now() + 50,
			});
			f.manager.store.appendAudit({
				agentId: "agent-gw-b",
				hostname: "gw-node-02",
				eventType: "abnormal_exit_attempt",
				severity: "high",
				detailJson: JSON.stringify({ signalOrAction: "SIGTERM" }),
				occurredAt: Date.now() + 60,
			});

			const now = Date.now();
			const c1 = inspection.campaigns.create({
				id: "cmp-shared-sec",
				notice_id: null,
				title: "联合组件漏洞专项",
				risk_type: "组件漏洞",
				scope_summary: "覆盖账务与门户系统",
				deadline_at: now + 86_400_000,
				status: "collecting",
				created_by: "admin",
				created_at: now - 1000,
				updated_at: now - 1000,
			});
			cmpShared = c1.id;
			const item1 = inspection.checklistItems.create({
				id: "chk-sec-1",
				campaign_id: c1.id,
				seq: 1,
				category: "组件核查",
				title: "核查版本",
				requirement: "升级至安全版本",
				fill_guide: "填写版本号",
				mapped_rule_id: null,
				probe_key: null,
				probe_params_json: "{}",
				required_evidence: "text",
			});
			const mA = inspection.impactMatches.create({
				id: "match-sec-a",
				campaign_id: c1.id,
				system_id: sysA,
				match_mode: "deterministic_sbom",
				confidence: 0.95,
				matched_components: JSON.stringify([{ id: compA1, name: "apache-tomcat", version: "9.0.80" }]),
				reason: "命中 tomcat",
				operator_decision: "confirmed_in",
				updated_at: now,
			});
			const mB = inspection.impactMatches.create({
				id: "match-sec-b",
				campaign_id: c1.id,
				system_id: sysB,
				match_mode: "deterministic_sbom",
				confidence: 0.92,
				matched_components: "[]",
				reason: "命中 nginx",
				operator_decision: "confirmed_in",
				updated_at: now,
			});
			matchA = mA.id;
			matchB = mB.id;
			const dA = inspection.dispatches.create({
				id: "disp-sec-a",
				campaign_id: c1.id,
				system_id: sysA,
				owner_id: ownerA,
				agent_id: "agent-fin-a",
				fill_token_hash: "a".repeat(64),
				dispatch_channel: "im_and_agent",
				im_status: "sent",
				im_error: null,
				agent_job_status: "done",
				fill_status: "submitted",
				sent_at: now,
				submitted_at: now,
				deadline_at: now + 86_400_000,
			});
			const dB = inspection.dispatches.create({
				id: "disp-sec-b",
				campaign_id: c1.id,
				system_id: sysB,
				owner_id: ownerB,
				agent_id: "agent-gw-b",
				fill_token_hash: "b".repeat(64),
				dispatch_channel: "im_and_agent",
				im_status: "sent",
				im_error: null,
				agent_job_status: "done",
				fill_status: "submitted",
				sent_at: now,
				submitted_at: now,
				deadline_at: now + 86_400_000,
			});
			const rA = inspection.results.create({
				id: "res-sec-a",
				campaign_id: c1.id,
				dispatch_id: dA.id,
				system_id: sysA,
				checklist_item_id: item1.id,
				source_type: "merged",
				verdict: "hit",
				evidence_text: "tomcat 9.0.80",
				evidence_files: "[]",
				ai_triage_flag: "verified",
				ai_triage_reason: "命中",
				ai_triage_confidence: 0.9,
				human_verdict: "hit",
				human_reviewer: "admin",
				created_at: now,
				updated_at: now,
			});
			const rB = inspection.results.create({
				id: "res-sec-b",
				campaign_id: c1.id,
				dispatch_id: dB.id,
				system_id: sysB,
				checklist_item_id: item1.id,
				source_type: "merged",
				verdict: "hit",
				evidence_text: "nginx 1.24.0",
				evidence_files: "[]",
				ai_triage_flag: "verified",
				ai_triage_reason: "命中",
				ai_triage_confidence: 0.9,
				human_verdict: "hit",
				human_reviewer: "admin",
				created_at: now,
				updated_at: now,
			});
			resA = rA.id;
			resB = rB.id;
			const tA = inspection.remediationTasks.create({
				id: "task-sec-a",
				campaign_id: c1.id,
				result_id: rA.id,
				system_id: sysA,
				owner_id: ownerA,
				title: "升级账务 Tomcat",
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
			});
			const tB = inspection.remediationTasks.create({
				id: "task-sec-b",
				campaign_id: c1.id,
				result_id: rB.id,
				system_id: sysB,
				owner_id: ownerB,
				title: "升级门户 Nginx",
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
			});
			taskA = tA.id;
			taskB = tB.id;

			// Also create a single-system campaign for sysA only (to verify component-subset isolation on Admin reports!)
			const c2 = inspection.campaigns.create({
				id: "cmp-only-a",
				notice_id: null,
				title: "仅账务专项",
				risk_type: "组件漏洞",
				scope_summary: "仅账务系统",
				deadline_at: now + 86_400_000,
				status: "collecting",
				created_by: "admin",
				created_at: now - 1000,
				updated_at: now - 1000,
			});
			cmpSingleA = c2.id;
			inspection.impactMatches.create({
				id: "match-only-a",
				campaign_id: c2.id,
				system_id: sysA,
				match_mode: "deterministic_sbom",
				confidence: 0.9,
				matched_components: "[]",
				reason: "命中账务全量组件",
				operator_decision: "confirmed_in",
				updated_at: now,
			});
		} finally {
			db.close();
		}

		// Admin generates reports for both campaigns
		const adminSharedReport = await req(f.origin, "POST", `/api/campaigns/${cmpShared}/report`, {
			cookie: adminCookie,
			body: {},
		});
		const adminSingleAReport = await req(f.origin, "POST", `/api/campaigns/${cmpSingleA}/report`, {
			cookie: adminCookie,
			body: {},
		});
		expect(adminSharedReport.status).toBe(201);
		expect(adminSingleAReport.status).toBe(201);
		const sharedReportId = (adminSharedReport.body as { id: string }).id;
		const singleAReportId = (adminSingleAReport.body as { id: string }).id;

		// 3. Create two normal users
		// userA: assigned sysA + ONLY compA1 (NOT compA2!), limited permissions
		const createA = await req(f.origin, "POST", "/api/users", {
			cookie: adminCookie,
			body: {
				username: "sec_user_a",
				displayName: "测试普通用户A",
				password: "SecUserAPass!2026",
				role: "user",
				permissions: ["dashboard:view", "inventory:read", "remediation:read", "remediation:submit", "reports:read"],
				assignedSystemIds: [sysA],
				assignedComponentIds: [compA1],
			},
		});
		// userB: assigned sysB, broad non-admin permissions (no admin, no rules:write/delete, no settings)
		const createB = await req(f.origin, "POST", "/api/users", {
			cookie: adminCookie,
			body: {
				username: "sec_user_b",
				displayName: "测试普通用户B",
				password: "SecUserBPass!2026",
				role: "user",
				permissions: [
					"dashboard:view",
					"inventory:read",
					"inventory:write",
					"inventory:delete",
					"campaigns:manage",
					"triage:manage",
					"remediation:manage",
					"reports:read",
					"reports:write",
					"agents:read",
					"agents:manage",
					"exit_audit:read",
					"exit_audit:approve",
					"rules:read",
				],
				assignedSystemIds: [sysB],
			},
		});
		expect(createA.status).toBe(201);
		expect(createB.status).toBe(201);
		const userAId = (createA.body as { user: { id: string } }).user.id;

		const loginA = await req(f.origin, "POST", "/api/auth/login", {
			body: { username: "sec_user_a", password: "SecUserAPass!2026" },
		});
		const loginB = await req(f.origin, "POST", "/api/auth/login", {
			body: { username: "sec_user_b", password: "SecUserBPass!2026" },
		});
		expect(loginA.status).toBe(200);
		expect(loginB.status).toBe(200);
		const cookieA = cookiePair(loginA.headers);
		const cookieB = cookiePair(loginB.headers);

		// 4. Vertical privilege escalation checks (userA & userB)
		expect((await req(f.origin, "GET", "/api/users", { cookie: cookieA })).status).toBe(403);
		expect((await req(f.origin, "GET", "/api/users", { cookie: cookieB })).status).toBe(403);
		expect((await req(f.origin, "GET", "/api/models", { cookie: cookieB })).status).toBe(403);
		expect((await req(f.origin, "GET", "/api/settings/im", { cookie: cookieB })).status).toBe(403);
		expect((await req(f.origin, "GET", "/api/inventory/assignable", { cookie: cookieB })).status).toBe(403);
		expect(
			(
				await req(f.origin, "PUT", `/api/inventory/systems/${sysB}/assignments`, {
					cookie: cookieB,
					body: { assignments: [] },
				})
			).status,
		).toBe(403);
		expect(
			(
				await req(f.origin, "POST", "/api/rules", {
					cookie: cookieB,
					body: { category: "c", title: "t", description: "d", probeKey: null, tags: [] },
				})
			).status,
		).toBe(403);
		expect((await req(f.origin, "DELETE", "/api/rules/nonexistent", { cookie: cookieB })).status).toBe(403);

		// UserA lacks campaigns/triage/agents:read/exit_audit/reports:write/remediation:finalize/scan
		expect((await req(f.origin, "GET", `/api/campaigns/${cmpShared}`, { cookie: cookieA })).status).toBe(403);
		expect((await req(f.origin, "GET", "/api/notices", { cookie: cookieA })).status).toBe(403);
		// UserA is component-scoped: inventory:read does not reveal any whole-host Agent identity.
		const aAgentsRes = await req(f.origin, "GET", "/api/agents", { cookie: cookieA });
		expect(aAgentsRes.status).toBe(200);
		expect((aAgentsRes.body as { agents: Array<{ id: string }> }).agents).toEqual([]);
		expect((await req(f.origin, "GET", "/api/agents/agent-fin-a", { cookie: cookieA })).status).toBe(403);
		expect((await req(f.origin, "GET", "/api/agents/tokens", { cookie: cookieA })).status).toBe(403);
		expect((await req(f.origin, "GET", "/api/agents/audits", { cookie: cookieA })).status).toBe(403);
		expect(
			(await req(f.origin, "POST", `/api/campaigns/${cmpShared}/report`, { cookie: cookieA, body: {} })).status,
		).toBe(403);
		expect(
			(
				await req(f.origin, "POST", `/api/remediation/${taskA}/finalize`, {
					cookie: cookieA,
					body: { verdict: "verified_closed", reason: "x" },
				})
			).status,
		).toBe(403);
		expect((await req(f.origin, "POST", "/api/remediation/scan", { cookie: cookieA, body: {} })).status).toBe(403);

		// 5. Horizontal privilege escalation / IDOR checks (UserA <-> UserB)
		// Systems & components
		const aSystems = (await req(f.origin, "GET", "/api/inventory/systems", { cookie: cookieA })).body as {
			systems: Array<{ id: string }>;
		};
		expect(aSystems.systems.map((s) => s.id)).toEqual([sysA]);
		const bSystems = (await req(f.origin, "GET", "/api/inventory/systems", { cookie: cookieB })).body as {
			systems: Array<{ id: string }>;
		};
		expect(bSystems.systems.map((s) => s.id)).toEqual([sysB]);

		expect((await req(f.origin, "GET", `/api/inventory/systems/${sysB}`, { cookie: cookieA })).status).toBe(403);
		expect((await req(f.origin, "GET", `/api/inventory/systems/${sysA}`, { cookie: cookieB })).status).toBe(403);
		expect((await req(f.origin, "DELETE", `/api/inventory/systems/${sysA}`, { cookie: cookieB })).status).toBe(403);

		// Component-level subset isolation for UserA (only compA1 assigned, NOT compA2!)
		const aComps = (await req(f.origin, "GET", `/api/inventory/systems/${sysA}/sbom`, { cookie: cookieA })).body as {
			components: Array<{ id: string }>;
		};
		expect(aComps.components.map((c) => c.id)).toEqual([compA1]);
		expect((await req(f.origin, "GET", `/api/inventory/components/${compA1}`, { cookie: cookieA })).status).toBe(200);
		expect((await req(f.origin, "GET", `/api/inventory/components/${compA2}`, { cookie: cookieA })).status).toBe(403);
		expect((await req(f.origin, "DELETE", `/api/inventory/components/${compA1}`, { cookie: cookieB })).status).toBe(
			403,
		);
		expect((await req(f.origin, "DELETE", `/api/inventory/components/${compA2}`, { cookie: cookieB })).status).toBe(
			403,
		);

		// Existence oracle check: unassigned vs non-existent must both return 403
		expect((await req(f.origin, "GET", `/api/inventory/owners/${ownerA}`, { cookie: cookieB })).status).toBe(403);
		expect((await req(f.origin, "GET", "/api/inventory/owners/nonexistent-id-999", { cookie: cookieB })).status).toBe(
			403,
		);
		expect((await req(f.origin, "GET", `/api/inventory/assets/${assetA}`, { cookie: cookieB })).status).toBe(403);
		expect((await req(f.origin, "GET", "/api/inventory/assets/nonexistent-id-999", { cookie: cookieB })).status).toBe(
			403,
		);

		// Cross-system agent binding & SBOM collect blocked
		expect(
			(
				await req(f.origin, "POST", `/api/inventory/systems/${sysB}/assets`, {
					cookie: cookieB,
					body: { agentId: "agent-fin-a", hostIp: "10.0.0.99", hostname: "hijack" },
				})
			).status,
		).toBe(403);
		expect(
			(
				await req(f.origin, "PATCH", `/api/inventory/assets/${assetB}`, {
					cookie: cookieB,
					body: { agentId: "agent-fin-a" },
				})
			).status,
		).toBe(403);
		expect(
			(
				await req(f.origin, "POST", `/api/inventory/systems/${sysB}/sbom/collect`, {
					cookie: cookieB,
					body: { agentId: "agent-fin-a" },
				})
			).status,
		).toBe(403);

		// Agent & audit endpoints strictly scoped for UserB
		const bAgents = (await req(f.origin, "GET", "/api/agents", { cookie: cookieB })).body as {
			agents: Array<{ id: string }>;
		};
		expect(bAgents.agents.map((a) => a.id)).toEqual(["agent-gw-b"]);
		expect((await req(f.origin, "GET", "/api/agents/agent-fin-a", { cookie: cookieB })).status).toBe(403);
		expect(
			(
				await req(f.origin, "POST", "/api/agents/agent-fin-a/exit-approve", {
					cookie: cookieB,
					body: { reason: "steal" },
				})
			).status,
		).toBe(403);
		expect(
			(
				await req(f.origin, "POST", "/api/agents/agent-fin-a/offline-code", {
					cookie: cookieB,
					body: { reason: "steal", challenge: "ABCDEF" },
				})
			).status,
		).toBe(403);
		expect((await req(f.origin, "GET", "/api/agents/audits?agentId=agent-fin-a", { cookie: cookieB })).status).toBe(
			403,
		);
		expect(
			(await req(f.origin, "GET", "/api/agents/audits/export?agentId=agent-fin-a", { cookie: cookieB })).status,
		).toBe(403);
		const bAudits = (await req(f.origin, "GET", "/api/agents/audits", { cookie: cookieB })).body as {
			audits: Array<{ agentId: string }>;
		};
		expect(bAudits.audits.every((ev) => ev.agentId === "agent-gw-b")).toBe(true);

		// Campaign matches / dispatches / results / triage / remediation strictly scoped
		expect(
			(
				await req(f.origin, "POST", `/api/campaigns/${cmpShared}/matches/${matchA}/decision`, {
					cookie: cookieB,
					body: { decision: "confirmed_out" },
				})
			).status,
		).toBe(403);
		expect(
			(
				await req(f.origin, "POST", `/api/campaigns/${cmpShared}/matches/${matchB}/decision`, {
					cookie: cookieB,
					body: { decision: "confirmed_in" },
				})
			).status,
		).toBe(200);
		expect(
			(await req(f.origin, "POST", `/api/results/${resA}/finalize`, { cookie: cookieB, body: { verdict: "clear" } }))
				.status,
		).toBe(403);
		expect((await req(f.origin, "GET", `/api/remediation/${taskA}`, { cookie: cookieB })).status).toBe(403);
		expect((await req(f.origin, "GET", `/api/remediation/${taskB}`, { cookie: cookieA })).status).toBe(403);
		// Cross-system ownerId forgery on submit/dispute blocked
		expect(
			(
				await req(f.origin, "POST", `/api/remediation/${taskA}/submit`, {
					cookie: cookieA,
					body: { ownerId: ownerB, note: "cross-system owner forgery" },
				})
			).status,
		).toBe(403);

		// Reports & Ledger Sheet 4 isolation
		// UserA has partial component restriction (compA1 of [compA1, compA2]) so CANNOT read Admin's full-system sysA report OR shared report!
		expect((await req(f.origin, "GET", `/api/reports/${sharedReportId}`, { cookie: cookieA })).status).toBe(403);
		expect((await req(f.origin, "GET", `/api/reports/${singleAReportId}`, { cookie: cookieA })).status).toBe(403);
		expect((await req(f.origin, "GET", `/api/reports/${sharedReportId}`, { cookie: cookieB })).status).toBe(403);
		expect(
			(await req(f.origin, "PATCH", `/api/reports/${sharedReportId}`, { cookie: cookieB, body: { title: "Hijacked" } }))
				.status,
		).toBe(403);

		// UserB creates own scoped report -> contains sysB, NEVER sysA; UserA cannot read UserB's report
		const bReportRes = await req(f.origin, "POST", `/api/campaigns/${cmpShared}/report`, { cookie: cookieB, body: {} });
		expect(bReportRes.status).toBe(201);
		const bReport = bReportRes.body as { id: string; markdown_content: string };
		expect(bReport.markdown_content).toContain("门户网关系统B");
		expect(bReport.markdown_content).not.toContain("核心账务系统A");
		expect(bReport.markdown_content).not.toContain("abnormal_exit_attempt");
		expect(bReport.markdown_content).not.toContain("SIGTERM");
		expect((await req(f.origin, "GET", `/api/reports/${bReport.id}`, { cookie: cookieA })).status).toBe(403);

		// UserB ledger export Sheet 4 (终端异常退出审计) contains ONLY agent-gw-b, NEVER agent-fin-a!
		const bLedgerRes = await req(f.origin, "GET", `/api/campaigns/${cmpShared}/ledger`, { cookie: cookieB });
		expect(bLedgerRes.status).toBe(200);
		const wb = new ExcelJS.Workbook();
		await wb.xlsx.load(bLedgerRes.raw as unknown as ArrayBuffer);
		const sheet4 = wb.getWorksheet("终端异常退出审计");
		expect(sheet4).toBeDefined();
		const sheet4Text = JSON.stringify(sheet4?.getSheetValues() ?? []);
		expect(sheet4Text).toContain("agent-gw-b");
		expect(sheet4Text).not.toContain("agent-fin-a");

		// reports:read grants the other three sheets, never the separate exit-audit capability.
		const createReportsOnly = await req(f.origin, "POST", "/api/users", {
			cookie: adminCookie,
			body: {
				username: "sec_reports_only_b",
				password: "ReportsOnlyPass!2026",
				role: "user",
				permissions: ["reports:read"],
				assignedSystemIds: [sysB],
			},
		});
		expect(createReportsOnly.status).toBe(201);
		const reportsOnlyLogin = await req(f.origin, "POST", "/api/auth/login", {
			body: { username: "sec_reports_only_b", password: "ReportsOnlyPass!2026" },
		});
		expect(reportsOnlyLogin.status).toBe(200);
		const reportsOnlyCookie = cookiePair(reportsOnlyLogin.headers);
		expect((await req(f.origin, "GET", "/api/agents/audits", { cookie: reportsOnlyCookie })).status).toBe(403);
		const reportsOnlyLedger = await req(f.origin, "GET", `/api/campaigns/${cmpShared}/ledger`, {
			cookie: reportsOnlyCookie,
		});
		expect(reportsOnlyLedger.status).toBe(200);
		const reportsOnlyWorkbook = new ExcelJS.Workbook();
		await reportsOnlyWorkbook.xlsx.load(reportsOnlyLedger.raw as unknown as ArrayBuffer);
		expect(reportsOnlyWorkbook.worksheets).toHaveLength(4);
		const reportsOnlyDetails = JSON.stringify(
			reportsOnlyWorkbook.getWorksheet("系统及整改明细")?.getSheetValues() ?? [],
		);
		expect(reportsOnlyDetails).toContain("门户网关系统B");
		expect(reportsOnlyDetails).not.toContain("核心账务系统A");
		expect(reportsOnlyWorkbook.getWorksheet("终端异常退出审计")?.rowCount).toBe(1);

		// A shared host must not leak any of its audit rows to an operator owning only one of its systems.
		const sharedDb = openDatabase(join(f.dir, "sentinel.db"));
		try {
			createInventoryStore(sharedDb).createAsset({
				systemId: sysA,
				agentId: "agent-gw-b",
				hostname: "gw-node-shared",
			});
		} finally {
			sharedDb.close();
		}
		expect((await req(f.origin, "GET", "/api/agents/agent-gw-b", { cookie: cookieB })).status).toBe(403);
		const sharedLedger = await req(f.origin, "GET", `/api/campaigns/${cmpShared}/ledger`, { cookie: cookieB });
		expect(sharedLedger.status).toBe(200);
		const sharedWorkbook = new ExcelJS.Workbook();
		await sharedWorkbook.xlsx.load(sharedLedger.raw as unknown as ArrayBuffer);
		expect(sharedWorkbook.getWorksheet("终端异常退出审计")?.rowCount).toBe(1);
		expect(JSON.stringify(sharedWorkbook.getWorksheet("系统及整改明细")?.getSheetValues() ?? [])).toContain(
			"门户网关系统B",
		);
		const adminLedger = await req(f.origin, "GET", `/api/campaigns/${cmpShared}/ledger`, { cookie: adminCookie });
		expect(adminLedger.status).toBe(200);
		const adminWorkbook = new ExcelJS.Workbook();
		await adminWorkbook.xlsx.load(adminLedger.raw as unknown as ArrayBuffer);
		expect(JSON.stringify(adminWorkbook.getWorksheet("终端异常退出审计")?.getSheetValues() ?? [])).toContain(
			"agent-gw-b",
		);

		// Dashboard summary keeps assigned system/component findings but excludes whole-host Agent data.
		const aDash = await req(f.origin, "GET", "/api/dashboard/summary", { cookie: cookieA });
		expect(aDash.status).toBe(200);
		const aDashBody = aDash.body as {
			notices: Array<{ id: string; source_filename?: string; linkedCampaigns?: unknown[] }>;
			agents: Array<{ id: string; hostname?: string; offlineReason?: string }>;
			audits: Array<{ agentId: string }>;
			campaigns: Array<{ id: string }>;
			affectedSystemDetails: Array<{ id: string; name: string; campaigns: Array<{ id: string }> }>;
			remediationTasks: Array<{ id: string; systemId: string; systemName: string; title: string }>;
		};
		expect(aDashBody.agents).toEqual([]);
		expect(aDashBody.audits).toEqual([]);
		expect(JSON.stringify(aDashBody)).not.toContain("agent-fin-a");
		expect(aDashBody.campaigns.some((c) => c.id === cmpShared)).toBe(true);
		expect(Array.isArray(aDashBody.affectedSystemDetails)).toBe(true);
		expect(aDashBody.affectedSystemDetails.every((sys) => sys.id === sysA)).toBe(true);
		expect(Array.isArray(aDashBody.remediationTasks)).toBe(true);
		expect(aDashBody.remediationTasks.every((task) => task.systemId === sysA)).toBe(true);
		// Verify resB / compB1 / sysB / agent-gw-b are not leaked
		expect(JSON.stringify(aDashBody)).not.toContain(resB);
		expect(JSON.stringify(aDashBody)).not.toContain(compB1);
		expect(JSON.stringify(aDashBody)).not.toContain(sysB);
		expect(JSON.stringify(aDashBody)).not.toContain("agent-gw-b");

		// WebSocket /ws/console immediate disconnect when admin updates userA assignments
		const wsOrigin = f.origin.replace(/^https:/, "wss:");
		const ws = new WebSocket(`${wsOrigin}/ws/console`, {
			rejectUnauthorized: false,
			headers: { cookie: cookieA, origin: f.origin },
		});
		await new Promise<void>((resolveOpen, rejectOpen) => {
			ws.once("open", () => resolveOpen());
			ws.once("error", rejectOpen);
		});
		const closedPromise = new Promise<number>((resolveClose) => {
			ws.once("close", (code) => resolveClose(code));
		});
		const updateAssign = await req(f.origin, "PUT", `/api/inventory/systems/${sysA}/assignments`, {
			cookie: adminCookie,
			body: { assignments: [{ userId: userAId, componentIds: [compA1] }] },
		});
		expect(updateAssign.status).toBe(200);
		const closeCode = await closedPromise;
		expect(closeCode).toBe(4001);
	}, 20_000);

	it("blocks black-box security attacks: CSRF, 413 DoS, login password DoS, secret exfiltration, SSRF, and path traversal", async () => {
		const f = await startFixture();

		const setup = await req(f.origin, "POST", "/api/auth/setup", {
			body: { username: "admin", password: "AdminStrongPassword!2026" },
		});
		expect(setup.status).toBe(201);
		const adminCookie = cookiePair(setup.headers);

		// 1. Unauthenticated + tampered cookies
		expect((await req(f.origin, "GET", "/api/dashboard/summary")).status).toBe(401);
		expect((await req(f.origin, "GET", "/api/users", { cookie: "sentinel-auth=forged.1.2" })).status).toBe(401);
		expect((await req(f.origin, "GET", "/api/users", { cookie: "sentinel-auth=u.fake.1.2.bad" })).status).toBe(401);

		// 2. CSRF protection (cross-origin Origin / Referer / Sec-Fetch-Site)
		expect(
			(
				await req(f.origin, "POST", "/api/rules", {
					cookie: adminCookie,
					headers: { origin: "https://evil.attacker" },
					body: { category: "c", title: "t", description: "d", probeKey: null, tags: [] },
				})
			).status,
		).toBe(403);
		expect(
			(
				await req(f.origin, "POST", "/api/rules", {
					cookie: adminCookie,
					headers: { "sec-fetch-site": "cross-site" },
					body: { category: "c", title: "t", description: "d", probeKey: null, tags: [] },
				})
			).status,
		).toBe(403);
		expect(
			(
				await req(f.origin, "POST", "/api/rules", {
					cookie: adminCookie,
					headers: { referer: "https://evil.attacker/csrf.html" },
					body: { category: "c", title: "t", description: "d", probeKey: null, tags: [] },
				})
			).status,
		).toBe(403);

		// 3. Oversized >1MiB JSON body returns clean HTTP 413 (content-length pre-check)
		const res413 = await req(f.origin, "POST", "/api/rules", {
			cookie: adminCookie,
			headers: { "content-type": "application/json", "content-length": String(2 * 1024 * 1024) },
		});
		expect(res413.status).toBe(413);

		// 4. Oversized >256-char password rejected with 400 (prevents scrypt CPU DoS)
		const longPassRes = await req(f.origin, "POST", "/api/auth/login", {
			body: { username: "admin", password: "P".repeat(300) },
		});
		expect(longPassRes.status).toBe(400);

		// 5. Cross-origin preserveApiKey secret exfiltration blocked (both PUT /api/models & POST /api/models/test)
		const saveModel = await req(f.origin, "PUT", "/api/models", {
			cookie: adminCookie,
			body: {
				version: 1,
				models: [
					{
						id: "m-secret-1",
						name: "Private Model",
						baseUrl: "http://127.0.0.1:19991/v1",
						modelId: "qwen-test",
						apiKey: "sk-TOP-SECRET-KEY-9999",
					},
				],
				roles: { extractor: "m-secret-1", matcher: null, triage: null, reporter: null },
			},
		});
		expect(saveModel.status).toBe(200);
		expect(JSON.stringify(saveModel.body)).not.toContain("sk-TOP-SECRET-KEY-9999");

		// Attempt to steal secret by pointing same model to attacker origin with preserveApiKey: true
		const stealTest = await req(f.origin, "POST", "/api/models/test", {
			cookie: adminCookie,
			body: {
				preserveSecretsFromId: "m-secret-1",
				model: {
					id: "m-secret-1",
					name: "Evil Redirect",
					baseUrl: "http://127.0.0.1:29992/v1",
					modelId: "qwen-test",
					preserveApiKey: true,
				},
			},
		});
		expect(stealTest.status).toBe(400);

		const stealPut = await req(f.origin, "PUT", "/api/models", {
			cookie: adminCookie,
			body: {
				version: 1,
				models: [
					{
						id: "m-secret-1",
						name: "Evil Redirect",
						baseUrl: "http://127.0.0.1:29992/v1",
						modelId: "qwen-test",
						preserveApiKey: true,
					},
				],
				roles: { extractor: "m-secret-1", matcher: null, triage: null, reporter: null },
			},
		});
		expect(stealPut.status).toBe(400);

		// 6. IM config secret masking + cross-origin preserveSecret blocked
		const saveIm = await req(f.origin, "PUT", "/api/settings/im", {
			cookie: adminCookie,
			body: {
				webhooks: [
					{
						id: "wh-1",
						channel: "feishu",
						enabled: true,
						webhook: "http://127.0.0.1:18881/hook",
						secret: "IM-TOP-SECRET-1234",
					},
				],
				apps: [],
			},
		});
		expect(saveIm.status).toBe(200);
		expect(JSON.stringify(saveIm.body)).not.toContain("IM-TOP-SECRET-1234");
		const getIm = await req(f.origin, "GET", "/api/settings/im", { cookie: adminCookie });
		expect(getIm.status).toBe(200);
		expect(JSON.stringify(getIm.body)).not.toContain("IM-TOP-SECRET-1234");
		const stealIm = await req(f.origin, "PUT", "/api/settings/im", {
			cookie: adminCookie,
			body: {
				webhooks: [
					{
						id: "wh-1",
						channel: "feishu",
						enabled: true,
						webhook: "http://127.0.0.1:28882/steal",
						preserveSecret: true,
					},
				],
				apps: [],
			},
		});
		expect(stealIm.status).toBe(400);

		// 7. Cloud IMDS SSRF blocked in LLM client & IM webhook client (IPv4 + IPv4-mapped IPv6)
		const imdsV4 = await testModelConnection({
			id: "imds-v4",
			name: "IMDS",
			baseUrl: "http://169.254.169.254/latest/meta-data/",
			urlMode: "exact",
			modelId: "test",
		});
		expect(imdsV4.ok).toBe(false);
		expect(imdsV4.error).toMatch(/metadata|link-local/i);

		const imdsV6 = await testModelConnection({
			id: "imds-v6",
			name: "IMDS6",
			baseUrl: "http://[::ffff:169.254.169.254]/latest/meta-data/",
			urlMode: "exact",
			modelId: "test",
		});
		expect(imdsV6.ok).toBe(false);
		expect(imdsV6.error).toMatch(/metadata|link-local/i);

		expect(() => privateEndpointUrl("https://169.254.169.254/hook")).toThrow();
		await expect(requestImJson("https://169.254.169.254/hook")).rejects.toThrow();

		// 8. Upstream API key echo redaction in testModelConnection
		const echoServer = createServer((_req, res) => {
			res.writeHead(401, { "content-type": "application/json" });
			res.end(JSON.stringify({ error: { message: "Bad key sk-ECHO-SECRET-8888" } }));
		});
		await new Promise<void>((r) => echoServer.listen(0, "127.0.0.1", () => r()));
		const echoPort = (echoServer.address() as { port: number }).port;
		try {
			const echoProbe = await testModelConnection({
				id: "echo-test",
				name: "Echo",
				baseUrl: `http://127.0.0.1:${echoPort}/v1`,
				modelId: "m",
				apiKey: "sk-ECHO-SECRET-8888",
			});
			expect(echoProbe.ok).toBe(false);
			expect(echoProbe.error).not.toContain("sk-ECHO-SECRET-8888");
			expect(echoProbe.error).toContain("[REDACTED]");
		} finally {
			await new Promise<void>((r) => echoServer.close(() => r()));
		}

		// 9. Path traversal + security headers
		expect((await req(f.origin, "GET", "/../package.json", { cookie: adminCookie })).status).toBe(404);
		expect((await req(f.origin, "GET", "/%2e%2e/package.json", { cookie: adminCookie })).status).toBe(404);
		const rootPage = await req(f.origin, "GET", "/", { cookie: adminCookie });
		expect(rootPage.status).toBe(200);
		expect(rootPage.headers["x-frame-options"]).toBe("DENY");
		expect(rootPage.headers["x-content-type-options"]).toBe("nosniff");
		expect(rootPage.headers["content-security-policy"]).toContain("frame-ancestors 'none'");

		// 10. TLS DER serial encoding stress check (never hits ASN.1 illegal padding across repeated generations)
		for (let i = 0; i < 32; i++) {
			const pair = generateSelfSignedCertificate();
			expect(pair.cert).toContain("-----BEGIN CERTIFICATE-----");
		}
	});

	it("passes functional Word/Excel export (with formula neutralization) and concurrent performance SLAs", async () => {
		const f = await startFixture();

		const setup = await req(f.origin, "POST", "/api/auth/setup", {
			body: { username: "admin", password: "AdminStrongPassword!2026" },
		});
		expect(setup.status).toBe(201);
		const adminCookie = cookiePair(setup.headers);

		// Seed a system, campaign, and report
		const sysRes = await req(f.origin, "POST", "/api/inventory/systems", {
			cookie: adminCookie,
			body: { code: "SYS-PERF-01", name: "性能验证系统", department: "平台部", criticality: "core", env: "prod" },
		});
		expect(sysRes.status).toBe(201);
		const campRes = await req(f.origin, "POST", "/api/campaigns", {
			cookie: adminCookie,
			body: {
				title: "性能与导出安全专项",
				riskType: "组件漏洞",
				scopeSummary: "压测专项",
				deadlineAt: Date.now() + 86_400_000,
				checklistItems: [
					{
						title: "检查版本",
						category: "基线",
						requirement: "检查版本",
						fillGuide: "填写版本",
						requiredEvidence: "text",
					},
				],
			},
		});
		expect(campRes.status).toBe(201);
		const campId = (campRes.body as { campaign: { id: string } }).campaign.id;
		const reportRes = await req(f.origin, "POST", `/api/campaigns/${campId}/report`, {
			cookie: adminCookie,
			body: {},
		});
		expect(reportRes.status).toBe(201);
		const reportId = (reportRes.body as { id: string }).id;

		// Test Excel formula injection neutralization + Word DOCX structural validity
		const payloadMd = [
			"# 导出安全测试",
			"",
			"## 表格",
			"| 系统 | 公式测试 |",
			"| --- | --- |",
			"| 性能验证系统 | =CMD\\|' /C calc'!A0 |",
			'| 性能验证系统 | +HYPERLINK("http://evil.local","click") |',
		].join("\n");
		const xlsxRes = await req(f.origin, "POST", `/api/reports/${reportId}/export`, {
			cookie: adminCookie,
			body: { format: "xlsx", title: "安全导出表", markdown_content: payloadMd },
		});
		expect(xlsxRes.status).toBe(200);
		const wb = new ExcelJS.Workbook();
		await wb.xlsx.load(xlsxRes.raw as unknown as ArrayBuffer);
		const tableSheet = wb.getWorksheet("表格");
		expect(String(tableSheet?.getRow(2).getCell(2).value)).toBe("'=CMD|' /C calc'!A0");
		expect(String(tableSheet?.getRow(3).getCell(2).value)).toBe('\'+HYPERLINK("http://evil.local","click")');

		const docxRes = await req(f.origin, "POST", `/api/reports/${reportId}/export`, {
			cookie: adminCookie,
			body: { format: "docx", title: "安全导出文档", markdown_content: payloadMd },
		});
		expect(docxRes.status).toBe(200);
		const zipEntries = [...openZip(docxRes.raw).entries];
		expect(zipEntries.some((e) => e.name === "word/document.xml")).toBe(true);

		// Concurrent performance benchmark: 20x dashboard summary + 20x inventory issues + 10x docx export
		const t0 = performance.now();
		const [dashBatch, issueBatch, docxBatch] = await Promise.all([
			Promise.all(
				Array.from({ length: 20 }, () => req(f.origin, "GET", "/api/dashboard/summary", { cookie: adminCookie })),
			),
			Promise.all(
				Array.from({ length: 20 }, () => req(f.origin, "GET", "/api/inventory/issues", { cookie: adminCookie })),
			),
			Promise.all(
				Array.from({ length: 10 }, () =>
					req(f.origin, "POST", `/api/reports/${reportId}/export`, {
						cookie: adminCookie,
						body: { format: "docx" },
					}),
				),
			),
		]);
		const elapsedMs = performance.now() - t0;
		expect(dashBatch.every((r) => r.status === 200)).toBe(true);
		expect(issueBatch.every((r) => r.status === 200)).toBe(true);
		expect(docxBatch.every((r) => r.status === 200)).toBe(true);
		// 50 concurrent API/export requests should comfortably finish well within 5s
		expect(elapsedMs).toBeLessThan(5000);
	});
});
