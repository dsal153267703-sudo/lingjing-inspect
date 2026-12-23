import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { request as httpsRequest, type IncomingHttpHeaders } from "node:https";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ExcelJS from "exceljs";
import { afterEach, describe, expect, it } from "vitest";
import { parseNoticeDocument } from "../src/agents/notice-parser.js";
import { parseServerConfig } from "../src/config.js";
import { openDatabase } from "../src/db.js";
import { createInspectionStore } from "../src/inspection-store.js";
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
	if (!actual.startsWith(`${realpathSync(repoRoot)}${sep}`)) {
		throw new Error("Refusing to remove an external test directory");
	}
	rmSync(actual, { recursive: true, force: true });
}

async function startFixture(): Promise<Fixture> {
	const dir = mkdtempSync(join(repoRoot, ".rbac-export-test-"));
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
	options: { cookie?: string; body?: unknown; headers?: Record<string, string> } = {},
): Promise<HttpReply> {
	const url = new URL(path, origin);
	const payload = options.body === undefined ? undefined : Buffer.from(JSON.stringify(options.body), "utf8");
	return await new Promise<HttpReply>((resolveReply, reject) => {
		const headers: Record<string, string> = { ...(options.headers ?? {}) };
		if (options.cookie) headers.cookie = options.cookie;
		if (payload) {
			headers["content-type"] = "application/json";
			headers["content-length"] = String(payload.length);
		}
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
				response.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
				response.on("end", () => {
					const raw = Buffer.concat(chunks);
					const type = String(response.headers["content-type"] ?? "");
					let body: unknown = raw.toString("utf8");
					if (type.includes("application/json")) {
						try {
							body = JSON.parse(raw.toString("utf8"));
						} catch {
							// keep raw string
						}
					}
					resolveReply({ status: response.statusCode ?? 0, headers: response.headers, body, raw });
				});
			},
		);
		request.on("error", reject);
		if (payload) request.write(payload);
		request.end();
	});
}

afterEach(async () => {
	while (fixtures.length > 0) {
		const current = fixtures.pop();
		if (!current) continue;
		await current.manager.close();
		removeFixtureDir(current.dir);
	}
});

describe("multi-user RBAC, custom model test endpoint, and inventory Word/PDF Excel export", () => {
	it("supports admin creating normal users with granular permissions and enforces RBAC + instant session revocation", async () => {
		const f = await startFixture();

		// 1. Setup primary admin
		const setup = await req(f.origin, "POST", "/api/auth/setup", {
			body: { username: "rootadmin", password: "RootAdminPassword!2026" },
		});
		expect(setup.status).toBe(201);
		const adminCookie = cookiePair(setup.headers);
		expect(adminCookie).toContain("sentinel-auth=");

		// Session includes primary admin principal
		const adminSession = await req(f.origin, "GET", "/api/auth/session", { cookie: adminCookie });
		expect(adminSession.status).toBe(200);
		expect(adminSession.body).toMatchObject({
			authenticated: true,
			user: { username: "rootadmin", role: "admin", isPrimaryAdmin: true },
		});

		// 2. Admin creates a normal user with ONLY inventory:read + dashboard:view
		const createUser = await req(f.origin, "POST", "/api/users", {
			cookie: adminCookie,
			body: {
				username: "auditor_zhang",
				displayName: "张审计",
				password: "AuditorUserPass!2026",
				role: "user",
				permissions: ["dashboard:view", "inventory:read"],
			},
		});
		expect(createUser.status).toBe(201);
		const createdUser = (
			createUser.body as { user: { id: string; username: string; role: string; permissions: string[] } }
		).user;
		expect(createdUser.username).toBe("auditor_zhang");
		expect(createdUser.role).toBe("user");
		expect(createdUser.permissions).toEqual(["dashboard:view", "inventory:read"]);

		// 3. Normal user logs in
		const userLogin = await req(f.origin, "POST", "/api/auth/login", {
			body: { username: "auditor_zhang", password: "AuditorUserPass!2026" },
		});
		expect(userLogin.status).toBe(200);
		const userCookie = cookiePair(userLogin.headers);
		expect(userCookie).toContain("sentinel-auth=u.");

		// 4. Permitted routes return 200; unauthorized routes return 403
		expect((await req(f.origin, "GET", "/api/dashboard/summary", { cookie: userCookie })).status).toBe(200);
		expect((await req(f.origin, "GET", "/api/inventory/systems", { cookie: userCookie })).status).toBe(200);
		expect((await req(f.origin, "GET", "/api/inventory/issues", { cookie: userCookie })).status).toBe(200);
		expect((await req(f.origin, "GET", "/api/campaigns", { cookie: userCookie })).status).toBe(200);
		// Remediation progress now requires explicit remediation permissions (not dashboard:view alone)
		expect((await req(f.origin, "GET", "/api/remediation/progress", { cookie: userCookie })).status).toBe(403);

		// Cannot write systems (missing inventory:write)
		expect(
			(
				await req(f.origin, "POST", "/api/inventory/systems", {
					cookie: userCookie,
					body: { code: "SYS-NO", name: "Denied System" },
				})
			).status,
		).toBe(403);
		// Cannot manage users (admin only)
		expect((await req(f.origin, "GET", "/api/users", { cookie: userCookie })).status).toBe(403);
		// Cannot read/modify models or IM settings
		expect((await req(f.origin, "GET", "/api/models", { cookie: userCookie })).status).toBe(403);
		expect((await req(f.origin, "GET", "/api/settings/im", { cookie: userCookie })).status).toBe(403);

		// 5. Admin grants inventory:write to normal user -> now POST /api/inventory/systems succeeds
		const grant = await req(f.origin, "PATCH", `/api/users/${createdUser.id}`, {
			cookie: adminCookie,
			body: { permissions: ["dashboard:view", "inventory:read", "inventory:write"] },
		});
		expect(grant.status).toBe(200);
		const createSys = await req(f.origin, "POST", "/api/inventory/systems", {
			cookie: userCookie,
			body: { code: "SYS-ALLOW", name: "Allowed System" },
		});
		expect(createSys.status).toBe(201);

		// 6. Admin disables the user -> existing cookie is IMMEDIATELY revoked
		const disable = await req(f.origin, "PATCH", `/api/users/${createdUser.id}`, {
			cookie: adminCookie,
			body: { enabled: false },
		});
		expect(disable.status).toBe(200);
		expect((await req(f.origin, "GET", "/api/inventory/systems", { cookie: userCookie })).status).toBe(401);
		expect(
			(
				await req(f.origin, "POST", "/api/auth/login", {
					body: { username: "auditor_zhang", password: "AuditorUserPass!2026" },
				})
			).status,
		).toBe(401);

		// 7. Primary admin cannot be deleted or disabled
		expect((await req(f.origin, "DELETE", "/api/users/primary-admin", { cookie: adminCookie })).status).toBe(400);
		expect(
			(await req(f.origin, "PATCH", "/api/users/primary-admin", { cookie: adminCookie, body: { enabled: false } }))
				.status,
		).toBe(400);

		// 8. Admin deletes the normal user cleanly
		expect((await req(f.origin, "DELETE", `/api/users/${createdUser.id}`, { cookie: adminCookie })).status).toBe(200);
		const usersList = await req(f.origin, "GET", "/api/users", { cookie: adminCookie });
		expect((usersList.body as { users: Array<{ username: string }> }).users.map((u) => u.username)).toEqual([
			"rootadmin",
		]);
	});

	it("tests custom model URL + custom auth header live through /api/models/test", async () => {
		const f = await startFixture();
		const setup = await req(f.origin, "POST", "/api/auth/setup", {
			body: { username: "admin", password: "AdminPassword!2026" },
		});
		const adminCookie = cookiePair(setup.headers);

		const mockLlm = createServer(async (request, response) => {
			if (request.headers["x-custom-token"] !== "my-nonstandard-key-999") {
				response.writeHead(401, { "Content-Type": "application/json" });
				response.end(JSON.stringify({ error: "bad key" }));
				return;
			}
			response.writeHead(200, { "Content-Type": "application/json" });
			response.end(JSON.stringify({ choices: [{ message: { content: "OK" } }] }));
		});
		await new Promise<void>((done) => mockLlm.listen(0, "127.0.0.1", done));
		try {
			const addr = mockLlm.address();
			if (!addr || typeof addr === "string") throw new Error("Expected port");
			const okProbe = await req(f.origin, "POST", "/api/models/test", {
				cookie: adminCookie,
				body: {
					model: {
						id: "probe-1",
						name: "Custom Gateway",
						baseUrl: `http://127.0.0.1:${addr.port}/api/v3/chat/completions?tenant=sec`,
						urlMode: "exact",
						authHeader: "X-Custom-Token",
						authPrefix: "",
						modelId: "deepseek-local",
						apiKey: "my-nonstandard-key-999",
					},
				},
			});
			expect(okProbe.status).toBe(200);
			expect(okProbe.body).toMatchObject({ ok: true, status: 200 });

			const badKeyProbe = await req(f.origin, "POST", "/api/models/test", {
				cookie: adminCookie,
				body: {
					model: {
						id: "probe-1",
						name: "Custom Gateway",
						baseUrl: `http://127.0.0.1:${addr.port}/api/v3/chat/completions?tenant=sec`,
						urlMode: "exact",
						authHeader: "X-Custom-Token",
						authPrefix: "",
						modelId: "deepseek-local",
						apiKey: "wrong-key",
					},
				},
			});
			expect(badKeyProbe.status).toBe(200);
			expect(badKeyProbe.body).toMatchObject({ ok: false, status: 401 });
		} finally {
			await new Promise<void>((done) => mockLlm.close(() => done()));
		}
	});

	it("exports 3-sheet asset & SBOM Excel annotating Word/PDF detected issues, basis, and exact problematic versions", async () => {
		const f = await startFixture();
		const setup = await req(f.origin, "POST", "/api/auth/setup", {
			body: { username: "admin", password: "AdminPassword!2026" },
		});
		const adminCookie = cookiePair(setup.headers);

		// Populate SQLite directly via a second WAL connection to the fixture database
		const db = openDatabase(join(f.dir, "sentinel.db"));
		let sys2Id = "";
		try {
			const inventory = createInventoryStore(db);
			const inspection = createInspectionStore(db);

			const sys1 = inventory.createSystem({
				id: "sys-billing",
				code: "SYS-BILL",
				name: '=HYPERLINK("http://bad") 核心计费系统',
				department: "基础架构部",
				criticality: "core",
				env: "prod",
			});
			const sys2 = inventory.createSystem({
				id: "sys-portal",
				code: "SYS-PORTAL",
				name: "内网门户",
				department: "运维部",
				criticality: "normal",
				env: "prod",
			});
			sys2Id = sys2.id;
			inventory.createOwner({
				id: "own-1",
				systemId: sys1.id,
				name: "李工",
				imChannel: "wecom",
				imUserId: "ligong",
			});
			inventory.createAsset({
				id: "asset-1",
				systemId: sys1.id,
				hostname: "billing-app-01",
				ipAddr: "10.10.20.11",
				osType: "linux",
			});
			inventory.createComponent({
				id: "comp-tomcat",
				systemId: sys1.id,
				source: "agent_jar",
				ecosystem: "maven",
				name: "tomcat",
				version: "9.0.80",
				purl: "pkg:maven/org.apache.tomcat/tomcat@9.0.80",
				installPath: "/opt/billing/tomcat/lib/catalina.jar",
			});
			inventory.createComponent({
				id: "comp-fastjson",
				systemId: sys1.id,
				source: "agent_jar",
				ecosystem: "maven",
				name: "fastjson",
				version: "1.2.68",
				purl: "pkg:maven/com.alibaba/fastjson@1.2.68",
				installPath: "/opt/billing/app/BOOT-INF/lib/fastjson-1.2.68.jar",
			});
			inventory.createComponent({
				id: "comp-safe",
				systemId: sys2.id,
				source: "manual",
				ecosystem: "npm",
				name: "lodash",
				version: "4.17.21",
			});

			// Word notice attached to campaign + impact_match
			const wordNotice = inspection.notices.create({
				id: "notice-word",
				title: "关于开展 Apache Tomcat 漏洞排查的通知",
				source_filename: "2026-Tomcat漏洞排查通知.docx",
				file_type: "docx",
				file_sha256: "b".repeat(64),
				storage_path: "notices/notice-word",
				raw_text: "请排查 Tomcat <9.0.85 版本",
				extracted_json: JSON.stringify({
					title: "关于开展 Apache Tomcat 漏洞排查的通知",
					affectedProducts: [{ name: "tomcat", versionConstraint: "<9.0.85" }],
				}),
				parse_status: "confirmed",
				parse_error: null,
				created_at: 1000,
				updated_at: 1000,
			});
			const campaign = inspection.campaigns.create({
				id: "camp-tomcat",
				notice_id: wordNotice.id,
				title: "Tomcat 专项版本排查",
				risk_type: "component",
				scope_summary: "生产环境 Java 系统",
				deadline_at: Date.now() + 86_400_000,
				status: "collecting",
				created_by: "admin",
				created_at: 1000,
				updated_at: 1000,
			});
			inspection.impactMatches.create({
				id: "match-tomcat",
				campaign_id: campaign.id,
				system_id: sys1.id,
				match_mode: "deterministic_sbom",
				confidence: 0.96,
				matched_components: JSON.stringify([{ name: "tomcat", version: "9.0.80", ecosystem: "maven" }]),
				reason: "SBOM 命中 tomcat@9.0.80，满足通知规则 <9.0.85",
				operator_decision: "confirmed_in",
				updated_at: 1000,
			});

			// Standalone parsed PDF notice (not yet bound to a campaign) matching fastjson@1.2.68
			inspection.notices.create({
				id: "notice-pdf",
				title: "Fastjson 历史版本安全通报",
				source_filename: "Fastjson-安全风险通报.pdf",
				file_type: "pdf",
				file_sha256: "c".repeat(64),
				storage_path: "notices/notice-pdf",
				raw_text: "请排查 fastjson <=1.2.80",
				extracted_json: JSON.stringify({
					title: "Fastjson 历史版本安全通报",
					affectedProducts: [{ name: "fastjson", versionConstraint: "<=1.2.80" }],
				}),
				parse_status: "parsed",
				parse_error: null,
				created_at: 2000,
				updated_at: 2000,
			});
		} finally {
			db.close();
		}

		// Verify JSON summary endpoint
		const issuesReply = await req(f.origin, "GET", "/api/inventory/issues", { cookie: adminCookie });
		expect(issuesReply.status).toBe(200);
		const summary = issuesReply.body as {
			systems: Array<{ hasIssues: boolean }>;
			findings: Array<{ noticeFilename: string; componentName: string; componentVersion: string; versionRule: string }>;
		};
		expect(summary.systems).toHaveLength(2);
		expect(summary.systems.filter((s) => s.hasIssues)).toHaveLength(1);
		expect(summary.findings.length).toBeGreaterThanOrEqual(2);
		expect(summary.findings).toEqual(
			expect.arrayContaining([
				expect.objectContaining({
					noticeFilename: "2026-Tomcat漏洞排查通知.docx",
					componentName: "tomcat",
					componentVersion: "9.0.80",
					versionRule: "<9.0.85",
				}),
				expect.objectContaining({
					noticeFilename: "Fastjson-安全风险通报.pdf",
					componentName: "fastjson",
					componentVersion: "1.2.68",
					versionRule: "<=1.2.80",
				}),
			]),
		);

		// Verify Excel binary export endpoint
		const exportReply = await req(f.origin, "GET", "/api/inventory/export", { cookie: adminCookie });
		expect(exportReply.status).toBe(200);
		expect(String(exportReply.headers["content-type"])).toContain(
			"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
		);
		const workbook = new ExcelJS.Workbook();
		await workbook.xlsx.load(exportReply.raw as unknown as ArrayBuffer);
		expect(workbook.worksheets.map((s) => s.name)).toEqual([
			"资产问题总览",
			"存在问题的应用与版本明细",
			"全量 SBOM 组件明细",
		]);

		// Sheet 1 checks: formula injection escaped on system name, exact problematic apps summarized
		const overviewSheet = workbook.getWorksheet("资产问题总览");
		expect(overviewSheet?.rowCount).toBe(3); // header + 2 systems
		const overviewRows: Array<{ name: string; code: string; apps: string }> = [];
		overviewSheet?.eachRow((row, rowNumber) => {
			if (rowNumber === 1) return;
			overviewRows.push({
				name: String(row.getCell(1).value ?? ""),
				code: String(row.getCell(2).value ?? ""),
				apps: String(row.getCell(12).value ?? ""),
			});
		});
		const billingRow = overviewRows.find((r) => r.code === "SYS-BILL");
		expect(billingRow?.name.startsWith("'=")).toBe(true);
		expect(billingRow?.apps).toContain("tomcat@9.0.80");
		expect(billingRow?.apps).toContain("fastjson@1.2.68");

		// Sheet 2 checks: both Word and PDF findings with exact versions and rules
		const detailSheet = workbook.getWorksheet("存在问题的应用与版本明细");
		expect(detailSheet?.rowCount).toBe(3); // header + 2 findings
		const detailRows: string[] = [];
		detailSheet?.eachRow((row, rowNumber) => {
			if (rowNumber === 1) return;
			detailRows.push((row.values as unknown[]).map((v) => String(v ?? "")).join(" | "));
		});
		expect(
			detailRows.some(
				(r) => r.includes("2026-Tomcat漏洞排查通知.docx") && r.includes("9.0.80") && r.includes("<9.0.85"),
			),
		).toBe(true);
		expect(
			detailRows.some((r) => r.includes("Fastjson-安全风险通报.pdf") && r.includes("1.2.68") && r.includes("<=1.2.80")),
		).toBe(true);

		// Sheet 3 checks: all 3 SBOM components listed, 2 flagged "是", 1 flagged "否"
		const sbomSheet = workbook.getWorksheet("全量 SBOM 组件明细");
		expect(sbomSheet?.rowCount).toBe(4); // header + 3 components
		const sbomRows: string[] = [];
		sbomSheet?.eachRow((row, rowNumber) => {
			if (rowNumber === 1) return;
			sbomRows.push((row.values as unknown[]).map((v) => String(v ?? "")).join(" | "));
		});
		expect(sbomRows.some((r) => r.includes("tomcat") && r.includes("9.0.80") && r.includes("是"))).toBe(true);
		expect(sbomRows.some((r) => r.includes("fastjson") && r.includes("1.2.68") && r.includes("是"))).toBe(true);
		expect(sbomRows.some((r) => r.includes("lodash") && r.includes("4.17.21") && r.includes("否"))).toBe(true);

		// Scoped export by systemId returns only sys-portal (0 findings, 1 SBOM row)
		const scopedReply = await req(f.origin, "GET", `/api/inventory/export?systemId=${sys2Id}`, {
			cookie: adminCookie,
		});
		expect(scopedReply.status).toBe(200);
		const scopedWb = new ExcelJS.Workbook();
		await scopedWb.xlsx.load(scopedReply.raw as unknown as ArrayBuffer);
		expect(scopedWb.getWorksheet("资产问题总览")?.rowCount).toBe(2);
		expect(scopedWb.getWorksheet("全量 SBOM 组件明细")?.rowCount).toBe(2);
	});

	it("enforces CSRF origin checks, prevents self-lockout, closes IDOR/oracle leaks, and returns offline killerApp + rule sync", async () => {
		const f = await startFixture();
		const setup = await req(f.origin, "POST", "/api/auth/setup", {
			body: { username: "admin", password: "AdminPassword!2026" },
		});
		const adminCookie = cookiePair(setup.headers);

		// Cross-origin login & logout rejected with 403
		const crossLogin = await req(f.origin, "POST", "/api/auth/login", {
			body: { username: "admin", password: "AdminPassword!2026" },
			headers: { origin: "https://evil.example" },
		});
		expect(crossLogin.status).toBe(403);
		const crossLogout = await req(f.origin, "POST", "/api/auth/logout", {
			cookie: adminCookie,
			body: {},
			headers: { origin: "https://evil.example" },
		});
		expect(crossLogout.status).toBe(403);

		// Create a second admin & an agents-only operator
		const createdAdmin = await req(f.origin, "POST", "/api/users", {
			cookie: adminCookie,
			body: { username: "admin2", password: "AdminTwoPass!2026", role: "admin" },
		});
		expect(createdAdmin.status).toBe(201);
		const admin2Id = (createdAdmin.body as { user: { id: string } }).user.id;
		const admin2Login = await req(f.origin, "POST", "/api/auth/login", {
			body: { username: "admin2", password: "AdminTwoPass!2026" },
		});
		const admin2Cookie = cookiePair(admin2Login.headers);

		// Admin cannot self-disable or self-demote
		expect(
			(
				await req(f.origin, "PATCH", `/api/users/${admin2Id}`, {
					cookie: admin2Cookie,
					body: { enabled: false },
				})
			).status,
		).toBe(400);
		expect(
			(
				await req(f.origin, "PATCH", `/api/users/${admin2Id}`, {
					cookie: admin2Cookie,
					body: { role: "user" },
				})
			).status,
		).toBe(400);

		const createdAgentOp = await req(f.origin, "POST", "/api/users", {
			cookie: adminCookie,
			body: {
				username: "agentop",
				password: "AgentOpPass!2026",
				role: "user",
				permissions: ["agents:read", "agents:manage"],
			},
		});
		expect(createdAgentOp.status).toBe(201);
		const opCookie = cookiePair(
			(
				await req(f.origin, "POST", "/api/auth/login", {
					body: { username: "agentop", password: "AgentOpPass!2026" },
				})
			).headers,
		);

		// Unauthorized user receives 403 (not 404 oracle) on non-existent system/campaign subroutes
		expect((await req(f.origin, "GET", "/api/inventory/systems/no-such-sys/owners", { cookie: opCookie })).status).toBe(
			403,
		);
		expect(
			(await req(f.origin, "POST", "/api/campaigns/no-such-camp/match", { cookie: opCookie, body: {} })).status,
		).toBe(403);
		// agents:manage alone cannot invoke inventory sbom/collect without inventory:write
		expect(
			(
				await req(f.origin, "POST", "/api/inventory/systems/no-such-sys/sbom/collect", {
					cookie: opCookie,
					body: { agentId: "node-1" },
				})
			).status,
		).toBe(403);

		// Enrich agent list & detail with killerApp + offlineReason from guard_detected_kill audit
		const enrolled = await req(f.origin, "POST", "/api/agents/enroll", {
			cookie: adminCookie,
			body: {
				agentId: "win-killed-1",
				hostname: "win-killed-1.internal",
				osType: "windows",
				osDistro: "Windows Server 2022",
				osArch: "amd64",
				agentVersion: "1.0.0",
				label: "killed-test",
			},
		});
		expect(enrolled.status).toBe(201);
		f.manager.store.updateAgent("win-killed-1", { online: false, protectionState: "abnormal_offline" });
		f.manager.store.appendAudit({
			id: "audit-killer-1",
			agentId: "win-killed-1",
			hostname: "win-killed-1.internal",
			eventType: "guard_detected_kill",
			severity: "critical",
			occurredAt: Date.now(),
			detailJson: JSON.stringify({
				source: "guard",
				signalOrAction: "exit_code_1",
				killerApp: "任务管理器 (Taskmgr.exe)",
				killerPid: 5120,
				offlineReason: "被「任务管理器 (Taskmgr.exe)」(PID 5120) 终止",
			}),
		});
		// Horizontal isolation: unassigned normal user (opCookie) sees 0 agents; admin sees win-killed-1 with killerApp
		const unassignedAgentsRes = await req(f.origin, "GET", "/api/agents", { cookie: opCookie });
		expect(unassignedAgentsRes.status).toBe(200);
		expect((unassignedAgentsRes.body as { agents: unknown[] }).agents).toHaveLength(0);

		const agentsRes = await req(f.origin, "GET", "/api/agents", { cookie: adminCookie });
		expect(agentsRes.status).toBe(200);
		const listed = (agentsRes.body as { agents: Array<{ id: string; killerApp?: string; offlineReason?: string }> })
			.agents;
		const foundAgent = listed.find((a) => a.id === "win-killed-1");
		expect(foundAgent?.killerApp).toBe("任务管理器 (Taskmgr.exe)");
		expect(foundAgent?.offlineReason).toContain("任务管理器 (Taskmgr.exe)");

		// Security headers present
		expect(agentsRes.headers["x-frame-options"]).toBe("DENY");
		expect(agentsRes.headers["referrer-policy"]).toBe("no-referrer");

		// Sync rules from parsed Word/PDF notice via POST /api/rules/sync-from-notices
		const db = openDatabase(join(f.dir, "sentinel.db"));
		try {
			const inspection = createInspectionStore(db);
			inspection.notices.create({
				id: "notice-sync-1",
				title: "OpenSSL 安全版本核查通知",
				source_filename: "OpenSSL紧急核查通知.pdf",
				file_type: "pdf",
				file_sha256: "e".repeat(64),
				storage_path: "notices/notice-sync-1",
				raw_text: "请核查 OpenSSL <3.0.15 版本",
				extracted_json: JSON.stringify({
					title: "OpenSSL 安全版本核查通知",
					riskTypes: ["组件漏洞"],
					scopeDescription: "全网 Linux 与 Windows 主机",
					affectedProducts: [{ name: "OpenSSL", versionConstraint: "<3.0.15", keywords: ["openssl"] }],
					deadlineAt: null,
					checklistItems: [
						{
							title: "核查 OpenSSL 运行版本",
							category: "加密组件",
							requirement: "确认主机未运行低于 3.0.15 的 OpenSSL 版本",
							fillGuide: "附上只读版本输出截图",
							suggestedProbeKey: "service_version",
							requiredEvidence: "command_output",
						},
					],
				}),
				parse_status: "parsed",
				parse_error: null,
				created_at: 2000,
				updated_at: 2000,
			});
		} finally {
			db.close();
		}
		const syncForbidden = await req(f.origin, "POST", "/api/rules/sync-from-notices", {
			cookie: opCookie,
			body: {},
		});
		expect(syncForbidden.status).toBe(403);
		const syncOk = await req(f.origin, "POST", "/api/rules/sync-from-notices", {
			cookie: adminCookie,
			body: {},
		});
		expect(syncOk.status).toBe(200);
		expect(syncOk.body).toMatchObject({ syncedNotices: 1, createdCount: 1 });
		const rulesAfter = await req(f.origin, "GET", "/api/rules", { cookie: adminCookie });
		expect(JSON.stringify(rulesAfter.body)).toContain("核查 OpenSSL 运行版本");
		expect(JSON.stringify(rulesAfter.body)).toContain("OpenSSL紧急核查通知.pdf");
	});

	it("enforces granular remediation actions, admin-only delete permissions, per-user asset/component isolation, and enriched IP/OS/app reports", async () => {
		const f = await startFixture();
		const setup = await req(f.origin, "POST", "/api/auth/setup", {
			body: { username: "admin", password: "AdminPassword!2026" },
		});
		const adminCookie = cookiePair(setup.headers);

		// Seed two systems with hosts, agents, SBOM components, campaign, match, result, and remediation tasks
		const sysA = (
			await req(f.origin, "POST", "/api/inventory/systems", {
				cookie: adminCookie,
				body: { code: "SYS-A", name: "核心支付系统", department: "清算部", techStack: ["Java", "Tomcat"] },
			})
		).body as { id: string };
		const sysB = (
			await req(f.origin, "POST", "/api/inventory/systems", {
				cookie: adminCookie,
				body: { code: "SYS-B", name: "内部门户系统", department: "门户部", techStack: ["Nginx"] },
			})
		).body as { id: string };

		const enrolled = await req(f.origin, "POST", "/api/agents/enroll", {
			cookie: adminCookie,
			body: {
				agentId: "agent-kylin-pay",
				hostname: "pay-node-01.internal",
				osType: "kylinos",
				osDistro: "Kylin Linux Advanced Server V10",
				osArch: "arm64",
				agentVersion: "1.0.0",
				label: "pay-node",
			},
		});
		expect(enrolled.status).toBe(201);

		await req(f.origin, "POST", `/api/inventory/systems/${sysA.id}/assets`, {
			cookie: adminCookie,
			body: {
				hostname: "pay-node-01.internal",
				hostIp: "10.20.1.11",
				osType: "kylinos",
				osArch: "arm64",
				agentId: "agent-kylin-pay",
			},
		});
		await req(f.origin, "POST", `/api/inventory/systems/${sysB.id}/assets`, {
			cookie: adminCookie,
			body: { hostname: "portal-02.internal", hostIp: "10.20.2.22", osType: "linux", osArch: "amd64" },
		});
		const ownerA = (
			await req(f.origin, "POST", `/api/inventory/systems/${sysA.id}/owners`, {
				cookie: adminCookie,
				body: { name: "王运维", role: "primary", imChannel: "feishu", imUserId: "ou_wang" },
			})
		).body as { id: string };

		const db = openDatabase(join(f.dir, "sentinel.db"));
		let compTomcatId = "";
		let compFastjsonId = "";
		let taskAId = "";
		let taskBId = "";
		let campaignId = "";
		try {
			const inventory = createInventoryStore(db);
			const inspection = createInspectionStore(db);
			compTomcatId = inventory.createComponent({
				systemId: sysA.id,
				agentId: "agent-kylin-pay",
				source: "agent_jar",
				ecosystem: "maven",
				name: "apache-tomcat",
				version: "9.0.80",
				purl: "pkg:maven/org.apache.tomcat/apache-tomcat@9.0.80",
				installPath: "/opt/tomcat9",
			}).id;
			compFastjsonId = inventory.createComponent({
				systemId: sysA.id,
				agentId: "agent-kylin-pay",
				source: "agent_jar",
				ecosystem: "maven",
				name: "fastjson",
				version: "1.2.80",
				purl: "pkg:maven/com.alibaba/fastjson@1.2.80",
				installPath: "/opt/app/lib/fastjson-1.2.80.jar",
			}).id;
			inventory.createComponent({
				systemId: sysB.id,
				source: "import",
				ecosystem: "os",
				name: "nginx",
				version: "1.24.0",
			});

			const notice = inspection.notices.create({
				id: "notice-rep-1",
				title: "Tomcat 专项排查通知",
				source_filename: "Tomcat紧急排查.docx",
				file_type: "docx",
				file_sha256: "f".repeat(64),
				storage_path: "notices/notice-rep-1",
				raw_text: "Tomcat <9.0.85",
				extracted_json: JSON.stringify({
					title: "Tomcat 专项排查通知",
					riskTypes: ["中间件漏洞"],
					scopeDescription: "生产支付系统",
					affectedProducts: [{ name: "tomcat", versionConstraint: "<9.0.85", keywords: ["apache-tomcat"] }],
					deadlineAt: null,
					checklistItems: [
						{
							title: "Tomcat 版本核查",
							category: "中间件",
							requirement: "确认版本 >= 9.0.85",
							fillGuide: "提供截图",
							requiredEvidence: "command_output",
						},
					],
				}),
				parse_status: "confirmed",
				parse_error: null,
				created_at: 1000,
				updated_at: 1000,
			});
			const camp = inspection.campaigns.create({
				id: "camp-rep-1",
				notice_id: notice.id,
				title: "Q2 中间件漏洞排查",
				risk_type: "中间件漏洞",
				scope_summary: "核心支付主机",
				deadline_at: Date.now() + 86_400_000,
				status: "collecting",
				created_by: "admin",
				created_at: 1000,
				updated_at: 1000,
			});
			campaignId = camp.id;
			const item = inspection.checklistItems.create({
				id: "ci-rep-1",
				campaign_id: camp.id,
				seq: 1,
				category: "中间件",
				title: "Tomcat 版本核查",
				requirement: "确认版本 >= 9.0.85",
				fill_guide: "提供截图",
				mapped_rule_id: null,
				probe_key: "service_version",
				probe_params_json: "{}",
				required_evidence: "command_output",
			});
			inspection.impactMatches.create({
				id: "im-rep-a",
				campaign_id: camp.id,
				system_id: sysA.id,
				match_mode: "deterministic_sbom",
				confidence: 0.96,
				matched_components: JSON.stringify([
					{ id: compTomcatId, name: "apache-tomcat", version: "9.0.80" },
					{ id: compFastjsonId, name: "fastjson", version: "1.2.68" },
				]),
				reason: "命中 apache-tomcat 9.0.80 (<9.0.85)",
				operator_decision: "confirmed_in",
				updated_at: 1000,
			});
			const dispatchA = inspection.dispatches.create({
				id: "disp-a",
				campaign_id: camp.id,
				system_id: sysA.id,
				owner_id: ownerA.id,
				agent_id: "agent-kylin-pay",
				fill_token_hash: "1".repeat(64),
				dispatch_channel: "im_and_agent",
				im_status: "sent",
				im_error: null,
				agent_job_status: "done",
				fill_status: "submitted",
				sent_at: 1000,
				submitted_at: 1100,
				deadline_at: camp.deadline_at,
			});
			const resA = inspection.results.create({
				id: "res-a",
				campaign_id: camp.id,
				dispatch_id: dispatchA.id,
				system_id: sysA.id,
				checklist_item_id: item.id,
				source_type: "merged",
				verdict: "hit",
				evidence_text: "Apache Tomcat/9.0.80",
				evidence_files: "[]",
				ai_triage_flag: "verified",
				ai_triage_reason: "确认版本低于 9.0.85",
				ai_triage_confidence: 0.95,
				human_verdict: "hit",
				human_reviewer: "admin",
				created_at: 1100,
				updated_at: 1100,
			});
			taskAId = inspection.remediationTasks.create({
				id: "task-a",
				campaign_id: camp.id,
				result_id: resA.id,
				system_id: sysA.id,
				owner_id: ownerA.id,
				title: "升级核心支付系统 Tomcat 至 9.0.85+",
				severity: "high",
				status: "open",
				dispute_reason: null,
				remediation_note: null,
				due_at: Date.now() + 86_400_000,
				remind_count: 0,
				last_reminded_at: null,
				verified_by: null,
				closed_at: null,
				created_at: 1100,
				updated_at: 1100,
			}).id;
			taskBId = inspection.remediationTasks.create({
				id: "task-b",
				campaign_id: camp.id,
				result_id: resA.id,
				system_id: sysB.id,
				owner_id: null,
				title: "升级门户系统 Nginx",
				severity: "medium",
				status: "open",
				dispute_reason: null,
				remediation_note: null,
				due_at: Date.now() + 86_400_000,
				remind_count: 0,
				last_reminded_at: null,
				verified_by: null,
				closed_at: null,
				created_at: 1100,
				updated_at: 1100,
			}).id;
		} finally {
			db.close();
		}

		// Requirement 3: Generated report includes IP address, OS type, affected middleware/component, and exact problematic version
		const reportRes = await req(f.origin, "POST", `/api/campaigns/${campaignId}/report`, {
			cookie: adminCookie,
			body: {},
		});
		expect(reportRes.status).toBe(201);
		const md = (reportRes.body as { markdown_content: string }).markdown_content;
		expect(md).toContain("10.20.1.11");
		expect(md).toContain("pay-node-01.internal");
		expect(md).toContain("银河麒麟 OS");
		expect(md).toContain("arm64");
		expect(md).toContain("中间件 Apache Tomcat");
		expect(md).toContain("apache-tomcat");
		expect(md).toContain("9.0.80");
		expect(md).toContain("&lt;9.0.85");
		// Make the mixed-component match pending and lower-confidence so an unauthorized rematch
		// would overwrite both the sibling component and its operator decision.
		const reviewDb = openDatabase(join(f.dir, "sentinel.db"));
		try {
			reviewDb
				.prepare("UPDATE impact_matches SET confidence = 0.4, operator_decision = 'pending' WHERE id = ?")
				.run("im-rep-a");
		} finally {
			reviewDb.close();
		}

		// Requirement 1, 2, 4: Create normal user with granular permissions (NO delete, ONLY remediation:read + remediation:submit, NO assigned systems yet)
		const createWorker = await req(f.origin, "POST", "/api/users", {
			cookie: adminCookie,
			body: {
				username: "worker_li",
				displayName: "李运维",
				password: "WorkerUserPass!2026",
				role: "user",
				permissions: [
					"inventory:read",
					"inventory:write",
					"campaigns:manage",
					"remediation:read",
					"remediation:submit",
					"rules:read",
					"rules:write",
					"settings:models",
				],
				assignedSystemIds: [],
				assignedComponentIds: [],
			},
		});
		expect(createWorker.status).toBe(201);
		const workerId = (createWorker.body as { user: { id: string } }).user.id;
		const workerCookie = cookiePair(
			(
				await req(f.origin, "POST", "/api/auth/login", {
					body: { username: "worker_li", password: "WorkerUserPass!2026" },
				})
			).headers,
		);

		// Before assignment: normal user sees 0 systems and gets 403 on unassigned system/task
		const emptySystems = await req(f.origin, "GET", "/api/inventory/systems", { cookie: workerCookie });
		expect(emptySystems.status).toBe(200);
		expect((emptySystems.body as { systems: unknown[] }).systems).toHaveLength(0);
		expect(
			(await req(f.origin, "GET", `/api/inventory/systems/${sysA.id}/sbom`, { cookie: workerCookie })).status,
		).toBe(403);
		expect((await req(f.origin, "GET", `/api/remediation/${taskAId}`, { cookie: workerCookie })).status).toBe(403);

		// Admin assigns ONLY sysA and ONLY compTomcatId to worker_li via PUT /api/inventory/systems/:id/assignments
		const assignRes = await req(f.origin, "PUT", `/api/inventory/systems/${sysA.id}/assignments`, {
			cookie: adminCookie,
			body: { assignments: [{ userId: workerId, componentIds: [compTomcatId] }] },
		});
		expect(assignRes.status).toBe(200);

		// After assignment: worker_li sees ONLY sysA (not sysB) and ONLY apache-tomcat (not fastjson!)
		const scopedSystems = await req(f.origin, "GET", "/api/inventory/systems", { cookie: workerCookie });
		expect((scopedSystems.body as { systems: Array<{ id: string }> }).systems.map((s) => s.id)).toEqual([sysA.id]);
		const scopedSbom = await req(f.origin, "GET", `/api/inventory/systems/${sysA.id}/sbom`, { cookie: workerCookie });
		expect(scopedSbom.status).toBe(200);
		expect((scopedSbom.body as { components: Array<{ id: string }> }).components.map((c) => c.id)).toEqual([
			compTomcatId,
		]);
		expect(
			(await req(f.origin, "GET", `/api/inventory/components/${compFastjsonId}`, { cookie: workerCookie })).status,
		).toBe(403);
		expect(
			(await req(f.origin, "GET", `/api/inventory/systems/${sysB.id}/sbom`, { cookie: workerCookie })).status,
		).toBe(403);
		const scopedMatches = await req(f.origin, "GET", `/api/campaigns/${campaignId}/matches`, {
			cookie: workerCookie,
		});
		expect(scopedMatches.status).toBe(200);
		expect(JSON.stringify(scopedMatches.body)).toContain(compTomcatId);
		expect(JSON.stringify(scopedMatches.body)).not.toContain(compFastjsonId);
		expect(
			(
				await req(f.origin, "POST", `/api/campaigns/${campaignId}/match`, {
					cookie: workerCookie,
					body: {},
				})
			).status,
		).toBe(403);
		const untouchedMatch = await req(f.origin, "GET", `/api/campaigns/${campaignId}/matches`, {
			cookie: adminCookie,
		});
		expect(JSON.stringify(untouchedMatch.body)).toContain(compFastjsonId);
		expect(untouchedMatch.body).toMatchObject({ matches: [{ confidence: 0.4, operator_decision: "pending" }] });
		expect(
			(
				await req(f.origin, "POST", `/api/campaigns/${campaignId}/matches/im-rep-a/decision`, {
					cookie: workerCookie,
					body: { decision: "confirmed_out" },
				})
			).status,
		).toBe(403);
		expect(
			(
				await req(f.origin, "POST", `/api/campaigns/${campaignId}/matches/im-rep-a/decision`, {
					cookie: adminCookie,
					body: { decision: "confirmed_in" },
				})
			).status,
		).toBe(200);

		// Component-only access cannot read or mutate a whole-system task without component provenance.
		const scopedTasks = await req(f.origin, "GET", "/api/remediation", { cookie: workerCookie });
		expect((scopedTasks.body as { tasks: Array<{ id: string }> }).tasks.map((t) => t.id)).toEqual([]);
		expect((await req(f.origin, "GET", `/api/remediation/${taskAId}`, { cookie: workerCookie })).status).toBe(403);
		expect((await req(f.origin, "GET", `/api/remediation/${taskBId}`, { cookie: workerCookie })).status).toBe(403);
		expect(
			(
				await req(f.origin, "POST", `/api/remediation/${taskAId}/submit`, {
					cookie: workerCookie,
					body: { ownerId: ownerA.id, note: "组件权限不能整机提交" },
				})
			).status,
		).toBe(403);
		const scanUser = await req(f.origin, "POST", "/api/users", {
			cookie: adminCookie,
			body: {
				username: "component_scanner",
				password: "ComponentScanner!2026",
				role: "user",
				permissions: ["remediation:scan"],
				assignedSystemIds: [sysA.id],
				assignedComponentIds: [compTomcatId],
			},
		});
		expect(scanUser.status).toBe(201);
		const scannerCookie = cookiePair(
			(
				await req(f.origin, "POST", "/api/auth/login", {
					body: { username: "component_scanner", password: "ComponentScanner!2026" },
				})
			).headers,
		);
		const componentScan = await req(f.origin, "POST", "/api/remediation/scan", {
			cookie: scannerCookie,
			body: {},
		});
		expect(componentScan.status).toBe(200);
		expect(componentScan.body).toEqual({ dueSoon: 0, overdue: 0, queued: 0 });
		expect((await req(f.origin, "GET", `/api/remediation/${taskAId}`, { cookie: adminCookie })).body).toMatchObject({
			task: { status: "open", last_reminded_at: null },
		});

		// A separate full-system grant restores the legitimate normal-user workflow, without admin role.
		const fullAssignment = await req(f.origin, "PUT", `/api/inventory/systems/${sysA.id}/assignments`, {
			cookie: adminCookie,
			body: { assignments: [{ userId: workerId, componentIds: [] }] },
		});
		expect(fullAssignment.status).toBe(200);
		const fullCookie = cookiePair(
			(
				await req(f.origin, "POST", "/api/auth/login", {
					body: { username: "worker_li", password: "WorkerUserPass!2026" },
				})
			).headers,
		);
		const fullTasks = await req(f.origin, "GET", "/api/remediation", { cookie: fullCookie });
		expect((fullTasks.body as { tasks: Array<{ id: string }> }).tasks.map((t) => t.id)).toEqual([taskAId]);
		expect((await req(f.origin, "GET", `/api/remediation/${taskAId}`, { cookie: fullCookie })).status).toBe(200);
		// Requirement 1: Granular remediation action permissions
		// Missing remediation:dispute / remediation:escalate / remediation:scan -> 403
		expect(
			(
				await req(f.origin, "POST", `/api/remediation/${taskAId}/dispute`, {
					cookie: fullCookie,
					body: { ownerId: ownerA.id, reason: "测试无权限争议" },
				})
			).status,
		).toBe(403);
		expect(
			(
				await req(f.origin, "POST", `/api/remediation/${taskAId}/escalate`, {
					cookie: fullCookie,
					body: { reason: "测试无权限升级" },
				})
			).status,
		).toBe(403);
		expect((await req(f.origin, "POST", "/api/remediation/scan", { cookie: fullCookie, body: {} })).status).toBe(403);
		// Granted remediation:submit -> 200 (moves taskA to pending_verify), then missing finalize/retest -> 403
		expect(
			(
				await req(f.origin, "POST", `/api/remediation/${taskAId}/submit`, {
					cookie: fullCookie,
					body: { ownerId: ownerA.id, note: "已升级至 Tomcat 9.0.88" },
				})
			).status,
		).toBe(200);
		expect(
			(await req(f.origin, "POST", `/api/remediation/${taskAId}/retest`, { cookie: fullCookie, body: {} })).status,
		).toBe(403);
		expect(
			(
				await req(f.origin, "POST", `/api/remediation/${taskAId}/finalize`, {
					cookie: fullCookie,
					body: { verdict: "verified_closed", reason: "无权终审" },
				})
			).status,
		).toBe(403);

		// Requirement 4: Delete buttons / APIs strictly controlled by inventory:delete & rules:delete
		const createdRule = (
			await req(f.origin, "POST", "/api/rules", {
				cookie: workerCookie,
				body: { category: "测试", title: "测试规则", description: "测试", probeKey: null, tags: ["test"] },
			})
		).body as { id: string };
		// Has inventory:write & rules:write, but NOT inventory:delete / rules:delete -> 403!
		expect((await req(f.origin, "DELETE", `/api/inventory/systems/${sysA.id}`, { cookie: workerCookie })).status).toBe(
			403,
		);
		expect((await req(f.origin, "DELETE", `/api/rules/${createdRule.id}`, { cookie: workerCookie })).status).toBe(403);
		// Granted settings:models -> 200, missing settings:im -> 403
		expect((await req(f.origin, "GET", "/api/models", { cookie: workerCookie })).status).toBe(200);
		expect((await req(f.origin, "GET", "/api/settings/im", { cookie: workerCookie })).status).toBe(403);

		// Admin grants rules:delete -> now DELETE /api/rules/:id succeeds
		await req(f.origin, "PATCH", `/api/users/${workerId}`, {
			cookie: adminCookie,
			body: { permissions: ["inventory:read", "rules:read", "rules:write", "rules:delete"] },
		});
		expect((await req(f.origin, "DELETE", `/api/rules/${createdRule.id}`, { cookie: workerCookie })).status).toBe(200);
	}, 20_000);

	it("exports archived and live-draft reports as Word (.docx) and Excel (.xlsx) with RBAC enforcement", async () => {
		const f = await startFixture();
		const setup = await req(f.origin, "POST", "/api/auth/setup", {
			body: { username: "admin", password: "AdminPassword!2026" },
		});
		expect(setup.status).toBe(201);
		const adminCookie = cookiePair(setup.headers);

		// Create system, asset, component, campaign, and archive a report
		const sys = (
			await req(f.origin, "POST", "/api/inventory/systems", {
				cookie: adminCookie,
				body: { code: "SYS-RPT-1", name: "支付结算系统", department: "核心部" },
			})
		).body as { id: string };
		await req(f.origin, "POST", `/api/inventory/systems/${sys.id}/assets`, {
			cookie: adminCookie,
			body: { hostIp: "10.66.0.15", hostname: "pay-node-01", osType: "kylinos", osArch: "arm64" },
		});
		const campaignRes = await req(f.origin, "POST", "/api/campaigns", {
			cookie: adminCookie,
			body: {
				title: "2026-Q2 Tomcat 漏洞专项排查",
				riskType: "middleware",
				scopeSummary: "生产支付节点",
				deadlineAt: Date.now() + 86_400_000,
				checklistItems: [
					{
						title: "核查 Tomcat 版本",
						category: "中间件",
						requirement: "检查是否存在低于 9.0.85 的版本",
						fillGuide: "提供 catalina version 输出",
						requiredEvidence: "command_output",
					},
				],
			},
		});
		expect(campaignRes.status).toBe(201);
		const campaign = (campaignRes.body as { campaign: { id: string } }).campaign;
		// Record a confirmed match for sys so campaign covers ONLY sys.id
		{
			const db = openDatabase(join(f.dir, "sentinel.db"));
			try {
				const insp = createInspectionStore(db);
				insp.impactMatches.create({
					id: "match-rpt-sys-1",
					campaign_id: campaign.id,
					system_id: sys.id,
					match_mode: "deterministic_sbom",
					confidence: 0.95,
					matched_components: "[]",
					reason: "确认支付结算系统受影响",
					operator_decision: "confirmed_in",
					updated_at: Date.now(),
				});
			} finally {
				db.close();
			}
		}
		const archivedRes = await req(f.origin, "POST", `/api/campaigns/${campaign.id}/report`, {
			cookie: adminCookie,
			body: {},
		});
		expect(archivedRes.status).toBe(201);
		const archived = archivedRes.body as { id: string; title: string };
		expect(archived.id).toBeTruthy();

		// 1. GET ?format=docx returns a valid Word document
		const getDocx = await req(f.origin, "GET", `/api/reports/${archived.id}/export?format=docx`, {
			cookie: adminCookie,
		});
		expect(getDocx.status).toBe(200);
		expect(String(getDocx.headers["content-type"])).toBe(
			"application/vnd.openxmlformats-officedocument.wordprocessingml.document",
		);
		expect(String(getDocx.headers["content-disposition"])).toContain(".docx");
		const parsedSaved = await parseNoticeDocument({ filename: "saved.docx", data: getDocx.raw });
		expect(parsedSaved.text).toContain("2026-Q2 Tomcat 漏洞专项排查");

		// 2. POST format=docx with unsaved draft overrides renders the edited draft
		const draftMarkdown = [
			"# 修订版排查报告",
			"",
			"## 受影响主机环境与应用组件明细",
			"| 系统 | IP 地址 | 操作系统类型 | 受影响应用/中间件 | 问题版本 |",
			"| --- | --- | --- | --- | --- |",
			"| 支付结算系统 | 10.66.0.15 | 银河麒麟 OS (arm64) | 中间件 Apache Tomcat | apache-tomcat@9.0.80 (<9.0.85) |",
		].join("\n");
		const postDocx = await req(f.origin, "POST", `/api/reports/${archived.id}/export`, {
			cookie: adminCookie,
			body: { format: "docx", title: "修订版排查报告", markdown_content: draftMarkdown },
		});
		expect(postDocx.status).toBe(200);
		const parsedDraft = await parseNoticeDocument({ filename: "draft.docx", data: postDocx.raw });
		expect(parsedDraft.text).toContain("10.66.0.15");
		expect(parsedDraft.text).toContain("apache-tomcat@9.0.80 (<9.0.85)");

		// 3. POST format=xlsx returns a multi-sheet Excel workbook
		const postXlsx = await req(f.origin, "POST", `/api/reports/${archived.id}/export`, {
			cookie: adminCookie,
			body: { format: "xlsx", title: "表格版排查报告", markdown_content: draftMarkdown },
		});
		expect(postXlsx.status).toBe(200);
		expect(String(postXlsx.headers["content-type"])).toBe(
			"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
		);
		expect(String(postXlsx.headers["content-disposition"])).toContain(".xlsx");
		const wb = new ExcelJS.Workbook();
		await wb.xlsx.load(postXlsx.raw as unknown as ArrayBuffer);
		expect(wb.worksheets.map((s) => s.name)).toEqual(["报告概览与正文", "受影响主机环境与应用组件明细"]);
		expect(String(wb.getWorksheet("受影响主机环境与应用组件明细")?.getCell("B2").value)).toBe("10.66.0.15");

		// 4. RBAC: user without reports permission gets 403; user with reports:read only gets saved content (cannot override draft)
		const noPermUser = await req(f.origin, "POST", "/api/users", {
			cookie: adminCookie,
			body: {
				username: "no_rpt_user",
				displayName: "无报告权限",
				password: "NoRptPassword!2026",
				role: "user",
				permissions: ["dashboard:view"],
			},
		});
		const noPermId = (noPermUser.body as { user: { id: string } }).user.id;
		const noPermCookie = cookiePair(
			(
				await req(f.origin, "POST", "/api/auth/login", {
					body: { username: "no_rpt_user", password: "NoRptPassword!2026" },
				})
			).headers,
		);
		expect(
			(await req(f.origin, "GET", `/api/reports/${archived.id}/export?format=docx`, { cookie: noPermCookie })).status,
		).toBe(403);
		expect(
			(
				await req(f.origin, "POST", `/api/reports/${archived.id}/export`, {
					cookie: noPermCookie,
					body: { format: "xlsx" },
				})
			).status,
		).toBe(403);

		// Grant reports:read ONLY without system assignment -> still 403 (horizontal isolation!)
		await req(f.origin, "PATCH", `/api/users/${noPermId}`, {
			cookie: adminCookie,
			body: { permissions: ["reports:read"], assignedSystemIds: [] },
		});
		expect(
			(
				await req(f.origin, "POST", `/api/reports/${archived.id}/export`, {
					cookie: noPermCookie,
					body: { format: "docx" },
				})
			).status,
		).toBe(403);

		// Assign sys.id to noPermUser -> read-only user CANNOT supply forged title/markdown overrides (403)
		await req(f.origin, "PATCH", `/api/users/${noPermId}`, {
			cookie: adminCookie,
			body: { permissions: ["reports:read"], assignedSystemIds: [sys.id] },
		});
		const forgedExport = await req(f.origin, "POST", `/api/reports/${archived.id}/export`, {
			cookie: noPermCookie,
			body: { format: "docx", title: "企图伪造标题", markdown_content: "# 企图注入的正文" },
		});
		expect(forgedExport.status).toBe(403);
		// Without content overrides, read-only user CAN export the archived report cleanly
		const readOnlyExport = await req(f.origin, "POST", `/api/reports/${archived.id}/export`, {
			cookie: noPermCookie,
			body: { format: "docx" },
		});
		expect(readOnlyExport.status).toBe(200);
		const parsedReadOnly = await parseNoticeDocument({ filename: "readonly.docx", data: readOnlyExport.raw });
		expect(parsedReadOnly.text).toContain("2026-Q2 Tomcat 漏洞专项排查");
		expect(parsedReadOnly.text).not.toContain("企图注入的正文");
	});
});
