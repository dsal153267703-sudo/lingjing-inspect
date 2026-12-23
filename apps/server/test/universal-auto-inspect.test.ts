import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { request as httpsRequest, type IncomingHttpHeaders } from "node:https";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { type DispatchAgentPort, DispatchService } from "../src/agents/dispatch-service.js";
import { createNotice } from "../src/agents/notice-extractor.js";
import {
	compileChecklistProbePlan,
	evaluateAgentProbeCompliance,
	validateProbeSpec,
} from "../src/agents/probe-compiler.js";
import { componentMatchConfidence, satisfiesVersion } from "../src/agents/sbom-matcher.js";
import { parseServerConfig } from "../src/config.js";
import { openDatabase } from "../src/db.js";
import type { AgentRequestResult } from "../src/endpoint/agent-gateway.js";
import { createInspectionStore } from "../src/inspection-store.js";
import { createInventoryStore } from "../src/inventory-store.js";
import type { StructuredLlm } from "../src/llm/llm-client.js";
import { createManagerServer, type ManagerInstance } from "../src/server.js";

const repoRoot = resolve(fileURLToPath(new URL("../../../", import.meta.url)));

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
		throw new Error("Refusing to remove external test directory");
	}
	rmSync(actual, { recursive: true, force: true });
}

async function apiReq(
	origin: string,
	method: string,
	path: string,
	options: { cookie?: string; body?: unknown; headers?: Record<string, string> } = {},
): Promise<{ status: number; headers: IncomingHttpHeaders; body: unknown; raw: Buffer }> {
	const url = new URL(path, origin);
	const rawBody =
		options.body === undefined
			? undefined
			: Buffer.isBuffer(options.body)
				? options.body
				: Buffer.from(JSON.stringify(options.body), "utf8");
	return new Promise((resolvePromise, reject) => {
		const req = httpsRequest(
			url,
			{
				method,
				rejectUnauthorized: false,
				headers: {
					...(rawBody && !Buffer.isBuffer(options.body) ? { "content-type": "application/json" } : {}),
					...(rawBody ? { "content-length": String(rawBody.length) } : {}),
					...(options.cookie ? { cookie: options.cookie } : {}),
					...options.headers,
				},
			},
			(res) => {
				const chunks: Buffer[] = [];
				res.on("data", (chunk: Buffer) => chunks.push(chunk));
				res.on("end", () => {
					const raw = Buffer.concat(chunks);
					const text = raw.toString("utf8");
					let parsed: unknown = text;
					try {
						parsed = JSON.parse(text) as unknown;
					} catch {
						// non-JSON
					}
					resolvePromise({ status: res.statusCode ?? 0, headers: res.headers, body: parsed, raw });
				});
			},
		);
		req.on("error", reject);
		if (rawBody) req.write(rawBody);
		req.end();
	});
}

function cookieFrom(headers: IncomingHttpHeaders): string {
	const raw = headers["set-cookie"];
	const list = Array.isArray(raw) ? raw : raw ? [raw] : [];
	return list.map((line) => line.split(";")[0] ?? "").join("; ");
}

afterEach(async () => {
	while (fixtures.length > 0) {
		const f = fixtures.pop();
		if (!f) continue;
		await f.manager.close();
		removeFixtureDir(f.dir);
	}
});

describe("universal CVE/CNVD probe compilation, auto-inspect loop, and security guards", () => {
	it("requires explicit administrator approval before persisting an AI-proposed file content command", async () => {
		const dir = mkdtempSync(join(repoRoot, ".file-content-approval-"));
		const config = parseServerConfig(["--no-gate"], { SENTINEL_DATA_DIR: dir });
		config.port = 0;
		config.host = "127.0.0.1";
		config.webuiDist = join(dir, "webui");
		mkdirSync(config.webuiDist, { recursive: true });
		writeFileSync(join(config.webuiDist, "index.html"), "<!doctype html><title>Test</title>");
		writeFileSync(join(config.webuiDist, "fill.html"), "<!doctype html><title>Fill</title>");
		const llm: StructuredLlm = {
			async complete(_role, schema) {
				return schema.parse({
					title: "无害文件内容核查夹具",
					riskTypes: ["配置基线"],
					scopeDescription: "仅用于测试管理员是否明确批准",
					affectedProducts: [],
					deadlineAt: new Date(Date.now() + 86_400_000).toISOString(),
					checklistItems: [
						{
							title: "读取隔离夹具配置",
							category: "配置基线",
							requirement: "核对允许根内的无害配置行",
							fillGuide: "仅通过批准的只读模板检查",
							suggestedProbeKey: "readonly_command",
							suggestedProbeParams: {
								commandId: "file_grep",
								subject: "/etc/sentinel-qa/fixture.conf",
								pattern: "^qa_enabled=yes$",
								expect: "must_match",
							},
							requiredEvidence: "command_output",
						},
					],
				});
			},
		};
		const manager = createManagerServer(config, { llm });
		const { port } = await manager.listen();
		const origin = `https://127.0.0.1:${port}`;
		fixtures.push({ dir, manager, origin });
		const setup = await apiReq(origin, "POST", "/api/auth/setup", {
			body: { username: "admin", password: "AdminPassword!123" },
		});
		expect(setup.status).toBe(201);
		const adminCookie = cookieFrom(setup.headers);
		const system = await apiReq(origin, "POST", "/api/inventory/systems", {
			cookie: adminCookie,
			body: { code: "FILE-APPROVAL", name: "夹具系统" },
		});
		expect(system.status).toBe(201);
		const systemId = (system.body as { id: string }).id;
		const user = await apiReq(origin, "POST", "/api/users", {
			cookie: adminCookie,
			body: {
				username: "campaign_user",
				displayName: "普通用户",
				password: "CampaignUserPass!2026",
				role: "user",
				permissions: ["campaigns:manage"],
				assignedSystemIds: [systemId],
			},
		});
		expect(user.status).toBe(201);
		const login = await apiReq(origin, "POST", "/api/auth/login", {
			body: { username: "campaign_user", password: "CampaignUserPass!2026" },
		});
		expect(login.status).toBe(200);
		const userCookie = cookieFrom(login.headers);
		const notice = await apiReq(origin, "POST", "/api/notices", {
			cookie: adminCookie,
			headers: { "x-filename": "file-content-notice.txt", "content-type": "text/plain" },
			body: Buffer.from("请检查无害配置行 qa_enabled=yes。", "utf8"),
		});
		expect(notice.status).toBe(201);
		const noticeId = (notice.body as { record: { id: string } }).record.id;
		const campaignBase = {
			noticeId,
			title: "文件内容审批隔离测试",
			riskType: "配置基线",
			scopeSummary: "审批测试",
			deadlineAt: Date.now() + 86_400_000,
		};
		const adminUnapproved = await apiReq(origin, "POST", "/api/campaigns", {
			cookie: adminCookie,
			body: campaignBase,
		});
		expect(adminUnapproved.status).toBe(400);
		const manualFileItem = {
			title: "手工建议读取文件",
			category: "配置基线",
			requirement: "仅夹具文件内容",
			fillGuide: "只读",
			probeKey: "readonly_command",
			probeParams: {
				commandId: "file_grep",
				subject: "/etc/sentinel-qa/fixture.conf",
				pattern: "^qa_enabled=yes$",
				expect: "must_match",
			},
			requiredEvidence: "command_output",
		};
		const ordinaryAttempt = await apiReq(origin, "POST", "/api/campaigns", {
			cookie: userCookie,
			body: { ...campaignBase, noticeId: undefined, checklistItems: [manualFileItem], approveFileContentProbe: true },
		});
		expect(ordinaryAttempt.status).toBe(403);
		const beforeApproved = await apiReq(origin, "GET", "/api/campaigns", { cookie: adminCookie });
		expect((beforeApproved.body as { campaigns: unknown[] }).campaigns).toHaveLength(0);
		const approved = await apiReq(origin, "POST", "/api/campaigns", {
			cookie: adminCookie,
			body: { ...campaignBase, approveFileContentProbe: true },
		});
		expect(approved.status).toBe(201);
		expect((approved.body as { checklistItems: Array<{ probe_key: string }> }).checklistItems[0]?.probe_key).toBe(
			"readonly_command",
		);
		const afterApproved = await apiReq(origin, "GET", "/api/campaigns", { cookie: adminCookie });
		expect((afterApproved.body as { campaigns: unknown[] }).campaigns).toHaveLength(1);
	});
	it("auto-compiles arbitrary novel CVE/CNVD notice checks without upgrading Agent", () => {
		const products = [
			{ name: "GeoServer", versionConstraint: "<2.25.2", keywords: ["geoserver"] },
			{ name: "nginx", versionConstraint: "<1.26.2", keywords: ["nginx"] },
			{ name: "泛微 e-cology", versionConstraint: "<9.0.2403", keywords: ["ecology", "weaver"] },
		];

		// 1. Novel Java/Web product not hardcoded in Agent -> software_inventory_search
		const geoPlan = compileChecklistProbePlan(
			{
				title: "核查 GeoServer 远程代码执行漏洞 (CVE-2024-36401)",
				category: "Web 应用",
				requirement: "排查服务器是否部署受影响的 GeoServer (<2.25.2)",
				fillGuide: "提交版本与路径",
			},
			products,
		);
		expect(geoPlan).toEqual({
			probeKey: "software_inventory_search",
			probeParams: { query: "GeoServer" },
		});

		// 2. Nginx middleware -> universal software_inventory_search by default, or service_version when requested
		const nginxPlan = compileChecklistProbePlan(
			{
				title: "核查 Nginx 代理服务器版本",
				category: "中间件",
				requirement: "确认 Nginx 版本升级至 1.26.2 及以上",
				fillGuide: "提交 nginx -v 输出",
			},
			products,
		);
		expect(nginxPlan).toEqual({
			probeKey: "software_inventory_search",
			probeParams: { query: "nginx" },
		});
		const nginxServicePlan = compileChecklistProbePlan(
			{
				title: "核查 Nginx 代理服务器版本",
				category: "中间件",
				requirement: "确认 Nginx 版本升级至 1.26.2 及以上",
				fillGuide: "提交 nginx -v 输出",
				suggestedProbeKey: "service_version",
			},
			products,
		);
		expect(nginxServicePlan).toEqual({
			probeKey: "service_version",
			probeParams: { service: "nginx" },
		});

		// 3. Windows KB hotfix -> software_inventory_search with includeKb=true
		const kbPlan = compileChecklistProbePlan(
			{
				title: "核查 Windows 安全补丁 KB5034441",
				category: "操作系统补丁",
				requirement: "确认所有 Windows 主机已安装 KB5034441",
				fillGuide: "提交补丁核查结果",
			},
			[],
		);
		expect(kbPlan).toEqual({
			probeKey: "software_inventory_search",
			probeParams: { query: "KB5034441", includeKb: true },
		});

		// 4. SSH config baseline -> config_audit must_match
		const sshPlan = compileChecklistProbePlan(
			{
				title: "核查 SSH 禁止 root 直接登录配置",
				category: "安全基线",
				requirement: "确保 sshd_config 中已设置 PermitRootLogin no",
				fillGuide: "提交配置核查结果",
			},
			[],
		);
		expect(sshPlan?.probeKey).toBe("config_audit");
		expect(sshPlan?.probeParams).toMatchObject({ target: "sshd", expect: "must_match" });

		// 5. Risky exposed port -> port_listen_check with publicOnly
		const portPlan = compileChecklistProbePlan(
			{
				title: "核查 6379 端口是否对外暴露",
				category: "端口暴露",
				requirement: "禁止 6379 端口对公网/0.0.0.0 暴露监听",
				fillGuide: "提交端口监听列表",
			},
			[],
		);
		expect(portPlan).toEqual({
			probeKey: "port_listen_check",
			probeParams: { port: 6379, publicOnly: true },
		});

		// 6. Vulnerable indicator file -> file_indicator_check
		const filePlan = compileChecklistProbePlan(
			{
				title: "排查遗留高危 WebShell 或漏洞 JSP 文件",
				category: "Web 应用",
				requirement: "排查站点目录是否存在 upload_vuln.jsp",
				fillGuide: "提交核查结果",
			},
			[],
		);
		expect(filePlan).toEqual({
			probeKey: "file_indicator_check",
			probeParams: { root: "full_disk", filename: "upload_vuln.jsp", maxDepth: 24 },
		});
	});

	it("matches middleware/framework aliases and complex CNVD/CVE version ranges accurately", () => {
		expect(
			componentMatchConfidence(
				{ name: "apache2", version: "2.4.58", purl: "", cpe: "", ecosystem: "middleware" },
				{ name: "Apache HTTP Server", versionConstraint: "<2.4.60" },
			),
		).not.toBeNull();
		expect(
			componentMatchConfidence(
				{ name: "spring-webmvc", version: "5.3.17", purl: "", cpe: "", ecosystem: "maven" },
				{ name: "Spring Framework", versionConstraint: ">=5.3.0, <5.3.18" },
			),
		).not.toBeNull();
		expect(
			componentMatchConfidence(
				{ name: "log4j-core", version: "2.14.1", purl: "", cpe: "", ecosystem: "maven" },
				{ name: "Log4j2", versionConstraint: "2.0.0 - 2.16.0" },
			),
		).not.toBeNull();
		expect(satisfiesVersion("middleware", "9.0.85", "9.0.x")).toBe(true);
		expect(satisfiesVersion("middleware", "10.1.20", "9.0.x")).toBe(false);
		expect(satisfiesVersion("middleware", "1.26.3", "<1.26.2")).toBe(false);
	});

	it("auto-inspects online servers end-to-end and judges hit vs clear compliance automatically", async () => {
		const dir = mkdtempSync(join(repoRoot, ".auto-inspect-"));
		const db = openDatabase(join(dir, "test.db"));
		try {
			const inventory = createInventoryStore(db);
			const inspection = createInspectionStore(db);

			const sysVuln = inventory.createSystem({
				code: "SYS-VULN",
				name: "门户应用（不合规节点）",
				department: "业务部",
				techStack: ["Nginx", "GeoServer"],
			});
			const sysSafe = inventory.createSystem({
				code: "SYS-SAFE",
				name: "核心审批（已合规节点）",
				department: "核心部",
				techStack: ["Nginx", "Tomcat"],
			});
			const sysOffline = inventory.createSystem({
				code: "SYS-OFF",
				name: "离线备份节点",
				department: "运维部",
				techStack: ["Linux"],
			});

			// Bind agents in check_agents + system_assets
			const now = Date.now();
			db.prepare(
				"INSERT INTO agent_tokens (id,label,token_hash,default_system_id,revoked,created_at,last_used_at) VALUES (?,?,?,?,0,?,?)",
			).run("tok-1", "test", "a".repeat(64), sysVuln.id, now, now);
			for (const [aid, host, online] of [
				["agent-vuln", "portal-01", 1],
				["agent-safe", "core-01", 1],
				["agent-off", "backup-01", 0],
			] as const) {
				db.prepare(
					"INSERT INTO check_agents (id,hostname,display_name,os_type,os_distro,os_arch,ip_addrs,agent_version,guard_enabled,protection_state,online,stale,token_id,device_secret_enc,last_heartbeat_at,last_boot_id,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,1,'protected',?,0,?,?,?,?,?,?)",
				).run(
					aid,
					host,
					host,
					"linux",
					"Ubuntu 22.04",
					"amd64",
					'["10.0.0.1"]',
					"1.0.0",
					online,
					"tok-1",
					"enc",
					now,
					"b1",
					now,
					now,
				);
			}
			inventory.createAsset({
				systemId: sysVuln.id,
				agentId: "agent-vuln",
				hostname: "portal-01",
				hostIp: "10.0.0.10",
			});
			inventory.createAsset({ systemId: sysSafe.id, agentId: "agent-safe", hostname: "core-01", hostIp: "10.0.0.20" });
			inventory.createAsset({
				systemId: sysOffline.id,
				agentId: "agent-off",
				hostname: "backup-01",
				hostIp: "10.0.0.30",
			});

			const llm: StructuredLlm = {
				async complete(_role, schema) {
					return schema.parse({
						title: "多维度漏洞与安全基线专项排查",
						riskTypes: ["组件漏洞", "基线配置"],
						scopeDescription: "全网服务器排查 GeoServer、Nginx、SSH 基线与 6379 暴露",
						affectedProducts: [
							{ name: "GeoServer", versionConstraint: "<2.25.2", keywords: ["geoserver"] },
							{ name: "nginx", versionConstraint: "<1.26.2", keywords: ["nginx"] },
						],
						deadlineAt: new Date(Date.now() + 7 * 86_400_000).toISOString(),
						checklistItems: [
							{
								title: "排查 GeoServer 受影响版本",
								category: "Web 应用",
								requirement: "禁止部署低于 2.25.2 的 GeoServer 受影响构件",
								fillGuide: "自动检索验证",
								requiredEvidence: "command_output",
							},
							{
								title: "核查 Nginx 代理版本",
								category: "中间件",
								requirement: "仅核查操作系统软件包 Nginx 版本：禁止安装低于 1.26.2 的系统包",
								fillGuide: "自动探测版本",
								requiredEvidence: "command_output",
							},
							{
								title: "核查 SSH 禁止 root 直接登录",
								category: "配置基线",
								requirement: "sshd_config 必须配置 PermitRootLogin no",
								fillGuide: "自动配置审计",
								requiredEvidence: "command_output",
							},
							{
								title: "核查 6379 端口对外暴露",
								category: "端口暴露",
								requirement: "禁止 6379 端口对公网暴露监听",
								fillGuide: "自动端口核查",
								requiredEvidence: "command_output",
							},
						],
					});
				},
			};

			const noticeCreated = await createNotice(db, dir, llm, {
				filename: "multi-cve-notice.txt",
				data: Buffer.from("GeoServer <2.25.2, Nginx <1.26.2, PermitRootLogin no, 6379", "utf8"),
			});

			const campaign = inspection.campaigns.create({
				id: randomUUID(),
				notice_id: noticeCreated.record.id,
				title: noticeCreated.extracted.title,
				risk_type: "组件漏洞",
				scope_summary: noticeCreated.extracted.scopeDescription,
				deadline_at: Date.now() + 7 * 86_400_000,
				status: "draft",
				created_by: "admin",
				created_at: now,
				updated_at: now,
			});
			for (const [idx, item] of noticeCreated.extracted.checklistItems.entries()) {
				inspection.checklistItems.create({
					id: randomUUID(),
					campaign_id: campaign.id,
					seq: idx + 1,
					category: item.category,
					title: item.title,
					requirement: item.requirement,
					fill_guide: item.fillGuide,
					mapped_rule_id: item.mappedRuleId ?? null,
					probe_key: item.suggestedProbeKey ?? null,
					probe_params_json: JSON.stringify(item.suggestedProbeParams ?? {}),
					required_evidence: item.requiredEvidence,
				});
			}

			// Simulated Go Agent port returning realistic universal read-only probe payloads
			const mockAgent: DispatchAgentPort = {
				online(agentId) {
					return agentId === "agent-vuln" || agentId === "agent-safe";
				},
				async collectSbom(agentId): Promise<AgentRequestResult> {
					const payload =
						agentId === "agent-vuln"
							? [
									{
										Ecosystem: "middleware",
										Name: "nginx",
										Version: "1.24.0",
										Architecture: "amd64",
										InstallPath: "/usr/sbin/nginx",
									},
									{
										Ecosystem: "maven",
										Name: "geoserver",
										Version: "2.24.1",
										Architecture: "",
										InstallPath: "/opt/tomcat/webapps/geoserver/WEB-INF/lib/gs-main-2.24.1.jar",
									},
								]
							: [
									{
										Ecosystem: "middleware",
										Name: "nginx",
										Version: "1.26.3",
										Architecture: "amd64",
										InstallPath: "/usr/sbin/nginx",
									},
								];
					return { ok: true, data: Buffer.from(JSON.stringify(payload), "utf8") };
				},
				async executeReadOnly(agentId, probeKey, params): Promise<AgentRequestResult> {
					if (probeKey === "software_inventory_search") {
						const q = String(params.query ?? "").toLowerCase();
						if (q.includes("nginx")) {
							return {
								ok: true,
								data: Buffer.from(
									JSON.stringify({
										probe: "software_inventory_search",
										collectionComplete: true,
										matchesTruncated: false,
										keywords: [String(params.query ?? "")],
										scopeResults: [{ scope: "os_pkg", status: "completed", componentCount: 1 }],
										matchedCount: 1,
										matches: [
											{
												Ecosystem: "deb",
												Name: "nginx",
												Version: agentId === "agent-vuln" ? "1.24.0" : "1.26.3",
												InstallPath: "/usr/sbin/nginx",
												RuntimeStatus: "disk_static",
												EvidenceSource: "disk_sbom",
											},
										],
									}),
									"utf8",
								),
							};
						}
						if (agentId === "agent-vuln") {
							return {
								ok: true,
								data: Buffer.from(
									JSON.stringify({
										probe: "software_inventory_search",
										collectionComplete: true,
										matchesTruncated: false,
										keywords: [String(params.query ?? "")],
										scopeResults: [
											"middleware_runtime",
											"os_pkg",
											"java_jar",
											"python_pip",
											"node_npm",
											"web_frameworks",
										].map((scope) => ({ scope, status: "completed", componentCount: 0 })),
										matchedCount: 1,
										matches: [
											{
												Ecosystem: "maven",
												Name: "geoserver",
												Version: "2.24.1",
												InstallPath: "/opt/tomcat/webapps/geoserver/WEB-INF/lib/gs-main-2.24.1.jar",
												RuntimeStatus: "disk_static",
												EvidenceSource: "disk_sbom",
											},
										],
									}),
									"utf8",
								),
							};
						}
						return {
							ok: true,
							data: Buffer.from(
								JSON.stringify({
									probe: "software_inventory_search",
									collectionComplete: true,
									matchesTruncated: false,
									keywords: [String(params.query ?? "")],
									scopeResults: [
										"middleware_runtime",
										"os_pkg",
										"java_jar",
										"python_pip",
										"node_npm",
										"web_frameworks",
									].map((scope) => ({ scope, status: "completed", componentCount: 0 })),
									matchedCount: 0,
									matches: [],
								}),
								"utf8",
							),
						};
					}
					if (probeKey === "service_version") {
						return {
							ok: true,
							data: Buffer.from(
								agentId === "agent-vuln" ? "nginx version: nginx/1.24.0" : "nginx version: nginx/1.26.3",
								"utf8",
							),
						};
					}
					if (probeKey === "config_audit") {
						return {
							ok: true,
							data: Buffer.from(
								JSON.stringify(
									agentId === "agent-vuln"
										? {
												target: "sshd",
												status: "non_compliant",
												complete: true,
												filesChecked: 1,
												totalMatches: 0,
												findings: [],
											}
										: {
												target: "sshd",
												status: "compliant",
												complete: true,
												filesChecked: 1,
												totalMatches: 1,
												findings: [{ path: "/etc/ssh/sshd_config", matchedLines: ["PermitRootLogin no"] }],
											},
								),
								"utf8",
							),
						};
					}
					if (probeKey === "port_listen_check") {
						return {
							ok: true,
							data: Buffer.from(agentId === "agent-vuln" ? "tcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:*" : "", "utf8"),
						};
					}
					return { ok: true, data: Buffer.from("", "utf8") };
				},
			};

			const dispatch = new DispatchService({
				db,
				inspection,
				inventory,
				dataDir: dir,
				fillBaseUrl: "http://127.0.0.1:7777",
				agent: mockAgent,
			});

			const report = await dispatch.autoInspectCampaign({ campaignId: campaign.id });
			expect(report.inspectedSystems).toBe(3);
			expect(report.onlineAgents).toBe(2);
			expect(report.offlineSystems).toBe(1);
			expect(report.totalChecks).toBe(8);
			expect(report.nonCompliantCount).toBe(4);
			expect(report.compliantCount).toBe(4);
			expect(report.errorCount).toBe(0);

			const vulnDetail = report.details.find((d) => d.systemId === sysVuln.id);
			expect(vulnDetail?.nonCompliantCount).toBe(4);
			expect(vulnDetail?.sbomRefreshed).toBe(true);
			expect(vulnDetail?.items.every((item) => item.verdict === "hit")).toBe(true);

			const safeDetail = report.details.find((d) => d.systemId === sysSafe.id);
			expect(safeDetail?.compliantCount).toBe(4);
			expect(safeDetail?.items.every((item) => item.verdict === "clear")).toBe(true);

			// Verify results were persisted into inspection_results and SBOM components saved with installPath
			const storedResults = inspection.listResults(campaign.id, { limit: 200 });
			expect(storedResults.filter((r) => r.system_id === sysVuln.id && r.verdict === "hit")).toHaveLength(4);
			expect(storedResults.filter((r) => r.system_id === sysSafe.id && r.verdict === "clear")).toHaveLength(4);
			const vulnComps = inventory.listComponents(sysVuln.id, { limit: 50 });
			expect(vulnComps.some((c) => c.name === "geoserver" && c.installPath.includes("gs-main-2.24.1.jar"))).toBe(true);

			// Also verify KB evaluation directly
			const kbMissing = evaluateAgentProbeCompliance({
				probeKey: "software_inventory_search",
				params: { query: "KB5034441", includeKb: true },
				rawOutput: JSON.stringify({
					keywords: ["KB5034441"],
					matchedCount: 0,
					windowsKbsChecked: true,
					matchesTruncated: false,
					matches: [],
				}),
				affectedProducts: [],
			});
			expect(kbMissing.verdict).toBe("hit");
			expect(kbMissing.summary).toContain("KB5034441");

			const kbInstalled = evaluateAgentProbeCompliance({
				probeKey: "software_inventory_search",
				params: { query: "KB5034441", includeKb: true },
				rawOutput: JSON.stringify({
					keywords: ["KB5034441"],
					matchedCount: 1,
					windowsKbsChecked: true,
					matchesTruncated: false,
					matches: [{ Ecosystem: "windows_kb", Name: "KB5034441", Version: "installed" }],
				}),
				affectedProducts: [],
			});
			expect(kbInstalled.verdict).toBe("clear");
		} finally {
			db.close();
			removeFixtureDir(dir);
		}
	}, 20_000);

	it("blocks secret-file probes at HTTP layer (400) and enforces RBAC & component-scope isolation on auto-inspect (403)", async () => {
		const dir = mkdtempSync(join(repoRoot, ".auto-inspect-sec-"));
		const config = parseServerConfig(["--no-gate"], { SENTINEL_DATA_DIR: dir });
		config.port = 0;
		config.host = "127.0.0.1";
		config.webuiDist = join(dir, "webui");
		mkdirSync(config.webuiDist, { recursive: true });
		writeFileSync(join(config.webuiDist, "index.html"), "<!doctype html><title>Test</title>");
		writeFileSync(join(config.webuiDist, "fill.html"), "<!doctype html><title>Fill</title>");

		const manager = createManagerServer(config);
		const { port } = await manager.listen();
		const origin = `https://127.0.0.1:${port}`;
		fixtures.push({ dir, manager, origin });

		// 1. Setup primary admin
		const setup = await apiReq(origin, "POST", "/api/auth/setup", {
			body: { username: "admin", password: "AdminPassword!123" },
		});
		expect(setup.status).toBe(201);
		const adminCookie = cookieFrom(setup.headers);

		// Create 2 systems & 1 agent & 1 campaign
		const s1 = (
			await apiReq(origin, "POST", "/api/inventory/systems", {
				cookie: adminCookie,
				body: { code: "SYS-A", name: "系统A" },
			})
		).body as { id: string };
		const s2 = (
			await apiReq(origin, "POST", "/api/inventory/systems", {
				cookie: adminCookie,
				body: { code: "SYS-B", name: "系统B" },
			})
		).body as { id: string };
		await apiReq(origin, "POST", "/api/agents/enroll", {
			cookie: adminCookie,
			body: {
				agentId: "agent-sec-1",
				hostname: "host-a",
				osType: "linux",
				osDistro: "Ubuntu",
				osArch: "amd64",
				agentVersion: "1.0.0",
				label: "test",
				systemId: s1.id,
			},
		});

		// 2. Direct /readonly-probe MUST reject secret files, path traversal, and invalid roots with HTTP 400
		for (const badProbe of [
			{ probeKey: "config_audit", params: { target: "shadow", pattern: "." } },
			{ probeKey: "config_audit", params: { target: "id_rsa", pattern: "." } },
			{ probeKey: "config_audit", params: { target: "../etc/passwd", pattern: "." } },
			{ probeKey: "file_indicator_check", params: { root: "/", filename: "*.jsp" } },
			{ probeKey: "file_indicator_check", params: { root: "webroot", filename: "*.pem" } },
			{ probeKey: "software_inventory_search", params: { query: "" } },
		]) {
			expect(validateProbeSpec(badProbe.probeKey, badProbe.params)).toBeNull();
			const res = await apiReq(origin, "POST", "/api/agents/agent-sec-1/readonly-probe", {
				cookie: adminCookie,
				body: badProbe,
			});
			expect(res.status).toBe(400);
		}

		// 3. Create campaign and test RBAC isolation on POST /api/campaigns/:id/auto-inspect
		const campRes = await apiReq(origin, "POST", "/api/campaigns", {
			cookie: adminCookie,
			body: {
				title: "基线核查",
				riskType: "基线配置",
				scopeSummary: "全网排查",
				deadlineAt: Date.now() + 86_400_000,
				checklistItems: [
					{
						title: "SSH 基线",
						category: "基线",
						requirement: "PermitRootLogin no",
						fillGuide: "自动核查",
						probeKey: "config_audit",
						probeParams: { target: "sshd", pattern: "^\\s*PermitRootLogin\\s+no\\b", expect: "must_match" },
						requiredEvidence: "command_output",
					},
				],
			},
		});
		expect(campRes.status).toBe(201);
		const campaignId = (campRes.body as { campaign: { id: string } }).campaign.id;

		// Create normal user assigned ONLY to s1 (with campaigns:manage)
		const userCreate = await apiReq(origin, "POST", "/api/users", {
			cookie: adminCookie,
			body: {
				username: "user_a",
				displayName: "普通用户A",
				password: "UserAPassword!123",
				role: "user",
				permissions: ["campaigns:manage", "inventory:read"],
				assignedSystemIds: [s1.id],
			},
		});
		expect(userCreate.status).toBe(201);
		const loginA = await apiReq(origin, "POST", "/api/auth/login", {
			body: { username: "user_a", password: "UserAPassword!123" },
		});
		expect(loginA.status).toBe(200);
		const userACookie = cookieFrom(loginA.headers);

		// Bind s1 to campaign via impact match so user_a can access the campaign, then attempt horizontal escalation to s2
		const db = openDatabase(join(dir, "sentinel.db"));
		try {
			db.prepare(
				"INSERT INTO impact_matches (id,campaign_id,system_id,match_mode,confidence,matched_components,reason,operator_decision,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
			).run(randomUUID(), campaignId, s1.id, "manual", 1, "[]", "assigned", "confirmed_in", Date.now());
		} finally {
			db.close();
		}

		// User A tries to auto-inspect unassigned System B -> 403 Forbidden!
		const crossRes = await apiReq(origin, "POST", `/api/campaigns/${campaignId}/auto-inspect`, {
			cookie: userACookie,
			body: { systemIds: [s2.id] },
		});
		expect(crossRes.status).toBe(403);

		// User A auto-inspects their own assigned System A -> 200 OK (offline skipped, zero leakage of s2!)
		const ownRes = await apiReq(origin, "POST", `/api/campaigns/${campaignId}/auto-inspect`, {
			cookie: userACookie,
			body: { systemIds: [s1.id] },
		});
		expect(ownRes.status).toBe(200);
		const ownBody = ownRes.body as { inspectedSystems: number; details: Array<{ systemId: string }> };
		expect(ownBody.inspectedSystems).toBe(1);
		expect(ownBody.details[0]?.systemId).toBe(s1.id);
	});

	it("serves Agent archives via SENTINEL_AGENT_DOWNLOADS_DIR and supports Excel/CSV SBOM template download & spreadsheet import", async () => {
		const dir = mkdtempSync(join(repoRoot, ".sbom-excel-"));
		const dlDir = join(dir, "custom-agents");
		mkdirSync(dlDir, { recursive: true });
		const dummyZip = Buffer.from(`PK\x05\x06${"\0".repeat(18)}`, "binary");
		writeFileSync(join(dlDir, "windows-amd64.zip"), dummyZip);

		const config = parseServerConfig(["--no-gate"], {
			SENTINEL_DATA_DIR: dir,
			SENTINEL_AGENT_DOWNLOADS_DIR: dlDir,
		});
		expect(config.downloadsDir).toBe(resolve(dlDir));
		config.port = 0;
		config.host = "127.0.0.1";
		config.webuiDist = join(dir, "webui");
		mkdirSync(config.webuiDist, { recursive: true });
		writeFileSync(join(config.webuiDist, "index.html"), "<!doctype html><title>Test</title>");
		writeFileSync(join(config.webuiDist, "fill.html"), "<!doctype html><title>Fill</title>");

		const manager = createManagerServer(config);
		const { port } = await manager.listen();
		const origin = `https://127.0.0.1:${port}`;
		fixtures.push({ dir, manager, origin });

		const setup = await apiReq(origin, "POST", "/api/auth/setup", {
			body: { username: "admin", password: "AdminPassword!123" },
		});
		expect(setup.status).toBe(201);
		const adminCookie = cookieFrom(setup.headers);

		// 1. Agent archive download succeeds (HTTP 200) via SENTINEL_AGENT_DOWNLOADS_DIR
		const dlRes = await apiReq(origin, "GET", "/api/agents/v1/downloads/windows-amd64", { cookie: adminCookie });
		expect(dlRes.status).toBe(200);
		expect(dlRes.raw.equals(dummyZip)).toBe(true);

		// 2. Unauthenticated template download blocked (401)
		const tplUnauth = await apiReq(origin, "GET", "/api/inventory/sbom-template");
		expect(tplUnauth.status).toBe(401);

		// 3. Authenticated template download returns valid .xlsx workbook
		const tplRes = await apiReq(origin, "GET", "/api/inventory/sbom-template", { cookie: adminCookie });
		expect(tplRes.status).toBe(200);
		expect(String(tplRes.headers["content-type"])).toContain("spreadsheetml");
		expect(tplRes.raw.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x03, 0x04]))).toBe(true);

		// 4. Create system and import the downloaded .xlsx template directly
		const sys = (
			await apiReq(origin, "POST", "/api/inventory/systems", {
				cookie: adminCookie,
				body: { code: "SYS-XLSX", name: "表格导入测试系统" },
			})
		).body as { id: string };

		const importXlsx = await apiReq(origin, "POST", `/api/inventory/systems/${sys.id}/sbom`, {
			cookie: adminCookie,
			headers: {
				"content-type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
				"x-filename": encodeURIComponent("软件组件清单导入模板.xlsx"),
			},
			body: tplRes.raw,
		});
		expect(importXlsx.status).toBe(201);
		const xlsxComps = (
			importXlsx.body as {
				components: Array<{ name: string; version: string; ecosystem: string; source: string; installPath: string }>;
			}
		).components;
		expect(xlsxComps.length).toBe(5);
		expect(
			xlsxComps.some(
				(c) =>
					c.name === "nginx" && c.version === "1.24.0" && c.ecosystem === "middleware" && c.source === "import_excel",
			),
		).toBe(true);
		expect(xlsxComps.some((c) => c.name === "KB5034441" && c.ecosystem === "windows_kb")).toBe(true);
		expect(
			xlsxComps.some(
				(c) => c.name === "spring-boot" && c.ecosystem === "maven" && c.installPath === "/opt/app/portal.jar",
			),
		).toBe(true);

		// 5. Import UTF-8 CSV table with BOM and Chinese headers
		const csvBytes = Buffer.from(
			"\uFEFF组件名称,版本号,组件类型,部署路径\r\nGeoServer,2.24.1,Java框架/组件,/opt/geoserver/webapps\r\n泛微 e-cology,9.0.2301,业务应用/OA,/weaver/ecology\r\n",
			"utf8",
		);
		const importCsv = await apiReq(origin, "POST", `/api/inventory/systems/${sys.id}/sbom`, {
			cookie: adminCookie,
			headers: {
				"content-type": "text/csv; charset=utf-8",
				"x-filename": encodeURIComponent("资产组件清单.csv"),
			},
			body: csvBytes,
		});
		expect(importCsv.status).toBe(201);
		const csvComps = (importCsv.body as { components: Array<{ name: string; source: string; installPath: string }> })
			.components;
		expect(csvComps.length).toBe(2);
		expect(csvComps.every((c) => c.source === "import_csv")).toBe(true);
		expect(csvComps[0]?.installPath).toBe("/opt/geoserver/webapps");

		// 6. Legacy binary .xls rejected cleanly with 400
		const badXls = await apiReq(origin, "POST", `/api/inventory/systems/${sys.id}/sbom`, {
			cookie: adminCookie,
			headers: { "x-filename": "old.xls" },
			body: Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]),
		});
		expect(badXls.status).toBe(400);
	});
});
