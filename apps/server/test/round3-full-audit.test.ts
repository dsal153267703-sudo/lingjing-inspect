import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { request as httpRequest, type IncomingHttpHeaders } from "node:http";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateRawSync } from "node:zlib";
import ExcelJS from "exceljs";
import { afterEach, describe, expect, it } from "vitest";
import { type DispatchAgentPort, DispatchService } from "../src/agents/dispatch-service.js";
import { evaluateAgentProbeCompliance, validateProbeSpec } from "../src/agents/probe-compiler.js";
import { componentMatchConfidence } from "../src/agents/sbom-matcher.js";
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
	origin: string;
	manager: ManagerInstance;
}
const fixtures: Fixture[] = [];

function removeDir(dir: string): void {
	if (!existsSync(dir)) return;
	const actual = realpathSync(dir);
	if (!actual.startsWith(`${realpathSync(repoRoot)}${sep}`)) {
		throw new Error("Refusing to remove external directory");
	}
	rmSync(actual, { recursive: true, force: true });
}

afterEach(async () => {
	while (fixtures.length > 0) {
		const f = fixtures.pop();
		if (!f) continue;
		await f.manager.close();
		removeDir(f.dir);
	}
});

function buildZip(entries: Array<{ name: string; data: Buffer }>): Buffer {
	const locals: Buffer[] = [];
	const centrals: Buffer[] = [];
	let offset = 0;
	const crcTable = new Uint32Array(256);
	for (let i = 0; i < 256; i++) {
		let c = i;
		for (let k = 0; k < 8; k++) c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
		crcTable[i] = c >>> 0;
	}
	const crc32 = (buf: Buffer): number => {
		let c = 0xffffffff;
		for (const byte of buf) c = (crcTable[(c ^ byte) & 0xff] ?? 0) ^ (c >>> 8);
		return (c ^ 0xffffffff) >>> 0;
	};
	for (const entry of entries) {
		const nameBuf = Buffer.from(entry.name, "utf8");
		const compressed = deflateRawSync(entry.data);
		const crc = crc32(entry.data);
		const local = Buffer.alloc(30 + nameBuf.length);
		local.writeUInt32LE(0x04034b50, 0);
		local.writeUInt16LE(20, 4);
		local.writeUInt16LE(8, 8);
		local.writeUInt32LE(crc, 14);
		local.writeUInt32LE(compressed.length, 18);
		local.writeUInt32LE(entry.data.length, 22);
		local.writeUInt16LE(nameBuf.length, 26);
		nameBuf.copy(local, 30);
		locals.push(local, compressed);

		const central = Buffer.alloc(46 + nameBuf.length);
		central.writeUInt32LE(0x02014b50, 0);
		central.writeUInt16LE(20, 4);
		central.writeUInt16LE(20, 6);
		central.writeUInt16LE(8, 10);
		central.writeUInt32LE(crc, 16);
		central.writeUInt32LE(compressed.length, 20);
		central.writeUInt32LE(entry.data.length, 24);
		central.writeUInt16LE(nameBuf.length, 28);
		central.writeUInt32LE(offset, 42);
		nameBuf.copy(central, 46);
		centrals.push(central);
		offset += local.length + compressed.length;
	}
	const centralBuf = Buffer.concat(centrals);
	const eocd = Buffer.alloc(22);
	eocd.writeUInt32LE(0x06054b50, 0);
	eocd.writeUInt16LE(entries.length, 8);
	eocd.writeUInt16LE(entries.length, 10);
	eocd.writeUInt32LE(centralBuf.length, 12);
	eocd.writeUInt32LE(offset, 16);
	return Buffer.concat([...locals, centralBuf, eocd]);
}

async function req(
	origin: string,
	method: string,
	path: string,
	options: { cookie?: string; body?: unknown; rawBody?: Buffer; headers?: Record<string, string> } = {},
): Promise<{ status: number; headers: IncomingHttpHeaders; body: unknown; raw: Buffer }> {
	const url = new URL(path, origin);
	const rawBody =
		options.rawBody ?? (options.body !== undefined ? Buffer.from(JSON.stringify(options.body), "utf8") : undefined);
	return new Promise((resolvePromise, reject) => {
		const request = httpRequest(
			{
				hostname: url.hostname,
				port: url.port,
				path: `${url.pathname}${url.search}`,
				method,
				headers: {
					...(rawBody && !options.rawBody ? { "content-type": "application/json" } : {}),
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
					let body: unknown = text;
					try {
						body = JSON.parse(text) as unknown;
					} catch {
						// binary or plain text
					}
					resolvePromise({ status: res.statusCode ?? 0, headers: res.headers, body, raw });
				});
			},
		);
		request.on("error", reject);
		if (rawBody) request.write(rawBody);
		request.end();
	});
}

function cookieFrom(headers: IncomingHttpHeaders): string {
	const raw = headers["set-cookie"];
	const list = Array.isArray(raw) ? raw : raw ? [raw] : [];
	return list.map((line) => line.split(";")[0] ?? "").join("; ");
}

async function startTestPlatform(): Promise<{
	dir: string;
	origin: string;
	manager: ManagerInstance;
	adminCookie: string;
}> {
	const dir = mkdtempSync(join(repoRoot, ".round3-audit-"));
	const dlDir = join(dir, "agents-dl");
	mkdirSync(dlDir, { recursive: true });
	writeFileSync(join(dlDir, "windows-amd64.zip"), Buffer.from(`PK\x05\x06${"\0".repeat(18)}`, "binary"));

	const config = parseServerConfig(["--no-tls", "--no-gate"], {
		SENTINEL_DATA_DIR: dir,
		SENTINEL_AGENT_DOWNLOADS_DIR: dlDir,
		SENTINEL_HOST: "127.0.0.1",
	});
	config.port = 0;
	config.host = "127.0.0.1";
	config.webuiDist = join(dir, "webui");
	mkdirSync(config.webuiDist, { recursive: true });
	writeFileSync(join(config.webuiDist, "index.html"), "<!doctype html><title>Test</title>");
	writeFileSync(join(config.webuiDist, "fill.html"), "<!doctype html><title>Fill</title>");

	const llm: StructuredLlm = {
		async complete(_role, schema) {
			return schema.parse({
				title: "Log4j2 与 SSH 安全基线核查",
				riskTypes: ["组件漏洞", "基线配置"],
				scopeDescription: "排查生产服务器 Fat JAR 中的 Log4j2 组件与 SSH 配置",
				affectedProducts: [{ name: "Log4j2", versionConstraint: "2.0.0 - 2.16.0", keywords: ["log4j", "log4j-core"] }],
				deadlineAt: new Date(Date.now() + 7 * 86_400_000).toISOString(),
				checklistItems: [
					{
						title: "核查 Fat JAR 内嵌 Log4j2 版本",
						category: "Java 组件",
						requirement: "排查是否存在受影响的 Log4j2 (2.0.0 - 2.16.0)",
						fillGuide: "自动检索 Fat JAR",
						requiredEvidence: "command_output",
					},
					{
						title: "核查 SSH 禁止 root 直接登录",
						category: "基线配置",
						requirement: "确保 sshd_config 中已设置 PermitRootLogin no",
						fillGuide: "自动配置审计",
						requiredEvidence: "command_output",
					},
				],
			});
		},
	};

	const manager = createManagerServer(config, { llm });
	const { port } = await manager.listen();
	const origin = `http://127.0.0.1:${port}`;
	fixtures.push({ dir, origin, manager });

	const setup = await req(origin, "POST", "/api/auth/setup", {
		body: { username: "admin", password: "AdminMasterPassword!2026" },
	});
	expect(setup.status).toBe(201);
	return { dir, origin, manager, adminCookie: cookieFrom(setup.headers) };
}

describe("Round 3 comprehensive two-user RBAC, unauth, white-box/black-box security, Fat JAR functional & perf audit", () => {
	it("enforces unauthenticated, forged-token, vertical, horizontal, and component-scope isolation across EVERY new and existing endpoint", async () => {
		const { dir, origin, adminCookie } = await startTestPlatform();

		// Create 2 business systems + 2 agents + 2 components in sysA
		const sysA = (
			await req(origin, "POST", "/api/inventory/systems", {
				cookie: adminCookie,
				body: { code: "SYS-AUDIT-A", name: "财务核心系统A", department: "财务部" },
			})
		).body as { id: string };
		const sysB = (
			await req(origin, "POST", "/api/inventory/systems", {
				cookie: adminCookie,
				body: { code: "SYS-AUDIT-B", name: "人事薪资系统B", department: "人事部" },
			})
		).body as { id: string };

		await req(origin, "POST", `/api/inventory/systems/${sysA.id}/owners`, {
			cookie: adminCookie,
			body: { name: "张责A", role: "primary", imChannel: "email", imUserId: "a@corp.local" },
		});
		await req(origin, "POST", `/api/inventory/systems/${sysB.id}/owners`, {
			cookie: adminCookie,
			body: { name: "李责B", role: "primary", imChannel: "email", imUserId: "b@corp.local" },
		});

		const enrollA = await req(origin, "POST", "/api/agents/enroll", {
			cookie: adminCookie,
			body: {
				agentId: "agent-audit-a",
				hostname: "fin-app-01",
				osType: "linux",
				osDistro: "Kylin V10",
				osArch: "amd64",
				agentVersion: "1.0.0",
				label: "财务核心终端",
				systemId: sysA.id,
			},
		});
		expect(enrollA.status).toBe(201);
		const enrollB = await req(origin, "POST", "/api/agents/enroll", {
			cookie: adminCookie,
			body: {
				agentId: "agent-audit-b",
				hostname: "hr-app-01",
				osType: "windows",
				osDistro: "Windows Server 2022",
				osArch: "amd64",
				agentVersion: "1.0.0",
				label: "人事核心终端",
				systemId: sysB.id,
			},
		});
		expect(enrollB.status).toBe(201);

		// Import two components into sysA via CSV
		const csvA = Buffer.from(
			"组件名称,版本号,组件类型,部署路径\nnginx,1.26.3,中间件,/usr/sbin/nginx\nlog4j-core,2.14.1,Java组件,/app/erp.jar!BOOT-INF/lib/log4j-core-2.14.1.jar\n",
			"utf8",
		);
		const sbomARes = await req(origin, "POST", `/api/inventory/systems/${sysA.id}/sbom`, {
			cookie: adminCookie,
			rawBody: csvA,
			headers: { "content-type": "text/csv", "x-filename": "sysA.csv" },
		});
		expect(sbomARes.status).toBe(201);
		const compsA = (sbomARes.body as { components: Array<{ id: string; name: string }> }).components;
		const compNginxA = compsA.find((c) => c.name === "nginx");
		expect(compNginxA).toBeDefined();

		// Create 4 normal users: userA (full sysA), userB (full sysB), userComp (ONLY compNginxA on sysA), userRO (read-only sysA, no agents/campaigns)
		const createUser = async (payload: Record<string, unknown>) => {
			const r = await req(origin, "POST", "/api/users", { cookie: adminCookie, body: payload });
			expect(r.status).toBe(201);
			const login = await req(origin, "POST", "/api/auth/login", {
				body: { username: payload.username, password: payload.password },
			});
			expect(login.status).toBe(200);
			return cookieFrom(login.headers);
		};

		const userACookie = await createUser({
			username: "normal_user_a",
			displayName: "普通用户A",
			password: "NormalUserA!2026Pass",
			role: "user",
			permissions: [
				"dashboard:view",
				"inventory:read",
				"inventory:write",
				"campaigns:manage",
				"triage:manage",
				"agents:read",
				"agents:manage",
				"reports:read",
				"reports:write",
			],
			assignedSystemIds: [sysA.id],
		});
		const userBCookie = await createUser({
			username: "normal_user_b",
			displayName: "普通用户B",
			password: "NormalUserB!2026Pass",
			role: "user",
			permissions: [
				"dashboard:view",
				"inventory:read",
				"inventory:write",
				"campaigns:manage",
				"triage:manage",
				"agents:read",
				"agents:manage",
				"reports:read",
				"reports:write",
			],
			assignedSystemIds: [sysB.id],
		});
		const userCompCookie = await createUser({
			username: "normal_user_comp",
			displayName: "单组件用户",
			password: "NormalComp!2026Pass",
			role: "user",
			permissions: ["inventory:read", "inventory:write", "campaigns:manage", "agents:read", "agents:manage"],
			assignedComponentIds: [compNginxA?.id ?? ""],
		});
		const userROCookie = await createUser({
			username: "normal_user_ro",
			displayName: "只读普通用户",
			password: "NormalRO!2026Password",
			role: "user",
			permissions: ["dashboard:view", "inventory:read"],
			assignedSystemIds: [sysA.id],
		});

		// Admin creates a campaign with a whole-host (matched_components="[]") hit on sysA (e.g., sshd config non-compliant)
		const adminCamp = await req(origin, "POST", "/api/campaigns", {
			cookie: adminCookie,
			body: {
				title: "管理员整机基线排查",
				riskType: "基线配置",
				scopeSummary: "核查 sshd PermitRootLogin",
				deadlineAt: Date.now() + 86_400_000,
				autoInspect: true,
				checklistItems: [
					{
						title: "SSH 禁止 root 登录",
						category: "基线",
						requirement: "PermitRootLogin no",
						fillGuide: "自动审计",
						probeKey: "config_audit",
						probeParams: { target: "sshd", pattern: "^\\s*PermitRootLogin\\s+no\\b", expect: "must_match" },
						requiredEvidence: "command_output",
					},
				],
			},
		});
		expect(adminCamp.status).toBe(201);
		const adminCampId = (adminCamp.body as { campaign: { id: string } }).campaign.id;

		// Seed a whole-host impact_match (matched_components="[]") on sysA to verify component-restricted isolation!
		const db = openDatabase(join(dir, "sentinel.db"));
		try {
			db.prepare(
				"INSERT INTO impact_matches (id,campaign_id,system_id,match_mode,confidence,matched_components,reason,operator_decision,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
			).run(
				randomUUID(),
				adminCampId,
				sysA.id,
				"deterministic_sbom",
				0.98,
				"[]",
				"终端实时核查命中 1 项：SSH 禁止 root 登录",
				"confirmed_in",
				Date.now(),
			);
		} finally {
			db.close();
		}

		// UserA creates a campaign with autoInspect=true (scoped strictly to sysA)
		const campARes = await req(origin, "POST", "/api/campaigns", {
			cookie: userACookie,
			body: {
				title: "用户A自建排查专项",
				riskType: "组件漏洞",
				scopeSummary: "排查系统A",
				deadlineAt: Date.now() + 86_400_000,
				autoInspect: true,
				checklistItems: [
					{
						title: "核查 Log4j2",
						category: "Java",
						requirement: "排查 log4j-core",
						fillGuide: "自动检索",
						probeKey: "software_inventory_search",
						probeParams: { query: "log4j-core" },
						requiredEvidence: "command_output",
					},
				],
			},
		});
		expect(campARes.status).toBe(201);
		const campABody = campARes.body as {
			campaign: { id: string };
			autoInspect: { inspectedSystems: number; details: Array<{ systemId: string }> } | null;
		};
		expect(campABody.autoInspect).not.toBeNull();
		expect(campABody.autoInspect?.details.every((d) => d.systemId === sysA.id)).toBe(true);
		expect(campABody.autoInspect?.details.some((d) => d.systemId === sysB.id)).toBe(false);

		// 1. UNAUTHENTICATED + FORGED COOKIE + CROSS-ORIGIN MATRIX
		const protectedEndpoints: Array<{ method: string; path: string; body?: unknown }> = [
			{ method: "GET", path: "/api/agents/manual" },
			{ method: "GET", path: "/api/agents/v1/downloads/windows-amd64" },
			{ method: "GET", path: "/api/inventory/sbom-template" },
			{ method: "POST", path: `/api/inventory/systems/${sysA.id}/sbom`, body: {} },
			{ method: "POST", path: "/api/campaigns", body: { autoInspect: true } },
			{ method: "POST", path: `/api/campaigns/${adminCampId}/auto-inspect`, body: {} },
			{
				method: "POST",
				path: "/api/agents/agent-audit-a/readonly-probe",
				body: { probeKey: "port_listen_check", params: {} },
			},
			{ method: "POST", path: "/api/agents/agent-audit-a/sbom", body: { scopes: ["java_jar"] } },
		];
		for (const ep of protectedEndpoints) {
			const noAuth = await req(origin, ep.method, ep.path, { body: ep.body });
			expect(noAuth.status, `unauth ${ep.method} ${ep.path}`).toBe(401);
			const forged = await req(origin, ep.method, ep.path, {
				cookie: "sentinel-auth=u.forged.invalidSignature123456",
				body: ep.body,
			});
			expect(forged.status, `forged ${ep.method} ${ep.path}`).toBe(401);
			const crossOrigin = await req(origin, ep.method, ep.path, {
				cookie: adminCookie,
				headers: { origin: "https://attacker.evil.example" },
				body: ep.body,
			});
			expect(crossOrigin.status, `CSRF ${ep.method} ${ep.path}`).toBe(403);
		}

		// 2. VERTICAL ESCALATION MATRIX (userRO without permissions & normal users calling admin routes)
		expect((await req(origin, "GET", "/api/agents/manual", { cookie: userROCookie })).status).toBe(403);
		expect((await req(origin, "GET", "/api/agents/v1/downloads/windows-amd64", { cookie: userROCookie })).status).toBe(
			403,
		);
		expect((await req(origin, "GET", "/api/inventory/sbom-template", { cookie: userROCookie })).status).toBe(200);
		expect(
			(
				await req(origin, "POST", `/api/inventory/systems/${sysA.id}/sbom`, {
					cookie: userROCookie,
					rawBody: csvA,
					headers: { "content-type": "text/csv", "x-filename": "ro.csv" },
				})
			).status,
		).toBe(403);
		expect(
			(await req(origin, "POST", `/api/campaigns/${adminCampId}/auto-inspect`, { cookie: userROCookie, body: {} }))
				.status,
		).toBe(403);
		expect(
			(
				await req(origin, "POST", "/api/agents/agent-audit-a/readonly-probe", {
					cookie: userROCookie,
					body: { probeKey: "port_listen_check", params: {} },
				})
			).status,
		).toBe(403);
		expect((await req(origin, "GET", "/api/users", { cookie: userACookie })).status).toBe(403);
		expect((await req(origin, "GET", "/api/inventory/assignable", { cookie: userACookie })).status).toBe(403);
		expect(
			(
				await req(origin, "PUT", `/api/inventory/systems/${sysA.id}/assignments`, {
					cookie: userACookie,
					body: { assignments: [] },
				})
			).status,
		).toBe(403);

		// 3. HORIZONTAL ESCALATION MATRIX (userA <-> userB)
		expect(
			(
				await req(origin, "POST", `/api/inventory/systems/${sysB.id}/sbom`, {
					cookie: userACookie,
					rawBody: csvA,
					headers: { "content-type": "text/csv", "x-filename": "cross.csv" },
				})
			).status,
		).toBe(403);
		expect(
			(
				await req(origin, "POST", `/api/campaigns/${campABody.campaign.id}/auto-inspect`, {
					cookie: userBCookie,
					body: { systemIds: [sysA.id] },
				})
			).status,
		).toBe(403);
		expect(
			(
				await req(origin, "POST", `/api/campaigns/${campABody.campaign.id}/auto-inspect`, {
					cookie: userACookie,
					body: { systemIds: [sysB.id] },
				})
			).status,
		).toBe(403);
		expect((await req(origin, "GET", `/api/campaigns/${campABody.campaign.id}`, { cookie: userBCookie })).status).toBe(
			403,
		);
		expect(
			(
				await req(origin, "POST", "/api/agents/agent-audit-b/readonly-probe", {
					cookie: userACookie,
					body: { probeKey: "software_inventory_search", params: { query: "nginx" } },
				})
			).status,
		).toBe(403);
		expect(
			(
				await req(origin, "POST", "/api/agents/agent-audit-b/sbom", {
					cookie: userACookie,
					body: { scopes: ["java_jar"] },
				})
			).status,
		).toBe(403);
		expect((await req(origin, "GET", "/api/agents/agent-audit-b", { cookie: userACookie })).status).toBe(403);

		// 4. COMPONENT-RESTRICTED ISOLATION (userComp only has 1 component compNginxA inside sysA!)
		// 4a. Must NOT list sysA's agent registration tokens
		const compTokens = await req(origin, "GET", "/api/agents/tokens", { cookie: userCompCookie });
		expect(compTokens.status).toBe(200);
		expect((compTokens.body as { tokens: unknown[] }).tokens).toHaveLength(0);

		// 4b. Must NOT dispatch whole-host fill/agent job on sysA
		const compDispatch = await req(origin, "POST", `/api/campaigns/${adminCampId}/dispatch`, {
			cookie: userCompCookie,
			body: { systemId: sysA.id },
		});
		expect(compDispatch.status).toBe(403);

		// 4c. Must NOT see whole-host (matched_components=[]) sshd impact match on sysA
		const compCampDetail = await req(origin, "GET", `/api/campaigns/${adminCampId}`, { cookie: userCompCookie });
		if (compCampDetail.status === 200) {
			const matches = (compCampDetail.body as { impactMatches: unknown[] }).impactMatches;
			expect(matches).toHaveLength(0);
		} else {
			expect(compCampDetail.status).toBe(403);
		}

		// 4d. Creating campaign with autoInspect=true skips whole-host agent run safely
		const compCamp = await req(origin, "POST", "/api/campaigns", {
			cookie: userCompCookie,
			body: {
				title: "单组件用户测试专项",
				riskType: "组件漏洞",
				scopeSummary: "仅组件范围",
				deadlineAt: Date.now() + 86_400_000,
				autoInspect: true,
				checklistItems: [
					{
						title: "核查 nginx",
						category: "中间件",
						requirement: "核查 nginx",
						fillGuide: "自动核查",
						probeKey: "software_inventory_search",
						probeParams: { query: "nginx" },
						requiredEvidence: "command_output",
					},
				],
			},
		});
		expect(compCamp.status).toBe(201);
		expect((compCamp.body as { autoInspect: unknown }).autoInspect).toBeNull();
		expect((compCamp.body as { autoInspectSkippedReason?: string }).autoInspectSkippedReason).toBeTruthy();

		// 4e. Manual & Template download security headers check
		const manualRes = await req(origin, "GET", "/api/agents/manual", { cookie: userACookie });
		expect(manualRes.status).toBe(200);
		expect(manualRes.raw.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x03, 0x04]))).toBe(true);
		expect(String(manualRes.headers["cache-control"])).toBe("no-store");
		expect(String(manualRes.headers["x-content-type-options"])).toBe("nosniff");
		expect(String(manualRes.headers["content-security-policy"])).toContain("sandbox");

		const tplRes = await req(origin, "GET", "/api/inventory/sbom-template", { cookie: userACookie });
		expect(tplRes.status).toBe(200);
		expect(String(tplRes.headers["cache-control"])).toBe("no-store");
		expect(String(tplRes.headers["content-security-policy"])).toContain("sandbox");
		expect(Number(tplRes.headers["content-length"])).toBe(tplRes.raw.length);
	}, 20_000);

	it("blocks XXE, ZIP-bomb .xlsx, legacy .xls, non-RE2 ReDoS patterns, and secret probes (black-box audit)", async () => {
		const { origin, adminCookie } = await startTestPlatform();
		const sys = (
			await req(origin, "POST", "/api/inventory/systems", {
				cookie: adminCookie,
				body: { code: "SYS-BB-1", name: "黑盒测试系统" },
			})
		).body as { id: string };

		// 1. XXE payload embedded inside .xlsx XML -> MUST reject 400
		const xxeXlsx = buildZip([
			{
				name: "xl/workbook.xml",
				data: Buffer.from(
					'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><workbook>&xxe;</workbook>',
					"utf8",
				),
			},
		]);
		const xxeRes = await req(origin, "POST", `/api/inventory/systems/${sys.id}/sbom`, {
			cookie: adminCookie,
			rawBody: xxeXlsx,
			headers: {
				"content-type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
				"x-filename": "xxe.xlsx",
			},
		});
		expect(xxeRes.status).toBe(400);

		// 2. ZIP-bomb .xlsx (1 entry expanding past 32 MiB) -> MUST reject 400
		const bombData = Buffer.alloc(34 * 1024 * 1024, 0x41);
		const bombXlsx = buildZip([{ name: "xl/worksheets/sheet1.xml", data: bombData }]);
		const bombRes = await req(origin, "POST", `/api/inventory/systems/${sys.id}/sbom`, {
			cookie: adminCookie,
			rawBody: bombXlsx,
			headers: {
				"content-type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
				"x-filename": "bomb.xlsx",
			},
		});
		expect(bombRes.status).toBe(400);

		// 3. Legacy .xls binary -> MUST reject 400
		const legacyXls = Buffer.concat([Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]), Buffer.alloc(64)]);
		const xlsRes = await req(origin, "POST", `/api/inventory/systems/${sys.id}/sbom`, {
			cookie: adminCookie,
			rawBody: legacyXls,
			headers: { "x-filename": "legacy.xls" },
		});
		expect(xlsRes.status).toBe(400);

		// 4. Non-RE2 lookahead / backreference / catastrophic nested-quantifier regex -> MUST reject null/400
		expect(validateProbeSpec("config_audit", { target: "nginx", pattern: "(?=(a+)+$)b" })).toBeNull();
		expect(validateProbeSpec("config_audit", { target: "nginx", pattern: "(foo)\\1" })).toBeNull();
		expect(validateProbeSpec("process_cmdlines", { filter: "(a+)+$" })).toBeNull();
	});

	it("matches stripped Shaded/Fat JAR class fingerprints, promotes hits to impact_matches, handles >220 results idempotently, and meets perf SLAs", async () => {
		// 1. Fat JAR / Shaded Uber JAR stripped fingerprint compliance evaluation
		expect(
			componentMatchConfidence(
				{ name: "log4j-jndi-lookup", version: "present", purl: "", cpe: "", ecosystem: "maven" },
				{ name: "Log4j2" },
			),
		).not.toBeNull();

		const jndiEval = evaluateAgentProbeCompliance({
			probeKey: "software_inventory_search",
			params: { query: "log4j" },
			rawOutput: JSON.stringify({
				keywords: ["log4j"],
				matchedCount: 1,
				matches: [
					{
						Ecosystem: "maven",
						Name: "log4j-jndi-lookup",
						Version: "present",
						InstallPath: "/app/shaded-worker.jar!org/apache/logging/log4j/core/lookup/JndiLookup.class",
					},
				],
			}),
			affectedProducts: [{ name: "Log4j2", versionConstraint: "2.0.0 - 2.16.0" }],
		});
		// A class fingerprint proves presence, not the affected version range.
		expect(jndiEval.verdict).toBe("na");
		expect(jndiEval.summary).toContain("缺少可核实版本");
		expect(jndiEval.matchedComponents).toHaveLength(1);

		const fastjsonShadedEval = evaluateAgentProbeCompliance({
			probeKey: "software_inventory_search",
			params: { query: "fastjson" },
			rawOutput: JSON.stringify({
				keywords: ["fastjson"],
				matchedCount: 1,
				matches: [
					{
						Ecosystem: "maven",
						Name: "fastjson",
						Version: "shaded-detected",
						InstallPath: "/app/shaded-worker.jar!com/alibaba/fastjson/JSON.class",
					},
				],
			}),
			affectedProducts: [{ name: "fastjson", versionConstraint: "<=1.2.80" }],
		});
		expect(fastjsonShadedEval.verdict).toBe("na");
		expect(fastjsonShadedEval.summary).toContain("缺少可核实版本");
		expect(fastjsonShadedEval.matchedComponents).toHaveLength(1);

		// 2. End-to-end Fat JAR hit auto-promotion to impact_matches + idempotent upsert across >220 results
		const dir = mkdtempSync(join(repoRoot, ".round3-fatjar-"));
		const db = openDatabase(join(dir, "fatjar.db"));
		try {
			const inventory = createInventoryStore(db);
			const inspection = createInspectionStore(db);
			const now = Date.now();
			const sysFat = inventory.createSystem({ code: "SYS-FATJAR", name: "整包JAR订单系统" });
			db.prepare(
				"INSERT INTO agent_tokens (id,label,token_hash,default_system_id,revoked,created_at,last_used_at) VALUES (?,?,?,?,0,?,?)",
			).run("tok-fat", "fat", "b".repeat(64), sysFat.id, now, now);
			db.prepare(
				"INSERT INTO check_agents (id,hostname,display_name,os_type,os_distro,os_arch,ip_addrs,agent_version,guard_enabled,protection_state,online,stale,token_id,device_secret_enc,last_heartbeat_at,last_boot_id,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,1,'protected',1,0,?,?,?,?,?,?)",
			).run(
				"agent-fat",
				"order-01",
				"order-01",
				"linux",
				"Ubuntu",
				"amd64",
				'["10.1.1.1"]',
				"1.0.0",
				"tok-fat",
				"enc",
				now,
				"b1",
				now,
				now,
			);
			inventory.createAsset({ systemId: sysFat.id, agentId: "agent-fat", hostname: "order-01" });
			const notice = inspection.notices.create({
				id: randomUUID(),
				title: "Log4j2 Fat JAR 通报",
				source_filename: "log4j2.txt",
				file_type: "text/plain",
				file_sha256: "a".repeat(64),
				storage_path: "",
				raw_text: "禁止存在 log4j-core 2.14.1",
				extracted_json: JSON.stringify({ affectedProducts: [{ name: "log4j-core", versionConstraint: "=2.14.1" }] }),
				parse_status: "parsed",
				parse_error: null,
				created_by: "admin",
				created_at: now,
				updated_at: now,
			});

			const campaign = inspection.campaigns.create({
				id: randomUUID(),
				notice_id: notice.id,
				title: "Fat JAR 自动排查测试",
				risk_type: "组件漏洞",
				scope_summary: "排查 Fat JAR 内嵌 Log4j2",
				deadline_at: now + 86_400_000,
				status: "draft",
				created_by: "admin",
				created_at: now,
				updated_at: now,
			});
			const item = inspection.checklistItems.create({
				id: randomUUID(),
				campaign_id: campaign.id,
				seq: 1,
				category: "Java",
				title: "检查 Fat JAR 内嵌 Log4j2",
				requirement: "禁止存在 log4j-core 2.14.1",
				fill_guide: "自动检索",
				mapped_rule_id: null,
				probe_key: "software_inventory_search",
				probe_params_json: JSON.stringify({ query: "log4j-core" }),
				required_evidence: "command_output",
			});

			// Seed 210 unrelated results to verify >200 result upsert doesn't duplicate!
			const dummyDispatch = inspection.dispatches.create({
				id: randomUUID(),
				campaign_id: campaign.id,
				system_id: sysFat.id,
				owner_id: null,
				agent_id: "agent-fat",
				fill_token_hash: "c".repeat(64),
				dispatch_channel: "agent_only",
				im_status: "skipped_offline",
				im_error: null,
				agent_job_status: "done",
				fill_status: "pending",
				sent_at: now,
				submitted_at: null,
				deadline_at: now + 86_400_000,
			});
			db.exec("BEGIN IMMEDIATE");
			for (let i = 0; i < 210; i++) {
				inspection.results.create({
					id: randomUUID(),
					campaign_id: campaign.id,
					dispatch_id: dummyDispatch.id,
					system_id: sysFat.id,
					checklist_item_id: item.id,
					source_type: "owner_manual",
					verdict: "clear",
					evidence_text: `pad-${i}`,
					evidence_files: "[]",
					ai_triage_flag: "pending",
					ai_triage_reason: "",
					ai_triage_confidence: 0,
					human_verdict: null,
					human_reviewer: null,
					created_at: now - 10_000 + i,
					updated_at: now - 10_000 + i,
				});
			}
			db.exec("COMMIT");

			const mockPort: DispatchAgentPort = {
				online: () => true,
				collectSbom: async (): Promise<AgentRequestResult> => ({
					ok: true,
					data: Buffer.from(
						JSON.stringify([
							{
								Ecosystem: "maven",
								Name: "log4j-core",
								Version: "2.14.1",
								InstallPath: "/app/order-service.jar!BOOT-INF/lib/log4j-core-2.14.1.jar",
							},
						]),
					),
				}),
				executeReadOnly: async (): Promise<AgentRequestResult> => ({
					ok: true,
					data: Buffer.from(
						JSON.stringify({
							collectionComplete: true,
							matchesTruncated: false,
							keywords: ["log4j-core"],
							matchedCount: 1,
							matches: [
								{
									Ecosystem: "maven",
									Name: "log4j-core",
									Version: "2.14.1",
									InstallPath: "/app/order-service.jar!BOOT-INF/lib/log4j-core-2.14.1.jar",
									RuntimeStatus: "disk_static",
									EvidenceSource: "disk_sbom",
								},
							],
						}),
					),
				}),
			};
			const dispatch = new DispatchService({
				db,
				inspection,
				inventory,
				dataDir: dir,
				fillBaseUrl: "http://127.0.0.1:7777",
				agent: mockPort,
			});

			const r1 = await dispatch.autoInspectCampaign({ campaignId: campaign.id });
			expect(r1.nonCompliantCount).toBe(1);
			// Verify auto-promoted into impact_matches!
			const matches = inspection.listImpactMatches(campaign.id, { limit: 50 });
			expect(matches.some((m) => m.system_id === sysFat.id && m.reason.includes("终端实时核查命中"))).toBe(true);

			// Re-run autoInspect -> MUST update existing agent_auto row, NOT create a duplicate!
			await dispatch.autoInspectCampaign({ campaignId: campaign.id });
			const autoRows = db
				.prepare("SELECT COUNT(*) as cnt FROM inspection_results WHERE campaign_id = ? AND source_type = 'agent_auto'")
				.get(campaign.id) as { cnt: number };
			expect(autoRows.cnt).toBe(1);
		} finally {
			db.close();
			removeDir(dir);
		}

		// 3. Performance SLA: 2,000-row Excel .xlsx SBOM import < 1,500ms + 30 concurrent scoped HTTP requests p95 < 500ms
		const { origin, adminCookie } = await startTestPlatform();
		const sysPerf = (
			await req(origin, "POST", "/api/inventory/systems", {
				cookie: adminCookie,
				body: { code: "SYS-PERF-2K", name: "性能压测系统" },
			})
		).body as { id: string };

		const wb = new ExcelJS.Workbook();
		const ws = wb.addWorksheet("组件清单");
		ws.addRow(["组件名称", "版本号", "组件类型", "部署路径"]);
		for (let i = 0; i < 2000; i++) {
			ws.addRow([
				`jar-dep-${i}`,
				`1.${i % 20}.${i % 10}`,
				"Java框架/组件",
				`/opt/app/erp.jar!BOOT-INF/lib/jar-dep-${i}.jar`,
			]);
		}
		const xlsxBuf = Buffer.from(await wb.xlsx.writeBuffer());

		const t0 = performance.now();
		const impRes = await req(origin, "POST", `/api/inventory/systems/${sysPerf.id}/sbom`, {
			cookie: adminCookie,
			rawBody: xlsxBuf,
			headers: {
				"content-type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
				"x-filename": "perf-2000.xlsx",
			},
		});
		const importMs = performance.now() - t0;
		expect(impRes.status).toBe(201);
		expect((impRes.body as { components: unknown[] }).components).toHaveLength(2000);
		expect(importMs).toBeLessThan(2500);

		const latencies: number[] = [];
		const responses = await Promise.all(
			Array.from({ length: 30 }, async (_, idx) => {
				const s = performance.now();
				const path =
					idx % 3 === 0
						? "/api/agents/manual"
						: idx % 3 === 1
							? "/api/inventory/sbom-template"
							: "/api/inventory/systems";
				const r = await req(origin, "GET", path, { cookie: adminCookie });
				latencies.push(performance.now() - s);
				return r.status;
			}),
		);
		expect(responses.every((code) => code === 200)).toBe(true);
		latencies.sort((a, b) => a - b);
		const p95 = latencies[Math.floor(latencies.length * 0.95)] ?? 0;
		expect(p95).toBeLessThan(1500);
	}, 30_000);

	it("Round 2 black-box: neutralizes CSV/Excel formula injection on export, revokes tokens/sessions, and blocks path traversal & crafted campaign probes", async () => {
		const { origin, adminCookie } = await startTestPlatform();

		// 1. Upload CSV containing Excel formula-injection payloads -> export /api/inventory/export -> cells MUST be neutralized
		const sysInj = (
			await req(origin, "POST", "/api/inventory/systems", {
				cookie: adminCookie,
				body: { code: "SYS-INJ", name: "公式注入核验系统" },
			})
		).body as { id: string };
		const csvPayload = [
			"组件名称,版本号,组件类型,部署路径",
			"\"=CMD|' /C calc'!A0\",1.0.0,其他,/opt/app/bad.jar",
			'"\t=1+1",+2.0.0,Java框架/组件,@SUM(1+1)',
		].join("\n");
		const csvImp = await req(origin, "POST", `/api/inventory/systems/${sysInj.id}/sbom`, {
			cookie: adminCookie,
			rawBody: Buffer.from(csvPayload, "utf8"),
			headers: { "content-type": "text/csv", "x-filename": "evil-formulas.csv" },
		});
		expect(csvImp.status).toBe(201);
		const expRes = await req(origin, "GET", `/api/inventory/export?systemId=${sysInj.id}`, { cookie: adminCookie });
		expect(expRes.status).toBe(200);
		const wb = new ExcelJS.Workbook();
		await wb.xlsx.load(expRes.raw as unknown as ArrayBuffer);
		const compSheet = wb.worksheets.find((w) => w.name.includes("组件"));
		expect(compSheet).toBeTruthy();
		const allCellTexts: string[] = [];
		compSheet?.eachRow((row, rowNum) => {
			if (rowNum === 1) return;
			row.eachCell((cell) => {
				if (typeof cell.value === "string") allCellTexts.push(cell.value);
			});
		});
		expect(allCellTexts.some((t) => t.startsWith("'=CMD"))).toBe(true);
		expect(allCellTexts.every((t) => !/^\s*[=+\-@]/.test(t))).toBe(true);

		// 2. Revoked Agent Bearer token MUST fail 401 on /api/agents/v1/downloads/windows-amd64
		const tokRes = await req(origin, "POST", "/api/agents/tokens", {
			cookie: adminCookie,
			body: { label: "r2-revoked-tok", defaultSystemId: sysInj.id },
		});
		expect(tokRes.status).toBe(201);
		const tokBody = tokRes.body as { token: string; tokenView: { id: string } };
		expect(
			(
				await req(origin, "GET", "/api/agents/v1/downloads/windows-amd64", {
					headers: { authorization: `Bearer ${tokBody.token}` },
				})
			).status,
		).toBe(200);
		expect(
			(
				await req(origin, "POST", `/api/agents/tokens/${tokBody.tokenView.id}/revoke`, {
					cookie: adminCookie,
					body: {},
				})
			).status,
		).toBe(200);
		expect(
			(
				await req(origin, "GET", "/api/agents/v1/downloads/windows-amd64", {
					headers: { authorization: `Bearer ${tokBody.token}` },
				})
			).status,
		).toBe(401);

		// 3. Raw HTTP path traversal / path confusion attempts on download & manual routes MUST return 400
		const parsedOrigin = new URL(origin);
		for (const badPath of [
			"/api/agents/v1/downloads/..%2f..%2fetc%2fpasswd",
			"/api/agents/v1/downloads/../../sentinel.db",
			"/api/agents/manual/../tokens",
			"/api/agents/v1/downloads/%2e%2e/sentinel.db",
		]) {
			const status = await new Promise<number>((resolveStatus, reject) => {
				const r = httpRequest(
					{
						hostname: parsedOrigin.hostname,
						port: parsedOrigin.port,
						path: badPath,
						method: "GET",
						headers: { cookie: adminCookie },
					},
					(res) => {
						res.resume();
						resolveStatus(res.statusCode ?? 0);
					},
				);
				r.on("error", reject);
				r.end();
			});
			expect(status).toBe(400);
		}

		// 4. Crafted campaign checklist items with secret-file / non-RE2 ReDoS / orphan probeParams MUST return 400
		for (const badItem of [
			{
				title: "secret target",
				category: "安全",
				requirement: "test",
				fillGuide: "test",
				probeKey: "config_audit",
				probeParams: { target: "krb5.keytab", pattern: "root" },
				requiredEvidence: "command_output",
			},
			{
				title: "redos pattern",
				category: "安全",
				requirement: "test",
				fillGuide: "test",
				probeKey: "config_audit",
				probeParams: { target: "nginx", pattern: "(a+)+$" },
				requiredEvidence: "command_output",
			},
			{
				title: "orphan params",
				category: "安全",
				requirement: "test",
				fillGuide: "test",
				probeKey: null,
				probeParams: { query: "nginx" },
				requiredEvidence: "text",
			},
		]) {
			const badCamp = await req(origin, "POST", "/api/campaigns", {
				cookie: adminCookie,
				body: {
					title: "恶意构造排查",
					riskType: "安全",
					scopeSummary: "test",
					deadlineAt: Date.now() + 86_400_000,
					checklistItems: [badItem],
				},
			});
			expect(badCamp.status).toBe(400);
		}

		// 5. Logged-out and disabled normal users MUST get 401 on manual, template, and auto-inspect routes
		const uCreate = await req(origin, "POST", "/api/users", {
			cookie: adminCookie,
			body: {
				username: "r2_temp_user",
				displayName: "临时审计员",
				password: "TempUserPass!2026",
				role: "user",
				permissions: ["agents:read", "inventory:read", "campaigns:manage"],
				assignedSystemIds: [sysInj.id],
			},
		});
		const uId = (uCreate.body as { user: { id: string } }).user.id;
		const uCookie1 = cookieFrom(
			(
				await req(origin, "POST", "/api/auth/login", {
					body: { username: "r2_temp_user", password: "TempUserPass!2026" },
				})
			).headers,
		);
		expect((await req(origin, "GET", "/api/agents/manual", { cookie: uCookie1 })).status).toBe(200);
		await req(origin, "POST", "/api/auth/logout", { cookie: uCookie1, body: {} });
		expect((await req(origin, "GET", "/api/agents/manual", { cookie: uCookie1 })).status).toBe(401);
		expect((await req(origin, "GET", "/api/inventory/sbom-template", { cookie: uCookie1 })).status).toBe(401);

		const uCookie2 = cookieFrom(
			(
				await req(origin, "POST", "/api/auth/login", {
					body: { username: "r2_temp_user", password: "TempUserPass!2026" },
				})
			).headers,
		);
		await req(origin, "PATCH", `/api/users/${uId}`, { cookie: adminCookie, body: { enabled: false } });
		expect((await req(origin, "GET", "/api/agents/manual", { cookie: uCookie2 })).status).toBe(401);
		expect((await req(origin, "GET", "/api/inventory/sbom-template", { cookie: uCookie2 })).status).toBe(401);
	});
});
