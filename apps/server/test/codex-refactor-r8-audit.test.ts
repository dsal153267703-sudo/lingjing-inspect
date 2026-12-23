import { createHmac, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { request as httpRequest, type IncomingHttpHeaders } from "node:http";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateRawSync } from "node:zlib";
import ExcelJS from "exceljs";
import { afterEach, describe, expect, it } from "vitest";
import { WebSocket } from "ws";
import { parseServerConfig } from "../src/config.js";
import { openDatabase } from "../src/db.js";
import { AUDIT_WAL_DOMAIN, deriveGuardBearer, encodeSignedWalPayload } from "../src/endpoint/wal-crypto.js";
import { requestImJson } from "../src/im/notify-webhook.js";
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

function buildMinimalDocx(text: string): Buffer {
	const escaped = text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
	const entries = [
		{
			name: "[Content_Types].xml",
			data: Buffer.from(
				'<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
				"utf8",
			),
		},
		{
			name: "word/document.xml",
			data: Buffer.from(
				`<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>${escaped}</w:t></w:r></w:p></w:body></w:document>`,
				"utf8",
			),
		},
	];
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
	const dir = mkdtempSync(join(repoRoot, ".r8-audit-"));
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
		async complete(role, schema) {
			if (role === "matcher") return schema.parse({ matches: [] });
			return schema.parse({
				title: "Apache Tomcat 紧急排查",
				riskTypes: ["组件漏洞"],
				scopeDescription: "排查生产环境 Apache Tomcat 漏洞组件",
				affectedProducts: [
					{ name: "apache-tomcat", versionConstraint: "< 9.0.85", keywords: ["tomcat", "apache-tomcat"] },
					{ name: "fastjson", versionConstraint: "< 1.2.83", keywords: ["fastjson"] },
				],
				deadlineAt: new Date(Date.now() + 7 * 86_400_000).toISOString(),
				checklistItems: [
					{
						title: "核查 Apache Tomcat 与 Fastjson 版本",
						category: "中间件",
						requirement: "确认 Apache Tomcat >= 9.0.85 且 Fastjson >= 1.2.83",
						fillGuide: "检查组件版本",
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

async function createAndLoginUser(
	origin: string,
	adminCookie: string,
	input: {
		username: string;
		displayName: string;
		password: string;
		permissions: string[];
		assignedSystemIds: string[];
		assignedComponentIds?: string[];
	},
): Promise<{ id: string; cookie: string }> {
	const created = await req(origin, "POST", "/api/users", {
		cookie: adminCookie,
		body: {
			username: input.username,
			displayName: input.displayName,
			password: input.password,
			role: "user",
			permissions: input.permissions,
			assignedSystemIds: input.assignedSystemIds,
			assignedComponentIds: input.assignedComponentIds ?? [],
			enabled: true,
		},
	});
	expect(created.status).toBe(201);
	const userId = (created.body as { user: { id: string } }).user.id;
	const login = await req(origin, "POST", "/api/auth/login", {
		body: { username: input.username, password: input.password },
	});
	expect(login.status).toBe(200);
	return { id: userId, cookie: cookieFrom(login.headers) };
}

describe("R8 Codex Refactoring Verification: Two-User Auth, Over-Defense Fixes, Protocol Isolation & Perf", () => {
	it("verifies P0-1/P0-2/P0-3/P1-6/P1-8 and Over-Defense #1/#2 across two ordinary users and admin", async () => {
		const { dir, origin, adminCookie } = await startTestPlatform();

		// 1. Seed two systems, components, owners, assets, and agents
		const sysA = (
			(
				await req(origin, "POST", "/api/inventory/systems", {
					cookie: adminCookie,
					body: {
						code: "SYS-R8-A",
						name: "核心清算A系统",
						department: "金融核心部",
						criticality: "core",
						env: "prod",
						techStack: ["java", "tomcat"],
					},
				})
			).body as { id: string }
		).id;
		const sysB = (
			(
				await req(origin, "POST", "/api/inventory/systems", {
					cookie: adminCookie,
					body: {
						code: "SYS-R8-B",
						name: "支付网关B系统",
						department: "支付技术部",
						criticality: "important",
						env: "prod",
						techStack: ["java", "fastjson"],
					},
				})
			).body as { id: string }
		).id;

		await req(origin, "POST", `/api/inventory/systems/${sysA}/owners`, {
			cookie: adminCookie,
			body: { name: "王主管", role: "owner", imChannel: "feishu", imUserId: "ou_wang_a" },
		});
		await req(origin, "POST", `/api/inventory/systems/${sysB}/owners`, {
			cookie: adminCookie,
			body: { name: "李主管", role: "owner", imChannel: "feishu", imUserId: "ou_li_b" },
		});

		const sbomA = (
			await req(origin, "POST", `/api/inventory/systems/${sysA}/sbom`, {
				cookie: adminCookie,
				body: {
					bomFormat: "CycloneDX",
					components: [
						{
							name: "apache-tomcat",
							version: "9.0.80",
							type: "library",
							purl: "pkg:maven/org.apache/apache-tomcat@9.0.80",
						},
						{ name: "fastjson", version: "1.2.68", type: "library", purl: "pkg:maven/com.alibaba/fastjson@1.2.68" },
					],
				},
			})
		).body as { components: Array<{ id: string; name: string }> };
		const compA1 = sbomA.components.find((c) => c.name === "apache-tomcat");
		const compA2 = sbomA.components.find((c) => c.name === "fastjson");
		expect(compA1 && compA2).toBeTruthy();
		if (!compA1 || !compA2) throw new Error("missing sysA components");

		const sbomB = (
			await req(origin, "POST", `/api/inventory/systems/${sysB}/sbom`, {
				cookie: adminCookie,
				body: {
					bomFormat: "CycloneDX",
					components: [
						{
							name: "apache-tomcat",
							version: "9.0.70",
							type: "library",
							purl: "pkg:maven/org.apache/apache-tomcat@9.0.70",
						},
						{
							name: "spring-boot",
							version: "2.7.5",
							type: "library",
							purl: "pkg:maven/org.springframework/spring-boot@2.7.5",
						},
					],
				},
			})
		).body as { components: Array<{ id: string; name: string }> };
		const compB1 = sbomB.components.find((c) => c.name === "apache-tomcat");
		expect(compB1).toBeTruthy();
		if (!compB1) throw new Error("missing sysB component");

		// Enroll agents bound to sysA and sysB
		const enrollA = await req(origin, "POST", "/api/agents/enroll", {
			cookie: adminCookie,
			body: {
				agentId: "r8-agent-a",
				hostname: "host-r8-a",
				osType: "linux",
				osDistro: "Kylin V10",
				osArch: "amd64",
				agentVersion: "1.0.0",
				label: "R8-A",
				systemId: sysA,
			},
		});
		expect(enrollA.status).toBe(201);
		const enrollB = await req(origin, "POST", "/api/agents/enroll", {
			cookie: adminCookie,
			body: {
				agentId: "r8-agent-b",
				hostname: "host-r8-b",
				osType: "linux",
				osDistro: "Kylin V10",
				osArch: "amd64",
				agentVersion: "1.0.0",
				label: "R8-B",
				systemId: sysB,
			},
		});
		expect(enrollB.status).toBe(201);

		// Mark r8-agent-a abnormal via a real Guard v2 signed kill event to verify P1-8 stripping for inventory-only users
		const enrollAData = enrollA.body as { guardSecret: string };
		const guardASecret = Buffer.from(enrollAData.guardSecret, "base64");
		const guardABearer = deriveGuardBearer(guardASecret).toString("hex");
		const killNow = Date.now();
		const killDetail = {
			source: "guard",
			bootId: "boot-a-1",
			killerApp: "Taskmgr.exe",
			killerPid: 4208,
			offlineReason: "被 Taskmgr.exe 强制终止",
		};
		const killPayload = encodeSignedWalPayload({
			seq: 1,
			prev: "",
			agentId: "r8-agent-a",
			eventId: "r8-kill-evt-a",
			eventType: "guard_detected_kill",
			occurredAt: killNow,
			detail: killDetail,
		});
		const killSig = createHmac("sha256", guardASecret).update(AUDIT_WAL_DOMAIN).update(killPayload).digest("hex");
		const killRes = await req(origin, "POST", "/api/agents/v1/abnormal-exit", {
			headers: { Authorization: `Bearer ${guardABearer}` },
			body: {
				agentId: "r8-agent-a",
				guardKeyVersion: 2,
				eventId: "r8-kill-evt-a",
				eventType: "guard_detected_kill",
				occurredAt: killNow,
				detail: killDetail,
				walSequence: 1,
				walPrevious: "",
				signature: killSig,
			},
		});
		expect([200, 202]).toContain(killRes.status);

		// 2. Create two ordinary users:
		// userA: full access to sysA + component-scoped access to compB1 in sysB
		const userA = await createAndLoginUser(origin, adminCookie, {
			username: "r8_user_a",
			displayName: "普通用户A",
			password: "UserAPassword!2026",
			permissions: [
				"dashboard:view",
				"campaigns:manage",
				"inventory:read",
				"inventory:write",
				"inventory:delete",
				"triage:manage",
				"remediation:read",
				"remediation:submit",
				"remediation:retest",
				"remediation:scan",
				"rules:read",
				"rules:write",
				"reports:read",
				"reports:write",
				"agents:read",
				"agents:manage",
				"exit_audit:read",
			],
			assignedSystemIds: [sysA, sysB],
			assignedComponentIds: [compB1.id],
		});

		// userB: ONLY component-scoped access to compB1 in sysB, plus inventory-only permissions on sysA for stripping test
		const userB = await createAndLoginUser(origin, adminCookie, {
			username: "r8_user_b",
			displayName: "普通用户B",
			password: "UserBPassword!2026",
			permissions: ["dashboard:view", "inventory:read", "campaigns:manage", "triage:manage", "remediation:read"],
			assignedSystemIds: [sysB],
			assignedComponentIds: [compB1.id],
		});

		// userInvOnly: ONLY dashboard:view + inventory:read on sysA (NO agents:*, NO exit_audit:*)
		const userInvOnly = await createAndLoginUser(origin, adminCookie, {
			username: "r8_inv_only",
			displayName: "仅资产只读",
			password: "InvOnlyPassword!2026",
			permissions: ["dashboard:view", "inventory:read"],
			assignedSystemIds: [sysA],
		});

		// --- P1-8: inventory-only user gets stripped exit-audit fields on /api/agents and /api/dashboard/summary ---
		const invAgents = await req(origin, "GET", "/api/agents", { cookie: userInvOnly.cookie });
		expect(invAgents.status).toBe(200);
		const invAgentList = (invAgents.body as { agents: Array<Record<string, unknown>> }).agents;
		expect(invAgentList.length).toBe(1);
		expect(invAgentList[0]?.id).toBe("r8-agent-a");
		expect(invAgentList[0]?.offlineReason).toBe("");
		expect(invAgentList[0]?.killerApp).toBeNull();
		expect(invAgentList[0]?.abnormalMarked).toBe(false);
		expect(invAgentList[0]?.abnormalCount).toBe(0);

		const invDash = await req(origin, "GET", "/api/dashboard/summary", { cookie: userInvOnly.cookie });
		expect(invDash.status).toBe(200);
		const invDashBody = invDash.body as { agents: Array<Record<string, unknown>>; audits: unknown[] };
		expect(invDashBody.audits).toEqual([]);
		expect(invDashBody.agents[0]?.offlineReason).toBeFalsy();
		expect(invDashBody.agents[0]?.killerApp).toBeNull();
		expect(invDashBody.agents[0]?.abnormalMarked).toBe(false);

		// --- Unauth & Vertical Escalation Checks across endpoints ---
		expect((await req(origin, "GET", "/api/inventory/systems")).status).toBe(401);
		expect((await req(origin, "GET", `/api/inventory/systems/${sysA}`)).status).toBe(401);
		expect((await req(origin, "GET", "/api/agents")).status).toBe(401);
		expect((await req(origin, "GET", `/api/inventory/systems/${sysA}`, { cookie: userB.cookie })).status).toBe(403);
		expect((await req(origin, "GET", `/api/inventory/systems/${sysA}`, { cookie: userInvOnly.cookie })).status).toBe(
			200,
		);

		// Ordinary user with agents:manage cannot invoke admin-only endpoints
		for (const adminCall of [
			req(origin, "GET", "/api/users", { cookie: userA.cookie }),
			req(origin, "POST", "/api/agents/r8-agent-a/exit-approve", {
				cookie: userA.cookie,
				body: { reason: "try bypass" },
			}),
			req(origin, "POST", "/api/agents/r8-agent-a/ack-abnormal", { cookie: userA.cookie, body: {} }),
			req(origin, "POST", "/api/agents/r8-agent-a/guard-key-provision", {
				cookie: userA.cookie,
				body: { guardSecret: randomBytes(32).toString("base64"), reason: "try bypass" },
			}),
			req(origin, "POST", "/api/agents/r8-agent-a/recover-initial-enrollment", {
				cookie: userA.cookie,
				body: { expectedTokenId: "tok", reason: "try bypass" },
			}),
			req(origin, "POST", "/api/agents/tokens", {
				cookie: userA.cookie,
				body: { label: "unassigned-sys", defaultSystemId: sysB }, // sysB is component-scoped, not full!
			}),
		]) {
			expect((await adminCall).status).toBe(403);
		}

		// --- P0-2, P0-3, Over-Defense #2, P1-6 ---
		// Admin uploads a minimal DOCX notice and creates a campaign
		const noticeRes = await req(origin, "POST", "/api/notices", {
			cookie: adminCookie,
			rawBody: buildMinimalDocx("请紧急排查 apache-tomcat < 9.0.85 与 fastjson < 1.2.83 组件"),
			headers: {
				"content-type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
				"x-filename": "notice-r8.docx",
			},
		});
		expect(noticeRes.status).toBe(201);
		const noticeId = (noticeRes.body as { record: { id: string } }).record.id;

		// Customize admin notice extracted_json in DB (simulate admin notice lacking mappedRuleId) so we verify P0-3 immutability
		const db2 = openDatabase(join(dir, "sentinel.db"));
		let origExtracted: string;
		try {
			origExtracted = (
				db2.prepare("SELECT extracted_json FROM inspection_notices WHERE id = ?").get(noticeId) as {
					extracted_json: string;
				}
			).extracted_json;
		} finally {
			db2.close();
		}

		// P0-3: userA calling /api/rules/sync-from-notices must NOT mutate Admin's notice
		const syncRes = await req(origin, "POST", "/api/rules/sync-from-notices", { cookie: userA.cookie, body: {} });
		expect(syncRes.status).toBe(200);
		const db3 = openDatabase(join(dir, "sentinel.db"));
		let afterExtracted: string;
		try {
			afterExtracted = (
				db3.prepare("SELECT extracted_json FROM inspection_notices WHERE id = ?").get(noticeId) as {
					extracted_json: string;
				}
			).extracted_json;
		} finally {
			db3.close();
		}
		expect(afterExtracted).toBe(origExtracted);

		// Create campaign from notice
		const campaignRes = await req(origin, "POST", "/api/campaigns", {
			cookie: adminCookie,
			body: {
				title: "R8 Tomcat & Fastjson 专项排查",
				noticeId,
				riskType: "组件漏洞",
				scopeSummary: "排查 Apache Tomcat 与 Fastjson 受影响版本",
				deadlineAt: Date.now() + 7 * 86_400_000,
			},
		});
		expect(campaignRes.status).toBe(201);
		const campaignId = (campaignRes.body as { campaign: { id: string } }).campaign.id;

		// Admin runs match (hits both compA1+compA2 on sysA, and compB1 on sysB)
		const adminMatch = await req(origin, "POST", `/api/campaigns/${campaignId}/match`, {
			cookie: adminCookie,
			body: {},
		});
		expect(adminMatch.status, JSON.stringify(adminMatch.body)).toBe(200);
		expect(
			(adminMatch.body as { matches?: unknown[] }).matches?.length ?? 0,
			JSON.stringify(adminMatch.body),
		).toBeGreaterThanOrEqual(2);

		// Create userCompA scoped ONLY to compA1 inside sysA (sibling compA2 is NOT assigned)
		const userCompA = await createAndLoginUser(origin, adminCookie, {
			username: "r8_comp_a",
			displayName: "组件受限用户A",
			password: "CompAPassword!2026",
			permissions: ["campaigns:manage", "inventory:read", "triage:manage"],
			assignedSystemIds: [sysA],
			assignedComponentIds: [compA1.id],
		});

		// P0-2: userCompA runs match -> MUST NOT clobber compA2 from impact_matches (403 blocked when unassigned sibling exists)
		const compMatch = await req(origin, "POST", `/api/campaigns/${campaignId}/match`, {
			cookie: userCompA.cookie,
			body: {},
		});
		expect(compMatch.status, JSON.stringify(compMatch.body)).toBe(403);

		// Verify userCompA GET campaign filters out compA2 while DB still retains compA1 + compA2 for admin!
		const compGetMatch = await req(origin, "GET", `/api/campaigns/${campaignId}`, { cookie: userCompA.cookie });
		expect(compGetMatch.status, JSON.stringify(compGetMatch.body)).toBe(200);
		const compVisibleMatches = (
			compGetMatch.body as { impactMatches: Array<{ system_id: string; matched_components: string }> }
		).impactMatches;
		expect(compVisibleMatches.length).toBe(1);
		expect(compVisibleMatches[0]?.matched_components).toContain(compA1.id);
		expect(compVisibleMatches[0]?.matched_components).not.toContain(compA2.id);

		const db4 = openDatabase(join(dir, "sentinel.db"));
		try {
			const storedMatch = db4
				.prepare("SELECT matched_components FROM impact_matches WHERE campaign_id = ? AND system_id = ?")
				.get(campaignId, sysA) as { matched_components: string };
			expect(storedMatch.matched_components).toContain(compA1.id);
			expect(storedMatch.matched_components).toContain(compA2.id);
		} finally {
			db4.close();
		}

		const adminMatches = (adminMatch.body as { matches: Array<{ id: string; system_id: string }> }).matches;
		const matchA = adminMatches.find((m) => m.system_id === sysA);
		const matchB = adminMatches.find((m) => m.system_id === sysB);
		if (!matchA || !matchB) throw new Error("missing impact matches for sysA/sysB");

		// P0-2: component-scoped user CANNOT mark system as confirmed_out (403) even when they own the only matched component (sysB/compB1)
		const confirmOutA = await req(origin, "POST", `/api/campaigns/${campaignId}/matches/${matchA.id}/decision`, {
			cookie: userCompA.cookie,
			body: { decision: "confirmed_out" },
		});
		expect(confirmOutA.status).toBe(403);
		const confirmOutB = await req(origin, "POST", `/api/campaigns/${campaignId}/matches/${matchB.id}/decision`, {
			cookie: userB.cookie,
			body: { decision: "confirmed_out" },
		});
		expect(confirmOutB.status).toBe(403);

		// Admin confirms in sysA and sysB
		expect(
			(
				await req(origin, "POST", `/api/campaigns/${campaignId}/matches/${matchA.id}/decision`, {
					cookie: adminCookie,
					body: { decision: "confirmed_in" },
				})
			).status,
		).toBe(200);
		expect(
			(
				await req(origin, "POST", `/api/campaigns/${campaignId}/matches/${matchB.id}/decision`, {
					cookie: adminCookie,
					body: { decision: "confirmed_in" },
				})
			).status,
		).toBe(200);

		// Over-Defense #2: userA (full sysA + component-scoped sysB) CAN export /ledger with ONLY sysA (no sysB leak!)
		const ledgerA = await req(origin, "GET", `/api/campaigns/${campaignId}/ledger`, { cookie: userA.cookie });
		expect(ledgerA.status).toBe(200);
		const wb = new ExcelJS.Workbook();
		await wb.xlsx.load(ledgerA.raw as unknown as ArrayBuffer);
		const allCellText: string[] = [];
		wb.eachSheet((ws) => {
			ws.eachRow((row) => {
				row.eachCell((cell) => allCellText.push(String(cell.value ?? "")));
			});
		});
		const joinedLedger = allCellText.join(" ");
		expect(joinedLedger).toContain("核心清算A系统");
		expect(joinedLedger).not.toContain("支付网关B系统");

		// Component-only userB still gets 403 on /ledger
		const ledgerB = await req(origin, "GET", `/api/campaigns/${campaignId}/ledger`, { cookie: userB.cookie });
		expect(ledgerB.status).toBe(403);

		// --- P0-1: Deleting compB1 prunes userB's assignedComponentIds, and PATCH /api/users/:id MUST preserve componentScopedSystemIds ---
		const delComp = await req(origin, "DELETE", `/api/inventory/components/${compB1.id}`, { cookie: adminCookie });
		expect(delComp.status).toBe(200);
		// Verify userB cannot access sysB owners/assets right after deletion
		expect((await req(origin, "GET", `/api/inventory/systems/${sysB}/owners`, { cookie: userB.cookie })).status).toBe(
			403,
		);
		// Admin updates userB displayName WITHOUT explicitly clearing componentScopedSystemIds
		const patchUserB = await req(origin, "PATCH", `/api/users/${userB.id}`, {
			cookie: adminCookie,
			body: { displayName: "普通用户B-改名" },
		});
		expect(patchUserB.status).toBe(200);
		// userB MUST STILL be component-restricted (no silent escalation to full sysB!)
		expect((await req(origin, "GET", `/api/inventory/systems/${sysB}/owners`, { cookie: userB.cookie })).status).toBe(
			403,
		);
		const compsForUserB = await req(origin, "GET", `/api/inventory/systems/${sysB}/sbom`, {
			cookie: userB.cookie,
		});
		expect(compsForUserB.status).toBe(200);
		expect((compsForUserB.body as { components: unknown[] }).components).toEqual([]);
		// When Admin EXPLICITLY clears componentScopedSystemIds: [], userB regains full sysB access
		const clearScope = await req(origin, "PATCH", `/api/users/${userB.id}`, {
			cookie: adminCookie,
			body: { componentScopedSystemIds: [] },
		});
		expect(clearScope.status).toBe(200);
		expect((await req(origin, "GET", `/api/inventory/systems/${sysB}/owners`, { cookie: userB.cookie })).status).toBe(
			200,
		);

		// --- Over-Defense #1: Concurrent benign POST /api/inventory/systems does NOT falsely abort in-flight request ---
		const [createSysRes, issuesRes] = await Promise.all([
			req(origin, "POST", "/api/inventory/systems", {
				cookie: userA.cookie,
				body: {
					code: "SYS-R8-NEW",
					name: "并发新建系统",
					department: "金融核心部",
					criticality: "normal",
					env: "test",
					techStack: ["nginx"],
				},
			}),
			req(origin, "GET", "/api/inventory/issues", { cookie: userA.cookie }),
		]);
		expect(createSysRes.status).toBe(201);
		expect(issuesRes.status).toBe(200);
		const newSysId = (createSysRes.body as { id: string }).id;
		// userA can immediately read the newly created system (onAssignmentsChanged refreshed!)
		expect((await req(origin, "GET", `/api/inventory/systems/${newSysId}`, { cookie: userA.cookie })).status).toBe(200);
		// userB cannot access userA's new system
		expect((await req(origin, "GET", `/api/inventory/systems/${newSysId}`, { cookie: userB.cookie })).status).toBe(403);

		// --- Performance benchmark: 30 concurrent mixed two-user scoped requests ---
		const endpoints: Array<{ path: string; cookie: string }> = [
			{ path: "/api/dashboard/summary", cookie: adminCookie },
			{ path: "/api/dashboard/summary", cookie: userA.cookie },
			{ path: "/api/dashboard/summary", cookie: userB.cookie },
			{ path: "/api/inventory/systems", cookie: userA.cookie },
			{ path: "/api/inventory/issues", cookie: userA.cookie },
			{ path: "/api/agents", cookie: userA.cookie },
			{ path: "/api/agents", cookie: userInvOnly.cookie },
			{ path: "/api/remediation", cookie: userA.cookie },
			{ path: "/api/reports", cookie: userA.cookie },
			{ path: "/api/rules", cookie: userA.cookie },
		];
		const durations: number[] = [];
		const batch = Array.from({ length: 30 }, (_, idx) => {
			const target = endpoints[idx % endpoints.length];
			if (!target) throw new Error("missing endpoint");
			const start = performance.now();
			return req(origin, "GET", target.path, { cookie: target.cookie }).then((res) => {
				durations.push(performance.now() - start);
				return res;
			});
		});
		const results = await Promise.all(batch);
		expect(results.every((r) => r.status === 200)).toBe(true);
		durations.sort((a, b) => a - b);
		const p95 = durations[Math.floor(durations.length * 0.95)] ?? 0;
		expect(p95).toBeLessThan(500);
	}, 20_000);

	it("verifies P0-4 (IM metadata/link-local block in online mode) and P0-5 (authProof before pendingAudits + Guard v2 offline grace)", async () => {
		// --- P0-4: Cloud metadata & link-local IPs blocked even when SENTINEL_OFFLINE=0 ---
		const prevOffline = process.env.SENTINEL_OFFLINE;
		process.env.SENTINEL_OFFLINE = "0";
		try {
			await expect(requestImJson("https://169.254.169.254/latest/meta-data/")).rejects.toThrow(/元数据|链路本地/);
			await expect(requestImJson("https://100.100.100.200/latest/meta-data/")).rejects.toThrow(/元数据|链路本地/);
			await expect(requestImJson("https://[fe80::1]/hook")).rejects.toThrow(/元数据|链路本地/);
			await expect(requestImJson("https://[fd00:ec2::254]/latest")).rejects.toThrow(/元数据|链路本地/);
		} finally {
			if (prevOffline === undefined) delete process.env.SENTINEL_OFFLINE;
			else process.env.SENTINEL_OFFLINE = prevOffline;
		}

		// --- P0-5: Agent WS bad authProof rejected BEFORE pendingAudits processing ---
		const { dir, origin, adminCookie } = await startTestPlatform();
		const enrolled = await req(origin, "POST", "/api/agents/enroll", {
			cookie: adminCookie,
			body: {
				agentId: "r8-ws-agent",
				hostname: "host-r8-ws",
				osType: "linux",
				osDistro: "Kali",
				osArch: "amd64",
				agentVersion: "1.0.0",
				label: "R8-WS",
			},
		});
		expect(enrolled.status).toBe(201);
		const enrollData = enrolled.body as { token: string; deviceSecret: string; guardSecret: string };

		const wsUrl = `${origin.replace(/^http/, "ws")}/ws/agent`;
		const ws = new WebSocket(wsUrl, { headers: { Authorization: `Bearer ${enrollData.token}` } });
		await new Promise<void>((resolveReady, rejectReady) => {
			ws.once("open", resolveReady);
			ws.once("error", rejectReady);
		});
		const closed = new Promise<number>((resolveClose) => ws.once("close", (code) => resolveClose(code)));
		// Send schema-valid hello with INVALID authProof AND a validly-signed pendingAudit entry (must be rejected BEFORE pendingAudits!)
		const deviceSecretBuf = Buffer.from(enrollData.deviceSecret, "base64");
		const auditTs = Date.now();
		const validPendingPayload = encodeSignedWalPayload({
			seq: 1,
			prev: "",
			agentId: "r8-ws-agent",
			eventId: "forged-pre-auth-evt",
			eventType: "host_shutdown",
			occurredAt: auditTs,
			detail: { source: "agent" },
		});
		const validPendingSig = createHmac("sha256", deviceSecretBuf)
			.update(AUDIT_WAL_DOMAIN)
			.update(validPendingPayload)
			.digest("hex");
		ws.send(
			JSON.stringify({
				t: "hello",
				agentId: "r8-ws-agent",
				hostname: "host-r8-ws",
				osType: "linux",
				osDistro: "Kali",
				osArch: "amd64",
				ipAddrs: ["10.0.0.5"],
				agentVersion: "1.0.0",
				guardEnabled: true,
				bootId: "boot-bad-proof",
				authProof: { ts: auditTs, nonce: "badnonce12345678", sig: "0".repeat(64) },
				pendingAudits: [
					{
						eventId: "forged-pre-auth-evt",
						eventType: "host_shutdown",
						occurredAt: auditTs,
						detail: { source: "agent" },
						signature: validPendingSig,
					},
				],
			}),
		);
		const closeCode = await closed;
		expect(closeCode).toBe(1008);

		// Confirm ZERO audit events were recorded for forged-pre-auth-evt
		const db = openDatabase(join(dir, "sentinel.db"));
		try {
			const forgedRow = db.prepare("SELECT id FROM agent_audit_events WHERE id = ?").get("forged-pre-auth-evt");
			expect(forgedRow).toBeUndefined();
		} finally {
			db.close();
		}

		// Now complete a valid hello with bootId = "boot-r8-1" so lastBootId is established
		const wsGood = new WebSocket(wsUrl, { headers: { Authorization: `Bearer ${enrollData.token}` } });
		await new Promise<void>((resolveReady, rejectReady) => {
			wsGood.once("open", resolveReady);
			wsGood.once("error", rejectReady);
		});
		const welcomePromise = new Promise<Record<string, unknown>>((resolveMsg) =>
			wsGood.once("message", (raw) => resolveMsg(JSON.parse(raw.toString("utf8")) as Record<string, unknown>)),
		);
		const goodTs = Date.now();
		const goodNonce = randomBytes(16).toString("hex");
		const goodSig = createHmac("sha256", deviceSecretBuf)
			.update(`SENTINEL-HELLO-v1|r8-ws-agent|boot-r8-1|${goodTs}|${goodNonce}`)
			.digest("hex");
		wsGood.send(
			JSON.stringify({
				t: "hello",
				agentId: "r8-ws-agent",
				hostname: "host-r8-ws",
				osType: "linux",
				osDistro: "Kali",
				osArch: "amd64",
				ipAddrs: ["10.0.0.5"],
				agentVersion: "1.0.0",
				guardEnabled: true,
				bootId: "boot-r8-1",
				authProof: { ts: goodTs, nonce: goodNonce, sig: goodSig },
				pendingAudits: [],
			}),
		);
		expect((await welcomePromise).t).toBe("welcome");

		// --- P0-5: Guard v2 forged offline exit claim without issued offline code is rejected ---
		const guardSecretBuf = Buffer.from(enrollData.guardSecret, "base64");
		const guardBearer = deriveGuardBearer(guardSecretBuf).toString("hex");
		const now = Date.now();
		const hbNonce = randomBytes(16).toString("hex");
		const hbSig = createHmac("sha256", guardSecretBuf)
			.update(`GUARD_HEARTBEAT_V2|r8-ws-agent|boot-r8-1|${hbNonce}|${now}`)
			.digest("hex");
		const hbRes = await req(origin, "POST", "/api/agents/v1/guard-heartbeat", {
			headers: { Authorization: `Bearer ${guardBearer}` },
			body: { agentId: "r8-ws-agent", bootId: "boot-r8-1", nonce: hbNonce, occurredAt: now, signature: hbSig },
		});
		expect(hbRes.status).toBe(202);

		// Send Guard v2 exit_authorized claiming an offline permit that was NEVER approved
		const fakeExitDetail = {
			authId: "offline-forged-123",
			bootId: "boot-r8-1",
			mode: "offline_challenge",
			permitNonce: "forged-nonce-000",
			source: "guard",
		};
		const prevHash = "";
		const walPayload = encodeSignedWalPayload({
			seq: 1,
			prev: prevHash,
			agentId: "r8-ws-agent",
			eventId: "guard-forged-offline-exit",
			eventType: "exit_authorized",
			occurredAt: now,
			detail: fakeExitDetail,
		});
		const walSig = createHmac("sha256", guardSecretBuf).update(AUDIT_WAL_DOMAIN).update(walPayload).digest("hex");
		const evRes = await req(origin, "POST", "/api/agents/v1/abnormal-exit", {
			headers: { Authorization: `Bearer ${guardBearer}` },
			body: {
				agentId: "r8-ws-agent",
				events: [
					{
						agentId: "r8-ws-agent",
						guardKeyVersion: 2,
						eventId: "guard-forged-offline-exit",
						eventType: "exit_authorized",
						occurredAt: now,
						detail: fakeExitDetail,
						walSequence: 1,
						walPrevious: prevHash,
						signature: walSig,
					},
				],
			},
		});
		wsGood.close();
		// Accepted for WAL durability, but downgraded/rejected as guard_exit_claim_rejected and NOT exit_authorized!
		expect([200, 202]).toContain(evRes.status);
		const agentAfter = await req(origin, "GET", "/api/agents/r8-ws-agent", { cookie: adminCookie });
		expect(agentAfter.status).toBe(200);
		const agentView = (agentAfter.body as { agent: { protectionState: string } }).agent;
		expect(agentView.protectionState).not.toBe("exit_authorized");
	});

	it("R8-R2-1 & R8-R2-2: arms Guard heartbeat grace once on first hello without reconnect bypass and hides raw Zod errors", async () => {
		const { dir, origin, manager, adminCookie } = await startTestPlatform();

		// R8-R2-2: malformed guard-heartbeat payload never leaks raw Zod schema paths
		const malformedHb = await req(origin, "POST", "/api/agents/v1/guard-heartbeat", {
			headers: { Authorization: `Bearer ${"0".repeat(64)}` },
			body: { agentId: "nonexistent", badField: 123 },
		});
		expect(malformedHb.status).toBe(400);
		expect(malformedHb.body).toEqual({ error: "Invalid guard heartbeat" });
		expect(JSON.stringify(malformedHb.body)).not.toContain("invalid_type");

		// R8-R2-1: pre-enroll an Agent and simulate a 2-hour delay before first installation/connect
		const sysId = (
			(
				await req(origin, "POST", "/api/inventory/systems", {
					cookie: adminCookie,
					body: { code: "SYS-R8-R2", name: "R8-R2预登记延迟上线系统", criticality: "core" },
				})
			).body as { id: string }
		).id;
		const enrolled = await req(origin, "POST", "/api/agents/enroll", {
			cookie: adminCookie,
			body: {
				agentId: "r8-delayed-onboard",
				hostname: "delayed-host",
				osType: "linux",
				osDistro: "Kali",
				osArch: "amd64",
				agentVersion: "1.0.0",
				label: "R8-Delayed",
				systemId: sysId,
			},
		});
		expect(enrolled.status).toBe(201);
		const creds = enrolled.body as { token: string; deviceSecret: string };
		const secretBuf = Buffer.from(creds.deviceSecret, "base64");

		const twoHoursAgo = Date.now() - 2 * 60 * 60 * 1000;
		const db = openDatabase(join(dir, "sentinel.db"));
		try {
			db.prepare("UPDATE check_agents SET guard_provisioned_at=? WHERE id=?").run(twoHoursAgo, "r8-delayed-onboard");
		} finally {
			db.close();
		}

		const connectHello = async () => {
			const ws = new WebSocket(`${origin.replace(/^http/, "ws")}/ws/agent`, {
				headers: { Authorization: `Bearer ${creds.token}` },
			});
			await new Promise<void>((res, rej) => {
				ws.once("open", () => res());
				ws.once("error", rej);
			});
			const ts = Date.now();
			const nonce = randomBytes(16).toString("hex");
			const sig = createHmac("sha256", secretBuf)
				.update(`SENTINEL-HELLO-v1|r8-delayed-onboard|boot-delay-1|${ts}|${nonce}`)
				.digest("hex");
			ws.send(
				JSON.stringify({
					t: "hello",
					agentId: "r8-delayed-onboard",
					hostname: "delayed-host",
					osType: "linux",
					osDistro: "Kali",
					osArch: "amd64",
					ipAddrs: ["127.0.0.1"],
					agentVersion: "1.0.0",
					guardEnabled: true,
					bootId: "boot-delay-1",
					pendingAudits: [],
					authProof: { ts, nonce, sig },
				}),
			);
			await new Promise<void>((res, rej) => {
				const timer = setTimeout(() => rej(new Error("welcome timeout")), 3000);
				ws.on("message", (raw) => {
					if (raw.toString("utf8").includes('"welcome"')) {
						clearTimeout(timer);
						res();
					}
				});
			});
			return ws;
		};

		const ws1 = await connectHello();
		const firstHelloAt = manager.store.getAgent("r8-delayed-onboard")?.lastHelloAt ?? Date.now();
		// Sweep 1s after first hello must NOT fire a false-positive guard_heartbeat_stale
		await manager.gateway.sweepStale(firstHelloAt + 1_000);
		expect(manager.store.getAgent("r8-delayed-onboard")?.stale).toBe(false);
		expect(
			manager.store.listAudit("r8-delayed-onboard").filter((e) => e.eventType === "guard_heartbeat_stale"),
		).toHaveLength(0);

		// Reconnecting a second time MUST NOT reset the initial Guard grace deadline
		const ws2 = await connectHello();
		ws1.terminate();
		const provisionedAfterReconnect = manager.store.getGuardHeartbeatState("r8-delayed-onboard")?.provisionedAt ?? 0;
		expect(provisionedAfterReconnect).toBe(firstHelloAt);

		// Past AGENT_STALE_MS from first hello with still no Guard heartbeat -> MUST alert critical!
		await manager.gateway.sweepStale(firstHelloAt + 40_000);
		ws2.terminate();
		const staleAudits = manager.store
			.listAudit("r8-delayed-onboard")
			.filter((e) => e.eventType === "guard_heartbeat_stale");
		expect(staleAudits).toHaveLength(1);
		expect(staleAudits[0]?.severity).toBe("critical");
	});
});
