import { createHmac, randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateRawSync } from "node:zlib";
import ExcelJS from "exceljs";
import { afterEach, describe, expect, it } from "vitest";
import { WebSocket } from "ws";
import { parseNoticeDocument } from "../src/agents/notice-parser.js";
import { allPermissions, type UserPermission } from "../src/auth.js";
import { parseServerConfig } from "../src/config.js";
import type { StructuredLlm } from "../src/llm/llm-client.js";
import { createManagerServer, type ManagerInstance } from "../src/server.js";

function minimalDocx(text: string): Buffer {
	const xml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>${text.replace(/[<>&]/g, " ")}</w:t></w:r></w:p></w:body></w:document>`;
	return buildZip([{ name: "word/document.xml", data: Buffer.from(xml, "utf8") }]);
}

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

interface HttpReply {
	status: number;
	headers: Record<string, string | string[] | undefined>;
	raw: Buffer;
	text: string;
	body: unknown;
}

function req(
	origin: string,
	method: string,
	path: string,
	options: {
		cookie?: string;
		body?: unknown;
		rawBody?: Buffer;
		headers?: Record<string, string>;
	} = {},
): Promise<HttpReply> {
	return new Promise((resolve, reject) => {
		const base = new URL(origin);
		const payload =
			options.rawBody ?? (options.body !== undefined ? Buffer.from(JSON.stringify(options.body), "utf8") : undefined);
		const headers: Record<string, string> = {
			...(payload && !options.rawBody ? { "content-type": "application/json" } : {}),
			...(payload ? { "content-length": String(payload.length) } : {}),
			...(options.cookie ? { cookie: options.cookie } : {}),
			...options.headers,
		};
		const r = httpRequest(
			{
				hostname: base.hostname,
				port: base.port,
				method,
				path,
				headers,
			},
			(res) => {
				const chunks: Buffer[] = [];
				res.on("data", (c: Buffer) => chunks.push(c));
				res.on("end", () => {
					const raw = Buffer.concat(chunks);
					const text = raw.toString("utf8");
					let body: unknown = text;
					try {
						body = JSON.parse(text);
					} catch {
						/* non-JSON */
					}
					resolve({ status: res.statusCode ?? 0, headers: res.headers, raw, text, body });
				});
			},
		);
		r.on("error", reject);
		if (payload) r.write(payload);
		r.end();
	});
}

function cookiePair(headers: Record<string, string | string[] | undefined>): string {
	const raw = headers["set-cookie"];
	const list = Array.isArray(raw) ? raw : raw ? [raw] : [];
	return list.map((entry) => entry.split(";")[0] ?? "").join("; ");
}

function openWs(
	origin: string,
	path: string,
	headers: Record<string, string> = {},
): Promise<{ ok: boolean; status?: number; ws?: WebSocket }> {
	return new Promise((resolve) => {
		const url = `${origin.replace(/^http/, "ws")}${path}`;
		const ws = new WebSocket(url, { headers });
		let settled = false;
		ws.once("open", () => {
			if (settled) return;
			settled = true;
			resolve({ ok: true, ws });
		});
		ws.once("unexpected-response", (_req, res) => {
			if (settled) return;
			settled = true;
			resolve({ ok: false, status: res.statusCode ?? 0 });
			ws.terminate();
		});
		ws.once("error", () => {
			if (settled) return;
			settled = true;
			resolve({ ok: false });
		});
	});
}

interface Fixture {
	dir: string;
	origin: string;
	manager: ManagerInstance;
	adminCookie: string;
}

const fixtures: Fixture[] = [];

function createStubLlm(onCall?: (role: string, user: string) => void): StructuredLlm {
	return {
		async complete(role, schema, _sys, user) {
			onCall?.(role, user);
			if (role === "matcher") {
				return schema.parse({ matches: [] });
			}
			if (role === "triage") {
				return schema.parse({ flag: "verified", reason: "stub-triage-ok", confidence: 0.9 });
			}
			if (role === "reporter") {
				return schema.parse({ summary: "已完成本次专项排查汇总。", limitations: "测试环境桩模型输出。" });
			}
			const parsedTitle = /<notice>\s*([^\n<]{3,80})/i.exec(user)?.[1]?.trim() || "专项漏洞排查通知";
			const mentionsLog4j = /log4j/i.test(user);
			const mentionsNginx = /nginx/i.test(user);
			const productName = mentionsLog4j ? "log4j-core" : mentionsNginx ? "nginx" : "apache-tomcat";
			const constraint = mentionsLog4j ? "<2.17.1" : mentionsNginx ? "<1.26.2" : "<9.0.85";
			return schema.parse({
				title: parsedTitle,
				riskTypes: ["组件漏洞"],
				scopeDescription: `排查 ${productName} ${constraint} 风险`,
				affectedProducts: [{ name: productName, versionConstraint: constraint, keywords: [productName] }],
				deadlineAt: new Date(Date.now() + 7 * 86_400_000).toISOString(),
				checklistItems: [
					{
						title: `${productName} 版本排查`,
						category: "中间件",
						requirement: `检查是否安装 ${productName} ${constraint}`,
						fillGuide: "提供版本截图或命令输出",
						suggestedProbeKey: "service_version",
						requiredEvidence: "text",
					},
				],
			});
		},
	};
}

async function createFixture(onLlmCall?: (role: string, user: string) => void): Promise<Fixture> {
	const dir = mkdtempSync(join(tmpdir(), "sentinel-r2-audit-"));
	const webuiDist = join(dir, "webui");
	mkdirSync(webuiDist, { recursive: true });
	writeFileSync(join(webuiDist, "index.html"), "<!doctype html><html><body>SentinelInspect</body></html>");
	writeFileSync(join(webuiDist, "fill.html"), "<!doctype html><html><body>PublicFill</body></html>");
	const downloadsDir = join(dir, "downloads");
	mkdirSync(downloadsDir, { recursive: true });
	writeFileSync(join(downloadsDir, "windows-amd64.zip"), Buffer.from(`PK\x05\x06${"\0".repeat(18)}`, "binary"));

	const config = parseServerConfig(["--no-tls", "--no-gate", "--offline"], {
		SENTINEL_DATA_DIR: dir,
		SENTINEL_HOST: "127.0.0.1",
	});
	config.port = 0;
	config.webuiDist = webuiDist;
	config.downloadsDir = downloadsDir;
	const manager = createManagerServer(config, { llm: createStubLlm(onLlmCall) });
	const { port } = await manager.listen();
	const origin = `http://127.0.0.1:${port}`;
	const setup = await req(origin, "POST", "/api/auth/setup", {
		body: { username: "rootadmin", password: "RootAdminPassword!2026" },
	});
	expect(setup.status).toBe(201);
	const adminCookie = cookiePair(setup.headers);
	const f: Fixture = { dir, origin, manager, adminCookie };
	fixtures.push(f);
	return f;
}

afterEach(async () => {
	for (const f of fixtures.splice(0)) {
		await f.manager.close();
		rmSync(f.dir, { recursive: true, force: true });
	}
});

describe("Round 2: Functional, Performance, Deep White-Box & Black-Box Security Audit", () => {
	it(
		"Pillar 1 (Functional): executes complete 5-stage workflow with granular RBAC, Word/Excel exports & IP/OS/app details",
		{ timeout: 30_000 },
		async () => {
			const f = await createFixture();
			// Create System A with host, owner, and vulnerable Tomcat component
			const sysRes = await req(f.origin, "POST", "/api/inventory/systems", {
				cookie: f.adminCookie,
				body: { code: "FUNC-001", name: "核心清算系统", department: "金融核心部", criticality: "core", env: "prod" },
			});
			expect(sysRes.status).toBe(201);
			const sysId = (sysRes.body as { id: string }).id;

			const ownerRes = await req(f.origin, "POST", `/api/inventory/systems/${sysId}/owners`, {
				cookie: f.adminCookie,
				body: { name: "王运维", role: "primary", imChannel: "feishu", imUserId: "wang_ops" },
			});
			expect(ownerRes.status).toBe(201);
			const ownerId = (ownerRes.body as { id: string }).id;

			const assetRes = await req(f.origin, "POST", `/api/inventory/systems/${sysId}/assets`, {
				cookie: f.adminCookie,
				body: { hostname: "fin-app-01", hostIp: "10.20.30.40", osType: "linux", osArch: "amd64" },
			});
			expect(assetRes.status).toBe(201);

			const sbomRes = await req(f.origin, "POST", `/api/inventory/systems/${sysId}/sbom`, {
				cookie: f.adminCookie,
				body: {
					bomFormat: "CycloneDX",
					components: [
						{ name: "apache-tomcat", version: "9.0.80", purl: "pkg:maven/org.apache/apache-tomcat@9.0.80" },
						{ name: "unrelated-library", version: "1.0.0" },
					],
				},
			});
			expect(sbomRes.status).toBe(201);
			const scopedComponentId =
				(sbomRes.body as { components: Array<{ id: string; name: string }> }).components.find(
					(component) => component.name === "apache-tomcat",
				)?.id ?? "";
			expect(scopedComponentId).toBeTruthy();

			// Create operator user with campaigns:manage (NO rules:write) -> uploading notice should NOT mutate rules
			const opCreate = await req(f.origin, "POST", "/api/users", {
				cookie: f.adminCookie,
				body: {
					username: "func_op",
					displayName: "排查操作员",
					password: "FuncOpPassword!2026",
					role: "user",
					permissions: [
						"dashboard:view",
						"campaigns:manage",
						"inventory:read",
						"triage:manage",
						"remediation:read",
						"remediation:submit",
						"remediation:dispute",
						"remediation:finalize",
						"remediation:resolve",
						"reports:read",
						"reports:write",
					],
					assignedSystemIds: [sysId],
				},
			});
			expect(opCreate.status).toBe(201);
			const operatorId = (opCreate.body as { user: { id: string } }).user.id;
			const opLogin = await req(f.origin, "POST", "/api/auth/login", {
				body: { username: "func_op", password: "FuncOpPassword!2026" },
			});
			expect(opLogin.status).toBe(200);
			const opCookie = cookiePair(opLogin.headers);
			const reviewerCreate = await req(f.origin, "POST", "/api/users", {
				cookie: f.adminCookie,
				body: {
					username: "func_reviewer",
					displayName: "第二名普通复核员",
					password: "ReviewerPassword!2026",
					role: "user",
					permissions: [
						"remediation:read",
						"remediation:manage",
						"remediation:escalate",
						"remediation:finalize",
						"remediation:resolve",
					],
					assignedSystemIds: [sysId],
				},
			});
			expect(reviewerCreate.status).toBe(201);
			const reviewerLogin = await req(f.origin, "POST", "/api/auth/login", {
				body: { username: "func_reviewer", password: "ReviewerPassword!2026" },
			});
			expect(reviewerLogin.status).toBe(200);
			const reviewerCookie = cookiePair(reviewerLogin.headers);

			const rulesBefore = (
				(await req(f.origin, "GET", "/api/rules", { cookie: f.adminCookie })).body as { rules: unknown[] }
			).rules.length;

			const noticeUpload = await req(f.origin, "POST", "/api/notices", {
				cookie: opCookie,
				headers: { "x-filename": "2026-tomcat-check.docx", "content-type": "application/octet-stream" },
				rawBody: minimalDocx("2026年Tomcat安全排查通知 apache-tomcat <9.0.85"),
			});
			expect(noticeUpload.status).toBe(201);
			const noticeRecord = (noticeUpload.body as { record: Record<string, unknown> }).record;
			expect(noticeRecord.storage_path).toBeUndefined();
			const noticeId = String(noticeRecord.id);

			const rulesAfterNoPerm = (
				(await req(f.origin, "GET", "/api/rules", { cookie: f.adminCookie })).body as { rules: unknown[] }
			).rules.length;
			expect(rulesAfterNoPerm).toBe(rulesBefore);

			// Stage 1-2: Create campaign, match & confirm
			const campRes = await req(f.origin, "POST", "/api/campaigns", {
				cookie: opCookie,
				body: {
					noticeId,
					title: "2026 Tomcat 功能闭环专项",
					riskType: "组件漏洞",
					scopeSummary: "金融核心部生产系统",
					deadlineAt: Date.now() + 5 * 86_400_000,
				},
			});
			expect(campRes.status).toBe(201);
			const campId = (campRes.body as { campaign: { id: string } }).campaign.id;
			const checklistItemId = (campRes.body as { checklistItems: Array<{ id: string }> }).checklistItems[0]?.id ?? "";

			const matchRes = await req(f.origin, "POST", `/api/campaigns/${campId}/match`, { cookie: opCookie, body: {} });
			expect(matchRes.status).toBe(200);
			const matchId = (matchRes.body as { matches: Array<{ id: string; system_id: string }> }).matches[0]?.id ?? "";
			expect(matchId).toBeTruthy();

			const confirmRes = await req(f.origin, "POST", `/api/campaigns/${campId}/matches/${matchId}/decision`, {
				cookie: opCookie,
				body: { decision: "confirmed_in" },
			});
			expect(confirmRes.status).toBe(200);

			// Stage 3: Dispatch & Public Owner Fill (with PNG + text evidence)
			const dispatchRes = await req(f.origin, "POST", `/api/campaigns/${campId}/dispatch`, {
				cookie: opCookie,
				body: { systemId: sysId, ownerId },
			});
			expect(dispatchRes.status).toBe(201);
			const dispatchId = (dispatchRes.body as { dispatch: { id: string } }).dispatch.id;
			const fillToken = (dispatchRes.body as { fillToken: string }).fillToken;

			const getFill = await req(f.origin, "GET", `/api/fill/${fillToken}`);
			expect(getFill.status).toBe(200);

			const validPng = Buffer.concat([Buffer.from("89504e470d0a1a0a", "hex"), Buffer.from("fake-png-body")]);
			const upEv = await req(f.origin, "POST", `/api/fill/${fillToken}/evidence`, {
				headers: { "content-type": "image/png" },
				rawBody: validPng,
			});
			expect(upEv.status).toBe(201);
			const evId = (upEv.body as { id: string }).id;

			const submitFill = await req(f.origin, "POST", `/api/fill/${fillToken}`, {
				body: {
					answers: [
						{ checklistItemId, verdict: "hit", evidenceText: "apache-tomcat 9.0.80 确认存在", evidenceFiles: [evId] },
					],
				},
			});
			expect(submitFill.status).toBe(201);

			// Stage 4: Triage & Finalize -> auto-creates remediation task
			const triageRes = await req(f.origin, "POST", `/api/campaigns/${campId}/triage`, { cookie: opCookie, body: {} });
			expect(triageRes.status).toBe(200);
			const mergedId = (triageRes.body as { results: Array<{ id: string }> }).results[0]?.id ?? "";

			const finalRes = await req(f.origin, "POST", `/api/results/${mergedId}/finalize`, {
				cookie: opCookie,
				body: { verdict: "hit", reason: "已复核版本" },
			});
			expect(finalRes.status).toBe(400); // strict schema rejects extra "reason" field!
			const finalOk = await req(f.origin, "POST", `/api/results/${mergedId}/finalize`, {
				cookie: opCookie,
				body: { verdict: "hit" },
			});
			expect(finalOk.status).toBe(200);

			// Stage 5: Remediation lifecycle (ordinary submission -> admin finalize verified_closed)
			const remList = await req(f.origin, "GET", `/api/remediation?campaignId=${campId}`, { cookie: opCookie });
			expect(remList.status).toBe(200);
			const taskId = (remList.body as { tasks: Array<{ id: string }> }).tasks[0]?.id ?? "";
			expect(taskId).toBeTruthy();
			// Both fully system-scoped ordinary users have granular final-approval permissions, but cannot resolve.
			for (const cookie of [opCookie, reviewerCookie]) {
				const denied = await req(f.origin, "POST", `/api/remediation/${taskId}/resolve`, {
					cookie,
					body: { verdict: "open", reason: "普通用户尝试最终介入处置" },
				});
				expect(denied.status).toBe(403);
				expect((denied.body as { error: string }).error).toContain("仅管理员账号");
			}
			expect(
				(
					await req(f.origin, "POST", `/api/remediation/${taskId}/dispute`, {
						cookie: opCookie,
						body: { ownerId, reason: "需要人工核对" },
					})
				).status,
			).toBe(200);
			expect(
				(
					await req(f.origin, "POST", `/api/remediation/${taskId}/resolve`, {
						cookie: f.adminCookie,
						body: { verdict: "open", reason: "管理员完成最终介入处置" },
					})
				).status,
			).toBe(200);

			expect(
				(
					await req(f.origin, "POST", `/api/remediation/${taskId}/submit`, {
						cookie: opCookie,
						body: { ownerId, note: "已升级至 9.0.89" },
					})
				).status,
			).toBe(200);
			// Operator lacks remediation:escalate -> 403
			expect(
				(
					await req(f.origin, "POST", `/api/remediation/${taskId}/escalate`, {
						cookie: opCookie,
						body: { reason: "尝试越权升级" },
					})
				).status,
			).toBe(403);
			for (const cookie of [opCookie, reviewerCookie]) {
				const denied = await req(f.origin, "POST", `/api/remediation/${taskId}/finalize`, {
					cookie,
					body: { verdict: "verified_closed", reason: "普通用户尝试闭环" },
				});
				expect(denied.status).toBe(403);
				expect((denied.body as { error: string }).error).toContain("仅管理员账号");
			}
			expect(
				(
					await req(f.origin, "POST", `/api/remediation/${taskId}/finalize`, {
						cookie: f.adminCookie,
						body: { verdict: "verified_closed", reason: "复核通过闭环" },
					})
				).status,
			).toBe(200);

			// Report generation + Word (.docx) + Excel (.xlsx) + 4-sheet ledger + 3-sheet inventory export
			const repRes = await req(f.origin, "POST", `/api/campaigns/${campId}/report`, { cookie: opCookie, body: {} });
			expect(repRes.status).toBe(201);
			const rep = repRes.body as { id: string; markdown_content: string };
			expect(rep.markdown_content).toContain("10.20.30.40");
			expect(rep.markdown_content).toContain("Linux");
			expect(rep.markdown_content).toContain("apache-tomcat");
			expect(rep.markdown_content).toContain("9.0.80");

			const docxExp = await req(f.origin, "POST", `/api/reports/${rep.id}/export`, {
				cookie: opCookie,
				body: { format: "docx" },
			});
			expect(docxExp.status).toBe(200);
			const parsedDocx = await parseNoticeDocument({ filename: "rep.docx", data: docxExp.raw });
			expect(parsedDocx.text).toContain("10.20.30.40");
			expect(parsedDocx.text).toContain("apache-tomcat");

			const xlsxExp = await req(f.origin, "POST", `/api/reports/${rep.id}/export`, {
				cookie: opCookie,
				body: { format: "xlsx" },
			});
			expect(xlsxExp.status).toBe(200);
			const wb = new ExcelJS.Workbook();
			await wb.xlsx.load(xlsxExp.raw as unknown as Parameters<ExcelJS.Xlsx["load"]>[0]);
			expect(wb.worksheets.length).toBeGreaterThanOrEqual(2);

			const ledgerExp = await req(f.origin, "GET", `/api/campaigns/${campId}/ledger`, { cookie: opCookie });
			expect(ledgerExp.status).toBe(200);
			const invExp = await req(f.origin, "GET", `/api/inventory/export?campaignId=${campId}`, { cookie: opCookie });
			expect(invExp.status).toBe(200);

			// A normal operator may complete the whole-system workflow, but a later component-only grant
			// must not retain access to records without persistent component provenance.
			const downgrade = await req(f.origin, "PATCH", `/api/users/${operatorId}`, {
				cookie: f.adminCookie,
				body: { assignedSystemIds: [sysId], assignedComponentIds: [scopedComponentId] },
			});
			expect(downgrade.status).toBe(200);
			const scopedLogin = await req(f.origin, "POST", "/api/auth/login", {
				body: { username: "func_op", password: "FuncOpPassword!2026" },
			});
			expect(scopedLogin.status).toBe(200);
			const scopedCookie = cookiePair(scopedLogin.headers);
			for (const path of [
				`/api/reports/${rep.id}`,
				`/api/reports/${rep.id}/export?format=docx`,
				`/api/remediation/${taskId}`,
				`/api/dispatches/${dispatchId}/evidence/${evId}`,
			]) {
				expect((await req(f.origin, "GET", path, { cookie: scopedCookie })).status).toBe(403);
			}
			expect(
				(await req(f.origin, "PATCH", `/api/reports/${rep.id}`, { cookie: scopedCookie, body: { title: "越权修改" } }))
					.status,
			).toBe(403);
			expect(
				(
					await req(f.origin, "POST", `/api/reports/${rep.id}/export`, {
						cookie: scopedCookie,
						body: { format: "xlsx" },
					})
				).status,
			).toBe(403);
			for (const path of [
				`/api/results/${mergedId}/finalize`,
				`/api/remediation/${taskId}/submit`,
				`/api/remediation/${taskId}/finalize`,
				`/api/campaigns/${campId}/triage`,
			]) {
				expect((await req(f.origin, "POST", path, { cookie: scopedCookie, body: {} })).status).toBe(403);
			}
			for (const [path, field] of [
				[`/api/reports`, "reports"],
				[`/api/campaigns/${campId}/dispatches`, "dispatches"],
				[`/api/campaigns/${campId}/results`, "results"],
				[`/api/remediation?campaignId=${campId}`, "tasks"],
			] as const) {
				const listed = await req(f.origin, "GET", path, { cookie: scopedCookie });
				expect(listed.status).toBe(200);
				expect((listed.body as Record<string, unknown[]>)[field]).toEqual([]);
			}
			const progress = await req(f.origin, "GET", `/api/remediation/progress?campaignId=${campId}`, {
				cookie: scopedCookie,
			});
			expect(progress.status).toBe(200);
			expect((progress.body as { total: number }).total).toBe(0);
			const dashboard = await req(f.origin, "GET", "/api/dashboard/summary", { cookie: scopedCookie });
			expect(dashboard.status).toBe(200);
			expect(JSON.stringify(dashboard.body)).not.toContain("10.20.30.40");
			expect(JSON.stringify(dashboard.body)).not.toContain(taskId);

			// Revoking all asset grants must not revoke the author's old notice/campaign read access,
			// but that read exception must never authorize mutations of the old campaign.
			const revokeAssets = await req(f.origin, "PATCH", `/api/users/${operatorId}`, {
				cookie: f.adminCookie,
				body: { assignedSystemIds: [], assignedComponentIds: [] },
			});
			expect(revokeAssets.status).toBe(200);
			const revokedLogin = await req(f.origin, "POST", "/api/auth/login", {
				body: { username: "func_op", password: "FuncOpPassword!2026" },
			});
			expect(revokedLogin.status).toBe(200);
			const revokedCookie = cookiePair(revokedLogin.headers);
			expect((await req(f.origin, "GET", `/api/notices/${noticeId}`, { cookie: revokedCookie })).status).toBe(200);
			expect((await req(f.origin, "GET", `/api/campaigns/${campId}`, { cookie: revokedCookie })).status).toBe(200);
			const beforeMatches = await req(f.origin, "GET", `/api/campaigns/${campId}/matches`, {
				cookie: f.adminCookie,
			});
			const beforeReports = await req(f.origin, "GET", "/api/reports", { cookie: f.adminCookie });
			for (const [path, body] of [
				[`/api/campaigns/${campId}/match`, {}],
				[`/api/campaigns/${campId}/auto-inspect`, {}],
				[`/api/campaigns/${campId}/dispatch`, { systemId: sysId, ownerId }],
				[`/api/campaigns/${campId}/triage`, {}],
				[`/api/campaigns/${campId}/report`, {}],
				[`/api/campaigns/${campId}/matches/${matchId}/decision`, { decision: "confirmed_out" }],
			] as const) {
				expect((await req(f.origin, "POST", path, { cookie: revokedCookie, body })).status).toBe(403);
			}
			expect(
				(
					await req(f.origin, "GET", `/api/campaigns/${campId}/matches`, {
						cookie: f.adminCookie,
					})
				).body,
			).toEqual(beforeMatches.body);
			expect((await req(f.origin, "GET", "/api/reports", { cookie: f.adminCookie })).body).toEqual(beforeReports.body);
		},
	);

	it(
		"Pillar 2 (Performance): meets strict concurrency SLAs for normal-user scoped endpoints under 20 systems x 15 components x 20 campaigns",
		{ timeout: 30_000 },
		async () => {
			const f = await createFixture();
			const systemIds: string[] = [];
			for (let s = 0; s < 20; s++) {
				const created = await req(f.origin, "POST", "/api/inventory/systems", {
					cookie: f.adminCookie,
					body: { code: `PERF-${s}`, name: `性能压测系统-${s}`, department: `部门-${s % 4}` },
				});
				const sid = (created.body as { id: string }).id;
				systemIds.push(sid);
				const comps = Array.from({ length: 15 }, (_, c) => ({
					name: c === 0 ? "apache-tomcat" : `pkg-lib-${c}`,
					version: c === 0 ? "9.0.80" : `1.${c}.0`,
					purl: `pkg:maven/org.example/${c === 0 ? "apache-tomcat" : `pkg-lib-${c}`}@${c === 0 ? "9.0.80" : `1.${c}.0`}`,
				}));
				await req(f.origin, "POST", `/api/inventory/systems/${sid}/sbom`, {
					cookie: f.adminCookie,
					body: { bomFormat: "CycloneDX", components: comps },
				});
			}

			// Create 10 notices and 20 campaigns
			const noticeIds: string[] = [];
			for (let n = 0; n < 10; n++) {
				const up = await req(f.origin, "POST", "/api/notices", {
					cookie: f.adminCookie,
					headers: { "x-filename": `perf-notice-${n}.docx`, "content-type": "application/octet-stream" },
					rawBody: minimalDocx(`压测通知 ${n} apache-tomcat <9.0.85 unique-${n}`),
				});
				noticeIds.push((up.body as { record: { id: string } }).record.id);
			}
			for (let c = 0; c < 20; c++) {
				const camp = await req(f.origin, "POST", "/api/campaigns", {
					cookie: f.adminCookie,
					body: {
						noticeId: noticeIds[c % noticeIds.length],
						title: `压测专项-${c}`,
						riskType: "组件漏洞",
						scopeSummary: "压测范围",
						deadlineAt: Date.now() + 7 * 86_400_000,
					},
				});
				expect(camp.status).toBe(201);
			}

			// Create normal user assigned to 2 systems
			await req(f.origin, "POST", "/api/users", {
				cookie: f.adminCookie,
				body: {
					username: "perf_user",
					displayName: "压测普通用户",
					password: "PerfUserPass!2026",
					role: "user",
					permissions: ["dashboard:view", "campaigns:manage", "inventory:read", "reports:read", "remediation:read"],
					assignedSystemIds: systemIds.slice(0, 2),
				},
			});
			const login = await req(f.origin, "POST", "/api/auth/login", {
				body: { username: "perf_user", password: "PerfUserPass!2026" },
			});
			const userCookie = cookiePair(login.headers);

			// Warm up 1 request then run 30 concurrent requests across hot normal-user endpoints
			await req(f.origin, "GET", "/api/campaigns", { cookie: userCookie });
			const endpoints = [
				"/api/campaigns",
				"/api/notices",
				"/api/dashboard/summary",
				"/api/inventory/issues",
				"/api/reports",
			];
			const latencies: number[] = [];
			const t0 = performance.now();
			const replies = await Promise.all(
				Array.from({ length: 30 }, async (_, idx) => {
					const start = performance.now();
					const res = await req(f.origin, "GET", endpoints[idx % endpoints.length] ?? "/api/campaigns", {
						cookie: userCookie,
					});
					latencies.push(performance.now() - start);
					return res;
				}),
			);
			const totalMs = performance.now() - t0;
			latencies.sort((a, b) => a - b);
			const p95 = latencies[Math.floor(latencies.length * 0.95)] ?? 0;
			console.log(
				`[PERF] 30 concurrent normal-user requests (20 sys x 15 comp x 20 camp): total=${totalMs.toFixed(1)}ms, p50=${(latencies[15] ?? 0).toFixed(1)}ms, p95=${p95.toFixed(1)}ms, max=${(latencies.at(-1) ?? 0).toFixed(1)}ms`,
			);
			for (const r of replies) expect(r.status).toBe(200);
			// Strict SLA: 30 concurrent scoped requests MUST finish < 1000ms total and p95 < 500ms
			expect(totalMs).toBeLessThan(1000);
			expect(p95).toBeLessThan(500);
		},
	);

	it(
		"Pillar 3 (Deep White-Box Audit R2-S1..S6): closes component-scoped match/triage/owner/asset/agent leaks, notice->rule exfil & token hash exposure",
		{ timeout: 30_000 },
		async () => {
			const matcherPrompts: string[] = [];
			const f = await createFixture((role, user) => {
				if (role === "matcher") matcherPrompts.push(user);
			});

			// Create SysA (with 2 components: compA1 public tomcat + compA2 secret log4j, plus techStack with secret log4j) and SysB
			const sysA = (
				(
					await req(f.origin, "POST", "/api/inventory/systems", {
						cookie: f.adminCookie,
						body: {
							code: "WB-A",
							name: "系统A",
							techStack: ["secret-internal-stack 1.0"],
							remark: "secret-system-wide-remark",
						},
					})
				).body as { id: string }
			).id;
			const sysB = (
				(
					await req(f.origin, "POST", "/api/inventory/systems", {
						cookie: f.adminCookie,
						body: { code: "WB-B", name: "系统B" },
					})
				).body as { id: string }
			).id;

			const ownerA = (
				(
					await req(f.origin, "POST", `/api/inventory/systems/${sysA}/owners`, {
						cookie: f.adminCookie,
						body: { name: "A主责", role: "primary", imChannel: "feishu", imUserId: "a_owner" },
					})
				).body as { id: string }
			).id;
			const assetA = (
				(
					await req(f.origin, "POST", `/api/inventory/systems/${sysA}/assets`, {
						cookie: f.adminCookie,
						body: { hostname: "host-a", hostIp: "10.0.1.1" },
					})
				).body as { id: string }
			).id;

			const sbomA = await req(f.origin, "POST", `/api/inventory/systems/${sysA}/sbom`, {
				cookie: f.adminCookie,
				body: {
					bomFormat: "CycloneDX",
					components: [
						{ name: "apache-tomcat", version: "9.0.80", purl: "pkg:maven/org.apache/apache-tomcat@9.0.80" },
						{ name: "log4j-core", version: "2.14.1", purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" },
					],
				},
			});
			const compsA = (sbomA.body as { components: Array<{ id: string; name: string }> }).components;
			const compA1 = compsA.find((c) => c.name === "apache-tomcat")?.id ?? "";
			const compA2 = compsA.find((c) => c.name === "log4j-core")?.id ?? "";
			expect(compA1 && compA2).toBeTruthy();

			// Enroll agent on SysA
			const enrollA = await req(f.origin, "POST", "/api/agents/enroll", {
				cookie: f.adminCookie,
				body: {
					agentId: "wb-agent-a",
					hostname: "host-a",
					osType: "linux",
					osDistro: "Ubuntu",
					osArch: "amd64",
					agentVersion: "1.0.0",
					label: "sysA-agent",
					systemId: sysA,
				},
			});
			expect(enrollA.status).toBe(201);

			// Create User A-Comp via POST /api/users with ONLY compA1 assigned (component-restricted on sysA!)
			await req(f.origin, "POST", "/api/users", {
				cookie: f.adminCookie,
				body: {
					username: "wb_comp_user",
					displayName: "仅单组件用户",
					password: "WbCompUserPass!2026",
					role: "user",
					permissions: [
						"dashboard:view",
						"campaigns:manage",
						"inventory:read",
						"inventory:write",
						"inventory:delete",
						"triage:manage",
						"agents:read",
						"agents:manage",
						"exit_audit:read",
						"exit_audit:approve",
						"reports:write",
					],
					assignedSystemIds: [sysA],
					assignedComponentIds: [compA1],
				},
			});
			const loginComp = await req(f.origin, "POST", "/api/auth/login", {
				body: { username: "wb_comp_user", password: "WbCompUserPass!2026" },
			});
			const compCookie = cookiePair(loginComp.headers);

			// Component assignment must not turn whole-system technology, owners or hosts into readable objects.
			const compSystems = await req(f.origin, "GET", "/api/inventory/systems", { cookie: compCookie });
			expect(compSystems.status).toBe(200);
			const compSystem = (
				compSystems.body as { systems: Array<{ id: string; techStack: string[]; remark: string }> }
			).systems.find((sys) => sys.id === sysA);
			expect(compSystem).toMatchObject({ techStack: [], remark: "" });
			const compSystemDetail = await req(f.origin, "GET", `/api/inventory/systems/${sysA}`, {
				cookie: compCookie,
			});
			expect(compSystemDetail.status).toBe(200);
			expect(compSystemDetail.body).toMatchObject({ techStack: [], remark: "" });
			for (const path of [
				`/api/inventory/systems/${sysA}/owners`,
				`/api/inventory/owners/${ownerA}`,
				`/api/inventory/systems/${sysA}/assets`,
				`/api/inventory/assets/${assetA}`,
			]) {
				expect((await req(f.origin, "GET", path, { cookie: compCookie })).status).toBe(403);
				expect((await req(f.origin, "GET", path, { cookie: f.adminCookie })).status).toBe(200);
			}
			const compIssues = await req(f.origin, "GET", `/api/inventory/issues?systemId=${sysA}`, {
				cookie: compCookie,
			});
			expect(compIssues.status).toBe(200);
			expect(compIssues.body).toMatchObject({
				systems: [{ system: { techStack: [], remark: "" }, owners: [], assets: [] }],
			});
			for (const forbidden of ["secret-internal-stack", "secret-system-wide-remark", "10.0.1.1", "a_owner", compA2]) {
				expect(JSON.stringify(compIssues.body)).not.toContain(forbidden);
			}
			expect(JSON.stringify(compIssues.body)).toContain(compA1);
			const compExport = await req(f.origin, "GET", `/api/inventory/export?systemId=${sysA}`, {
				cookie: compCookie,
			});
			expect(compExport.status).toBe(200);
			const compWorkbook = new ExcelJS.Workbook();
			await compWorkbook.xlsx.load(compExport.raw);
			const exportedRows: unknown[] = [];
			for (const sheet of compWorkbook.worksheets) sheet.eachRow((row) => exportedRows.push(row.values));
			const exportedText = JSON.stringify(exportedRows);
			for (const forbidden of [
				"secret-internal-stack",
				"secret-system-wide-remark",
				"10.0.1.1",
				"a_owner",
				"log4j-core",
			]) {
				expect(exportedText).not.toContain(forbidden);
			}

			await req(f.origin, "POST", "/api/users", {
				cookie: f.adminCookie,
				body: {
					username: "wb_full_user",
					password: "WbFullUserPass!2026",
					role: "user",
					permissions: ["inventory:read"],
					assignedSystemIds: [sysA],
				},
			});
			const fullLogin = await req(f.origin, "POST", "/api/auth/login", {
				body: { username: "wb_full_user", password: "WbFullUserPass!2026" },
			});
			const fullCookie = cookiePair(fullLogin.headers);
			expect((await req(f.origin, "GET", `/api/inventory/systems/${sysA}/owners`, { cookie: fullCookie })).status).toBe(
				200,
			);
			expect((await req(f.origin, "GET", `/api/inventory/systems/${sysA}/assets`, { cookie: fullCookie })).status).toBe(
				200,
			);
			expect((await req(f.origin, "GET", `/api/inventory/systems/${sysA}`, { cookie: fullCookie })).body).toMatchObject(
				{
					techStack: ["secret-internal-stack 1.0"],
					remark: "secret-system-wide-remark",
				},
			);

			// [R2-S6] Session MUST immediately include sysA in componentScopedSystemIds even when created via POST /api/users!
			const compSession = await req(f.origin, "GET", "/api/auth/session", { cookie: compCookie });
			expect(
				(compSession.body as { user: { componentScopedSystemIds: string[] } }).user.componentScopedSystemIds,
			).toContain(sysA);

			// Create User B (assigned ONLY sysB, has rules:write)
			await req(f.origin, "POST", "/api/users", {
				cookie: f.adminCookie,
				body: {
					username: "wb_user_b",
					displayName: "B用户",
					password: "WbUserBPass!2026",
					role: "user",
					permissions: ["dashboard:view", "rules:read", "rules:write", "inventory:read"],
					assignedSystemIds: [sysB],
				},
			});
			const loginB = await req(f.origin, "POST", "/api/auth/login", {
				body: { username: "wb_user_b", password: "WbUserBPass!2026" },
			});
			const cookieB = cookiePair(loginB.headers);

			// [R2-S1] Upload a log4j notice (which matches UNASSIGNED compA2!) and create campaign
			const log4jNotice = await req(f.origin, "POST", "/api/notices", {
				cookie: f.adminCookie,
				headers: { "x-filename": "secret-log4j-internal.docx", "content-type": "application/octet-stream" },
				rawBody: minimalDocx("秘密专项通知 log4j-core <2.17.1 仅限系统A内部"),
			});
			expect(log4jNotice.status).toBe(201);
			const log4jNoticeId = (log4jNotice.body as { record: { id: string } }).record.id;

			// User A-Comp creates own campaign targeting log4j notice or manual log4j -> match MUST NOT leak unassigned compA2!
			const ownNotice = await req(f.origin, "POST", "/api/notices", {
				cookie: compCookie,
				headers: { "x-filename": "comp-user-probe-log4j.docx", "content-type": "application/octet-stream" },
				rawBody: minimalDocx("探测未分配组件 log4j-core <2.17.1"),
			});
			expect(ownNotice.status).toBe(201);
			const ownCamp = await req(f.origin, "POST", "/api/campaigns", {
				cookie: compCookie,
				body: {
					noticeId: (ownNotice.body as { record: { id: string } }).record.id,
					title: "单组件用户探测专项",
					riskType: "组件漏洞",
					scopeSummary: "探测",
					deadlineAt: Date.now() + 7 * 86_400_000,
				},
			});
			expect(ownCamp.status).toBe(201);
			const ownCampId = (ownCamp.body as { campaign: { id: string } }).campaign.id;

			const ownMatch = await req(f.origin, "POST", `/api/campaigns/${ownCampId}/match`, {
				cookie: compCookie,
				body: {},
			});
			expect(ownMatch.status).toBe(200);
			// Unassigned compA2 (log4j-core) & system-wide techStack MUST NOT be matched or sent in semantic matcher systems!
			expect(JSON.stringify(ownMatch.body)).not.toContain("log4j-core");
			expect(JSON.stringify(ownMatch.body)).not.toContain(compA2);
			const scopedCheckpoints = await req(f.origin, "GET", "/api/llm/checkpoints", { cookie: compCookie });
			expect(scopedCheckpoints.status).toBe(200);
			expect(JSON.stringify(scopedCheckpoints.body)).not.toContain("log4j-core");
			expect(JSON.stringify(scopedCheckpoints.body)).not.toContain(compA2);
			const adminCheckpoints = await req(f.origin, "GET", "/api/llm/checkpoints", { cookie: f.adminCookie });
			expect(adminCheckpoints.status).toBe(200);
			expect(JSON.stringify(adminCheckpoints.body)).toContain("log4j-core");
			expect(matcherPrompts.length).toBeGreaterThan(0);
			for (const promptJson of matcherPrompts) {
				const parsed = JSON.parse(promptJson) as { systems: Array<{ techStack: string[]; topSbom: unknown[] }> };
				const systemsBlob = JSON.stringify(parsed.systems);
				expect(systemsBlob).not.toContain("secret-internal-stack");
				expect(systemsBlob).not.toContain("log4j-core");
				expect(parsed.systems[0]?.techStack).toEqual([]);
			}
			expect((await req(f.origin, "GET", `/api/campaigns/${ownCampId}/ledger`, { cookie: compCookie })).status).toBe(
				403,
			);
			const ownTomcatNotice = await req(f.origin, "POST", "/api/notices", {
				cookie: compCookie,
				headers: { "x-filename": "assigned-tomcat.docx", "content-type": "application/octet-stream" },
				rawBody: minimalDocx("apache-tomcat <9.0.85"),
			});
			expect(ownTomcatNotice.status).toBe(201);
			const ownTomcatCamp = await req(f.origin, "POST", "/api/campaigns", {
				cookie: compCookie,
				body: {
					noticeId: (ownTomcatNotice.body as { record: { id: string } }).record.id,
					title: "仅授权组件报告",
					riskType: "组件漏洞",
					scopeSummary: "仅测试授权组件",
					deadlineAt: Date.now() + 7 * 86_400_000,
				},
			});
			expect(ownTomcatCamp.status).toBe(201);
			const ownTomcatCampId = (ownTomcatCamp.body as { campaign: { id: string } }).campaign.id;
			expect(
				(await req(f.origin, "POST", `/api/campaigns/${ownTomcatCampId}/match`, { cookie: compCookie, body: {} }))
					.status,
			).toBe(200);
			const compReport = await req(f.origin, "POST", `/api/campaigns/${ownTomcatCampId}/report`, {
				cookie: compCookie,
				body: {},
			});
			expect(compReport.status).toBe(201);
			const componentReportId = (compReport.body as { id: string }).id;
			expect((await req(f.origin, "GET", `/api/reports/${componentReportId}`, { cookie: compCookie })).status).toBe(
				403,
			);
			const reportText = JSON.stringify(compReport.body);
			expect(reportText).toContain("apache-tomcat");
			for (const forbidden of [
				"secret-internal-stack",
				"secret-system-wide-remark",
				"10.0.1.1",
				"host-a",
				"log4j-core",
			]) {
				expect(reportText).not.toContain(forbidden);
			}

			// Admin creates a campaign matching BOTH compA1 & compA2 (via tomcat/log4j) -> User A-Comp reading matches MUST NOT see compA2!
			const adminCamp = await req(f.origin, "POST", "/api/campaigns", {
				cookie: f.adminCookie,
				body: {
					noticeId: log4jNoticeId,
					title: "管理员Log4j专项",
					riskType: "组件漏洞",
					scopeSummary: "Log4j排查",
					deadlineAt: Date.now() + 7 * 86_400_000,
				},
			});
			const adminCampId = (adminCamp.body as { campaign: { id: string } }).campaign.id;
			await req(f.origin, "POST", `/api/campaigns/${adminCampId}/match`, { cookie: f.adminCookie, body: {} });
			const compReadMatches = await req(f.origin, "GET", `/api/campaigns/${adminCampId}/matches`, {
				cookie: compCookie,
			});
			// Even if accessible, MUST NOT contain unassigned compA2!
			expect(JSON.stringify(compReadMatches.body)).not.toContain(compA2);
			expect(JSON.stringify(compReadMatches.body)).not.toContain("log4j-core");

			// [R2-S2] User B (sysB only, rules:write) calling POST /api/rules/sync-from-notices MUST NOT sync secret-log4j-internal.docx!
			// First delete rules synced by admin during upload so we test sync-from-notices cleanly
			const existingRules = (
				(await req(f.origin, "GET", "/api/rules", { cookie: f.adminCookie })).body as { rules: Array<{ id: string }> }
			).rules;
			for (const r of existingRules) {
				await req(f.origin, "DELETE", `/api/rules/${r.id}`, { cookie: f.adminCookie });
			}
			const syncB = await req(f.origin, "POST", "/api/rules/sync-from-notices", { cookie: cookieB, body: {} });
			expect(syncB.status).toBe(200);
			expect((syncB.body as { syncedNotices: number }).syncedNotices).toBe(0);
			const rulesAfterB = await req(f.origin, "GET", "/api/rules", { cookie: cookieB });
			expect(JSON.stringify(rulesAfterB.body)).not.toContain("secret-log4j-internal");
			expect(JSON.stringify(rulesAfterB.body)).not.toContain("comp-user-probe-log4j");

			// [R2-S3] Component-restricted User A-Comp MUST NOT mutate/delete system-wide Owners or Assets of sysA!
			expect(
				(
					await req(f.origin, "POST", `/api/inventory/systems/${sysA}/owners`, {
						cookie: compCookie,
						body: { name: "非法新增责任人", role: "backup", imChannel: "feishu", imUserId: "bad" },
					})
				).status,
			).toBe(403);
			expect(
				(
					await req(f.origin, "PATCH", `/api/inventory/owners/${ownerA}`, {
						cookie: compCookie,
						body: { name: "篡改A主责" },
					})
				).status,
			).toBe(403);
			expect((await req(f.origin, "DELETE", `/api/inventory/owners/${ownerA}`, { cookie: compCookie })).status).toBe(
				403,
			);
			expect(
				(
					await req(f.origin, "POST", `/api/inventory/systems/${sysA}/assets`, {
						cookie: compCookie,
						body: { hostname: "rogue-host", hostIp: "10.0.1.99" },
					})
				).status,
			).toBe(403);
			expect(
				(
					await req(f.origin, "PATCH", `/api/inventory/assets/${assetA}`, {
						cookie: compCookie,
						body: { hostname: "hijacked-host" },
					})
				).status,
			).toBe(403);
			expect((await req(f.origin, "DELETE", `/api/inventory/assets/${assetA}`, { cookie: compCookie })).status).toBe(
				403,
			);

			// [R2-S5] Component-restricted User A-Comp MUST NOT manage full-host agents / tokens on sysA!
			// A component grant also must not expose the host's identity or audit timeline.
			const componentAgents = await req(f.origin, "GET", "/api/agents", { cookie: compCookie });
			expect(componentAgents.status).toBe(200);
			expect(JSON.stringify(componentAgents.body)).not.toContain("wb-agent-a");
			expect((await req(f.origin, "GET", "/api/agents/wb-agent-a", { cookie: compCookie })).status).toBe(403);
			expect((await req(f.origin, "GET", "/api/agents/audits?agentId=wb-agent-a", { cookie: compCookie })).status).toBe(
				403,
			);
			expect(
				(await req(f.origin, "GET", "/api/agents/audits/export?agentId=wb-agent-a", { cookie: compCookie })).status,
			).toBe(403);
			expect(
				(
					await req(f.origin, "POST", "/api/agents/tokens", {
						cookie: compCookie,
						body: { label: "comp-token", defaultSystemId: sysA },
					})
				).status,
			).toBe(403);
			expect(
				(
					await req(f.origin, "POST", "/api/agents/enroll", {
						cookie: compCookie,
						body: {
							agentId: "comp-rogue-agent",
							hostname: "rogue",
							osType: "linux",
							osDistro: "Ubuntu",
							osArch: "amd64",
							agentVersion: "1.0.0",
							label: "rogue",
							systemId: sysA,
						},
					})
				).status,
			).toBe(403);
			expect(
				(
					await req(f.origin, "POST", "/api/agents/wb-agent-a/exit-approve", {
						cookie: compCookie,
						body: { reason: "尝试单组件用户批准整机退出" },
					})
				).status,
			).toBe(403);
			expect(
				(
					await req(f.origin, "POST", "/api/agents/wb-agent-a/offline-code", {
						cookie: compCookie,
						body: { reason: "尝试单组件用户签发离线码", challenge: "ABCDEF" },
					})
				).status,
			).toBe(403);

			// [R2-S4] Dispatch responses MUST NOT leak fill_token_hash; malformed Host -> 400; /\api/users -> 400; same-site GET -> 403
			const adminMatchId = (
				(await req(f.origin, "GET", `/api/campaigns/${adminCampId}/matches`, { cookie: f.adminCookie })).body as {
					matches: Array<{ id: string }>;
				}
			).matches[0]?.id;
			// Component-restricted user MUST NOT decide on a match that only matched unassigned compA2!
			expect(
				(
					await req(f.origin, "POST", `/api/campaigns/${adminCampId}/matches/${adminMatchId}/decision`, {
						cookie: compCookie,
						body: { decision: "confirmed_out" },
					})
				).status,
			).toBe(403);
			await req(f.origin, "POST", `/api/campaigns/${adminCampId}/matches/${adminMatchId}/decision`, {
				cookie: f.adminCookie,
				body: { decision: "confirmed_in" },
			});
			const disp = await req(f.origin, "POST", `/api/campaigns/${adminCampId}/dispatch`, {
				cookie: f.adminCookie,
				body: { systemId: sysA, ownerId: ownerA },
			});
			expect(disp.status).toBe(201);
			expect(JSON.stringify(disp.body)).not.toContain("fill_token_hash");
			const dispList = await req(f.origin, "GET", `/api/campaigns/${adminCampId}/dispatches`, {
				cookie: f.adminCookie,
			});
			expect(dispList.status).toBe(200);
			expect(JSON.stringify(dispList.body)).not.toContain("fill_token_hash");

			// Malformed Host header -> 400 (NOT 500)
			const badHost = await req(f.origin, "GET", "/api/auth/session", {
				headers: { host: "invalid host:99999" },
			});
			expect(badHost.status).toBe(400);
			// Backslash prefix -> 400
			const backslashPath = await req(f.origin, "GET", "/\\api/users", { cookie: f.adminCookie });
			expect(backslashPath.status).toBe(400);
			// sec-fetch-site: same-site on GET /api/* -> 403
			const sameSiteGet = await req(f.origin, "GET", "/api/inventory/systems", {
				cookie: f.adminCookie,
				headers: { "sec-fetch-site": "same-site" },
			});
			expect(sameSiteGet.status).toBe(403);

			// [R2-S6] X-Filename with path traversal & control chars is safely sanitized
			const dirtyNotice = await req(f.origin, "POST", "/api/notices", {
				cookie: f.adminCookie,
				headers: { "x-filename": "../../evil\tname.docx", "content-type": "application/octet-stream" },
				rawBody: minimalDocx("dirty filename test nginx <1.26.2"),
			});
			expect(dirtyNotice.status).toBe(201);
			const storedFilename = (dirtyNotice.body as { record: { source_filename: string } }).record.source_filename;
			expect(storedFilename).not.toContain("..");
			expect(storedFilename).not.toContain("\t");
			expect(storedFilename).not.toContain("/");
		},
	);

	it(
		"Pillar 4 (Black-Box Security Suite): enforces all 26 permission scopes, fill isolation, WS flood/origin/scoping, CSRF/SQLi/XSS/CSV/ZIP attacks",
		{ timeout: 30_000 },
		async () => {
			const f = await createFixture();

			// Seed 2 systems, 2 owners, 1 campaign with 2 dispatches (fill tokens A & B)
			const sysA = (
				(
					await req(f.origin, "POST", "/api/inventory/systems", {
						cookie: f.adminCookie,
						body: { code: "BB-A", name: "=CMD|' /C calc'!A0" },
					})
				).body as { id: string }
			).id;
			const sysB = (
				(
					await req(f.origin, "POST", "/api/inventory/systems", {
						cookie: f.adminCookie,
						body: { code: "BB-B", name: '\t=HYPERLINK("http://evil")' },
					})
				).body as { id: string }
			).id;
			const ownerA = (
				(
					await req(f.origin, "POST", `/api/inventory/systems/${sysA}/owners`, {
						cookie: f.adminCookie,
						body: { name: "+OwnerA", role: "primary", imChannel: "feishu", imUserId: "oa" },
					})
				).body as { id: string }
			).id;
			const ownerB = (
				(
					await req(f.origin, "POST", `/api/inventory/systems/${sysB}/owners`, {
						cookie: f.adminCookie,
						body: { name: "@OwnerB", role: "primary", imChannel: "feishu", imUserId: "ob" },
					})
				).body as { id: string }
			).id;

			await req(f.origin, "POST", `/api/inventory/systems/${sysA}/sbom`, {
				cookie: f.adminCookie,
				body: { bomFormat: "CycloneDX", components: [{ name: "apache-tomcat", version: "9.0.80" }] },
			});
			await req(f.origin, "POST", `/api/inventory/systems/${sysB}/sbom`, {
				cookie: f.adminCookie,
				body: { bomFormat: "CycloneDX", components: [{ name: "apache-tomcat", version: "9.0.80" }] },
			});

			const camp = await req(f.origin, "POST", "/api/campaigns", {
				cookie: f.adminCookie,
				body: {
					title: "黑盒测试专项",
					riskType: "组件漏洞",
					scopeSummary: "黑盒测试",
					deadlineAt: Date.now() + 7 * 86_400_000,
					checklistItems: [
						{
							title: "Tomcat 检查",
							category: "中间件",
							requirement: "核查版本",
							fillGuide: "上传截图或文本",
							requiredEvidence: "text",
						},
					],
				},
			});
			const campId = (camp.body as { campaign: { id: string } }).campaign.id;
			const itemId = (camp.body as { checklistItems: Array<{ id: string }> }).checklistItems[0]?.id ?? "";

			// Manually insert confirmed matches for both systems via match + decision (using notice or direct match)
			const nUp = await req(f.origin, "POST", "/api/notices", {
				cookie: f.adminCookie,
				headers: { "x-filename": "bb-tomcat.docx", "content-type": "application/octet-stream" },
				rawBody: minimalDocx("黑盒测试 apache-tomcat <9.0.85"),
			});
			const campWithNotice = await req(f.origin, "POST", "/api/campaigns", {
				cookie: f.adminCookie,
				body: {
					noticeId: (nUp.body as { record: { id: string } }).record.id,
					title: "黑盒派单专项",
					riskType: "组件漏洞",
					scopeSummary: "黑盒派单",
					deadlineAt: Date.now() + 7 * 86_400_000,
				},
			});
			const cid2 = (campWithNotice.body as { campaign: { id: string } }).campaign.id;
			const item2 = (campWithNotice.body as { checklistItems: Array<{ id: string }> }).checklistItems[0]?.id ?? "";
			const m2 = (
				(await req(f.origin, "POST", `/api/campaigns/${cid2}/match`, { cookie: f.adminCookie, body: {} })).body as {
					matches: Array<{ id: string; system_id: string }>;
				}
			).matches;
			for (const m of m2) {
				await req(f.origin, "POST", `/api/campaigns/${cid2}/matches/${m.id}/decision`, {
					cookie: f.adminCookie,
					body: { decision: "confirmed_in" },
				});
			}
			const dispA = (
				(
					await req(f.origin, "POST", `/api/campaigns/${cid2}/dispatch`, {
						cookie: f.adminCookie,
						body: { systemId: sysA, ownerId: ownerA },
					})
				).body as { fillToken: string }
			).fillToken;
			const dispB = (
				(
					await req(f.origin, "POST", `/api/campaigns/${cid2}/dispatch`, {
						cookie: f.adminCookie,
						body: { systemId: sysB, ownerId: ownerB },
					})
				).body as { fillToken: string }
			).fillToken;

			// 1. Public Fill Black-Box Attacks
			// 1a. Magic-byte spoofing
			expect(
				(
					await req(f.origin, "POST", `/api/fill/${dispA}/evidence`, {
						headers: { "content-type": "image/png" },
						rawBody: Buffer.from("<script>alert(1)</script>"),
					})
				).status,
			).toBe(400);
			expect(
				(
					await req(f.origin, "POST", `/api/fill/${dispA}/evidence`, {
						headers: { "content-type": "application/pdf" },
						rawBody: Buffer.from("89504e470d0a1a0a", "hex"),
					})
				).status,
			).toBe(400);
			expect(
				(
					await req(f.origin, "POST", `/api/fill/${dispA}/evidence`, {
						headers: { "content-type": "text/plain" },
						rawBody: Buffer.from([0x41, 0x00, 0x42]),
					})
				).status,
			).toBe(400);
			// 1b. Oversized (>8 MiB) upload -> 413 (declared content-length pre-check)
			expect(
				(
					await req(f.origin, "POST", `/api/fill/${dispA}/evidence`, {
						headers: { "content-type": "text/plain", "content-length": String(8 * 1024 * 1024 + 10) },
					})
				).status,
			).toBe(413);

			// 1c. Cross-dispatch evidence theft (Token B trying to read/attach Token A's evidence)
			const evA = (
				(
					await req(f.origin, "POST", `/api/fill/${dispA}/evidence`, {
						headers: { "content-type": "text/plain" },
						rawBody: Buffer.from("evidence-A-secret"),
					})
				).body as { id: string }
			).id;
			expect((await req(f.origin, "GET", `/api/fill/${dispB}/evidence/${evA}`)).status).toBe(404);
			expect(
				(
					await req(f.origin, "POST", `/api/fill/${dispB}`, {
						body: { answers: [{ checklistItemId: item2, verdict: "hit", evidenceText: "x", evidenceFiles: [evA] }] },
					})
				).status,
			).toBe(404);

			// 1d. Fill replay attack -> 409
			expect(
				(
					await req(f.origin, "POST", `/api/fill/${dispA}`, {
						body: { answers: [{ checklistItemId: item2, verdict: "hit", evidenceText: "hit", evidenceFiles: [evA] }] },
					})
				).status,
			).toBe(201);
			expect(
				(
					await req(f.origin, "POST", `/api/fill/${dispA}`, {
						body: {
							answers: [{ checklistItemId: item2, verdict: "clear", evidenceText: "replay", evidenceFiles: [] }],
						},
					})
				).status,
			).toBe(409);

			// 2. All 26 granular UserPermissions vertical escalation matrix
			const permUserRes = await req(f.origin, "POST", "/api/users", {
				cookie: f.adminCookie,
				body: {
					username: "matrix_user",
					displayName: "权限矩阵测试用户",
					password: "MatrixUserPass!2026",
					role: "user",
					permissions: [],
					assignedSystemIds: [sysA],
				},
			});
			const permUserId = (permUserRes.body as { user: { id: string } }).user.id;
			const matrixCookie = cookiePair(
				(
					await req(f.origin, "POST", "/api/auth/login", {
						body: { username: "matrix_user", password: "MatrixUserPass!2026" },
					})
				).headers,
			);

			// Create triage result + remediation task + report + rule + agent for matrix checks
			const tri = await req(f.origin, "POST", `/api/campaigns/${cid2}/triage`, { cookie: f.adminCookie, body: {} });
			const resId = (tri.body as { results: Array<{ id: string }> }).results[0]?.id ?? "";
			await req(f.origin, "POST", `/api/results/${resId}/finalize`, {
				cookie: f.adminCookie,
				body: { verdict: "hit" },
			});
			const taskId =
				(
					(await req(f.origin, "GET", `/api/remediation?campaignId=${cid2}`, { cookie: f.adminCookie })).body as {
						tasks: Array<{ id: string }>;
					}
				).tasks[0]?.id ?? "";
			const repId = (
				(await req(f.origin, "POST", `/api/campaigns/${cid2}/report`, { cookie: f.adminCookie, body: {} })).body as {
					id: string;
				}
			).id;
			const ruleId = (
				(
					await req(f.origin, "POST", "/api/rules", {
						cookie: f.adminCookie,
						body: { category: "c", title: "matrix-rule", description: "d", probeKey: null, tags: [] },
					})
				).body as { id: string }
			).id;
			const matrixAgentEnroll = await req(f.origin, "POST", "/api/agents/enroll", {
				cookie: f.adminCookie,
				body: {
					agentId: "matrix-agent",
					hostname: "m-host",
					osType: "linux",
					osDistro: "Ubuntu",
					osArch: "amd64",
					agentVersion: "1.0.0",
					label: "m",
					systemId: sysA,
				},
			});
			expect(matrixAgentEnroll.status).toBe(201);
			const matrixAgentToken = (matrixAgentEnroll.body as { token: string }).token;
			const matrixDeviceSecret = Buffer.from(
				(matrixAgentEnroll.body as { deviceSecret: string }).deviceSecret,
				"base64",
			);
			const matrixGuardSecret = Buffer.from((matrixAgentEnroll.body as { guardSecret: string }).guardSecret, "base64");

			// With ZERO permissions, EVERY SINGLE ONE of the 26 permission-gated endpoints MUST return 403!
			const matrixChecks: Array<[UserPermission, string, string, unknown?]> = [
				["dashboard:view", "GET", "/api/dashboard/summary"],
				[
					"campaigns:manage",
					"POST",
					"/api/campaigns",
					{
						title: "x",
						riskType: "x",
						scopeSummary: "x",
						deadlineAt: Date.now() + 99_999,
						checklistItems: [{ title: "a", category: "c", requirement: "r", fillGuide: "g", requiredEvidence: "text" }],
					},
				],
				["inventory:read", "GET", "/api/inventory/issues"],
				["inventory:write", "POST", "/api/inventory/systems", { code: "X", name: "X" }],
				["inventory:delete", "DELETE", `/api/inventory/systems/${sysA}`],
				["triage:manage", "POST", `/api/campaigns/${cid2}/triage`, {}],
				["remediation:read", "GET", `/api/remediation/${taskId}`],
				["remediation:submit", "POST", `/api/remediation/${taskId}/submit`, { ownerId: ownerA, note: "n" }],
				["remediation:dispute", "POST", `/api/remediation/${taskId}/dispute`, { ownerId: ownerA, reason: "r" }],
				["remediation:escalate", "POST", `/api/remediation/${taskId}/escalate`, { reason: "r" }],
				["remediation:retest", "POST", `/api/remediation/${taskId}/retest`, {}],
				["remediation:finalize", "POST", `/api/remediation/${taskId}/finalize`, { verdict: "reopen", reason: "r" }],
				["remediation:resolve", "POST", `/api/remediation/${taskId}/resolve`, { verdict: "open", reason: "r" }],
				["remediation:scan", "POST", "/api/remediation/scan", {}],
				["remediation:manage", "GET", "/api/remediation"],
				["rules:read", "GET", "/api/rules"],
				[
					"rules:write",
					"POST",
					"/api/rules",
					{ category: "c", title: "t", description: "d", probeKey: null, tags: [] },
				],
				["rules:delete", "DELETE", `/api/rules/${ruleId}`],
				["reports:read", "GET", "/api/reports"],
				["reports:write", "POST", `/api/campaigns/${cid2}/report`, {}],
				["agents:read", "GET", "/api/agents/matrix-agent"],
				["agents:manage", "POST", "/api/agents/tokens", { label: "t", defaultSystemId: sysA }],
				["exit_audit:read", "GET", "/api/agents/audits"],
				["exit_audit:approve", "POST", "/api/agents/matrix-agent/exit-approve", { reason: "r" }],
				["settings:models", "GET", "/api/models"],
				["settings:im", "GET", "/api/settings/im"],
			];
			expect(new Set(matrixChecks.map(([p]) => p)).size).toBe(allPermissions.length);
			for (const [perm, method, path, body] of matrixChecks) {
				const r = await req(f.origin, method, path, { cookie: matrixCookie, ...(body !== undefined ? { body } : {}) });
				expect(r.status, `zero-perm user MUST get 403 for ${perm} (${method} ${path})`).toBe(403);
			}

			// 3. WebSocket Black-Box Attacks (Origin hijacking + Flood > 16 -> 429)
			const wsCrossOrigin = await openWs(f.origin, "/ws/console", {
				cookie: f.adminCookie,
				origin: "https://evil.attacker.local",
			});
			expect(wsCrossOrigin.ok).toBe(false);
			expect(wsCrossOrigin.status).toBe(403);

			// Grant dashboard:view to matrix_user and open 16 WS sockets -> 17th MUST be rejected with 429!
			await req(f.origin, "PATCH", `/api/users/${permUserId}`, {
				cookie: f.adminCookie,
				body: { permissions: ["dashboard:view"] },
			});
			const opened: WebSocket[] = [];
			try {
				for (let i = 0; i < 16; i++) {
					const conn = await openWs(f.origin, "/ws/console", { cookie: matrixCookie });
					expect(conn.ok).toBe(true);
					if (conn.ws) opened.push(conn.ws);
				}
				const overflow = await openWs(f.origin, "/ws/console", { cookie: matrixCookie });
				expect(overflow.ok).toBe(false);
				expect(overflow.status).toBe(429);
			} finally {
				for (const ws of opened) ws.terminate();
			}

			// 3b. WebSocket /ws/console real-time broadcast isolation:
			// Legacy Agent-owned claims must not impersonate Guard or broadcast a critical alert.
			// A separately signed Guard v2 event must alert only the administrator.
			await req(f.origin, "POST", "/api/users", {
				cookie: f.adminCookie,
				body: {
					username: "ws_user_b",
					displayName: "WS跨系统测试B",
					password: "WsUserBPass!2026",
					role: "user",
					permissions: ["dashboard:view", "agents:read", "exit_audit:read"],
					assignedSystemIds: [sysB],
				},
			});
			const wsCookieB = cookiePair(
				(
					await req(f.origin, "POST", "/api/auth/login", {
						body: { username: "ws_user_b", password: "WsUserBPass!2026" },
					})
				).headers,
			);
			const adminWs = await openWs(f.origin, "/ws/console", { cookie: f.adminCookie });
			const dashOnlyWs = await openWs(f.origin, "/ws/console", { cookie: matrixCookie });
			const userBWs = await openWs(f.origin, "/ws/console", { cookie: wsCookieB });
			expect(adminWs.ok && dashOnlyWs.ok && userBWs.ok).toBe(true);
			const adminMsgs: string[] = [];
			const dashMsgs: string[] = [];
			const userBMsgs: string[] = [];
			adminWs.ws?.on("message", (d) => adminMsgs.push(d.toString("utf8")));
			dashOnlyWs.ws?.on("message", (d) => dashMsgs.push(d.toString("utf8")));
			userBWs.ws?.on("message", (d) => userBMsgs.push(d.toString("utf8")));
			try {
				const occurredAt = Date.now();
				const eventId = `evt-${randomUUID()}`;
				const detail = { killerProcess: "evil-killer.exe", reason: "WS broadcast scoping test" };
				const signedPayload = JSON.stringify({
					seq: 1,
					prev: "",
					agentId: "matrix-agent",
					eventId,
					eventType: "guard_detected_kill",
					occurredAt,
					detail,
				});
				const signature = createHmac("sha256", matrixDeviceSecret)
					.update("SENTINEL-AUDIT-v1\n")
					.update(signedPayload)
					.digest("hex");
				const abExit = await req(f.origin, "POST", "/api/agents/v1/abnormal-exit", {
					headers: { authorization: `Bearer ${matrixAgentToken}` },
					body: {
						agentId: "matrix-agent",
						eventId,
						eventType: "guard_detected_kill",
						occurredAt,
						detail,
						walSequence: 1,
						walPrevious: "",
						signature,
					},
				});
				expect(abExit.status).toBe(202);
				await new Promise((r) => setTimeout(r, 120));
				expect(adminMsgs).toHaveLength(0);
				expect(dashMsgs).toHaveLength(0);
				expect(userBMsgs).toHaveLength(0);
				const guardEventId = `guard-${randomUUID()}`;
				const guardDetail = { ...detail, source: "guard" };
				const guardOccurredAt = Date.now();
				const guardPayload = JSON.stringify({
					seq: 1,
					prev: "",
					agentId: "matrix-agent",
					eventId: guardEventId,
					eventType: "guard_detected_kill",
					occurredAt: guardOccurredAt,
					detail: guardDetail,
				});
				const guardSignature = createHmac("sha256", matrixGuardSecret)
					.update("SENTINEL-AUDIT-v1\n")
					.update(guardPayload)
					.digest("hex");
				const guardBearer = createHmac("sha256", matrixGuardSecret).update("GUARD_HTTP_BEARER_V2").digest("hex");
				const independentGuardExit = await req(f.origin, "POST", "/api/agents/v1/abnormal-exit", {
					headers: { authorization: `Bearer ${guardBearer}` },
					body: {
						agentId: "matrix-agent",
						eventId: guardEventId,
						eventType: "guard_detected_kill",
						occurredAt: guardOccurredAt,
						detail: guardDetail,
						walSequence: 1,
						walPrevious: "",
						signature: guardSignature,
						guardKeyVersion: 2,
					},
				});
				expect(independentGuardExit.status).toBe(202);
				await new Promise((r) => setTimeout(r, 120));
				expect(adminMsgs.some((m) => m.includes("matrix-agent"))).toBe(true);
				expect(dashMsgs.length).toBe(0);
				expect(userBMsgs.length).toBe(0);
				matrixGuardSecret.fill(0);
			} finally {
				adminWs.ws?.terminate();
				dashOnlyWs.ws?.terminate();
				userBWs.ws?.terminate();
			}

			// 4. Injection, CSRF, Traversal, Method Tampering, XSS, Excel Formula & Zip Slip Black-Box Tests
			// 4a. CSRF (Origin: null, cross-site)
			expect(
				(await req(f.origin, "POST", "/api/rules", { cookie: f.adminCookie, headers: { origin: "null" }, body: {} }))
					.status,
			).toBe(403);
			expect(
				(
					await req(f.origin, "POST", "/api/rules", {
						cookie: f.adminCookie,
						headers: { "sec-fetch-site": "cross-site" },
						body: {},
					})
				).status,
			).toBe(403);
			// 4b. Double-encoded traversal & null-byte
			expect((await req(f.origin, "GET", "/%252e%252e/package.json", { cookie: f.adminCookie })).status).toBe(404);
			expect((await req(f.origin, "GET", "/index.html%00.png", { cookie: f.adminCookie })).status).toBe(404);
			// 4c. HTTP Method tampering (TRACE / OPTIONS / HEAD on /api/users)
			expect((await req(f.origin, "TRACE", "/api/users", { cookie: f.adminCookie })).status).toBe(404);
			expect((await req(f.origin, "OPTIONS", "/api/users", { cookie: f.adminCookie })).status).toBe(404);
			expect((await req(f.origin, "HEAD", "/api/users", { cookie: f.adminCookie })).status).toBe(404);
			// 4d. Strict schema prototype-pollution / mass-assignment -> 400
			expect(
				(
					await req(f.origin, "POST", "/api/inventory/systems", {
						cookie: f.adminCookie,
						rawBody: Buffer.from('{"code":"PP","name":"PP","__proto__":{"role":"admin"},"extra":true}'),
						headers: { "content-type": "application/json" },
					})
				).status,
			).toBe(400);
			// 4e. SQLi in query params -> 400
			expect(
				(
					await req(f.origin, "GET", `/api/inventory/issues?campaignId=${encodeURIComponent("' OR 1=1--")}`, {
						cookie: f.adminCookie,
					})
				).status,
			).toBe(400);
			expect((await req(f.origin, "GET", "/api/inventory/systems?limit=-5", { cookie: f.adminCookie })).status).toBe(
				400,
			);
			// 4f. Stored XSS in report markdown -> escaped in html_content
			const xssPatch = await req(f.origin, "PATCH", `/api/reports/${repId}`, {
				cookie: f.adminCookie,
				body: {
					title: "XSS安全校验",
					markdown_content:
						'# 报告\n\n<script>alert(1)</script><img src=x onerror="alert(2)">\n| 列 |\n| --- |\n| =CMD() |',
				},
			});
			expect(xssPatch.status).toBe(200);
			const html = (xssPatch.body as { html_content: string }).html_content;
			expect(html).not.toContain("<script>");
			expect(html).not.toContain("<img ");
			expect(html).toContain("&lt;script&gt;");
			// 4g. Excel formula neutralization across inventory export, ledger export & report xlsx
			const excelBuffers: Array<[string, Buffer]> = [];
			for (const path of [`/api/inventory/export?campaignId=${cid2}`, `/api/campaigns/${cid2}/ledger`]) {
				const exp = await req(f.origin, "GET", path, { cookie: f.adminCookie });
				expect(exp.status).toBe(200);
				excelBuffers.push([path, exp.raw]);
			}
			const reportXlsx = await req(f.origin, "POST", `/api/reports/${repId}/export`, {
				cookie: f.adminCookie,
				body: { format: "xlsx" },
			});
			expect(reportXlsx.status).toBe(200);
			excelBuffers.push([`POST /api/reports/${repId}/export (xlsx)`, reportXlsx.raw]);
			for (const [label, buf] of excelBuffers) {
				const wb = new ExcelJS.Workbook();
				await wb.xlsx.load(buf as unknown as Parameters<ExcelJS.Xlsx["load"]>[0]);
				for (const ws of wb.worksheets) {
					ws.eachRow((row) => {
						row.eachCell((cell) => {
							if (typeof cell.value === "string") {
								expect(/^\s*[=+\-@]/.test(cell.value), `Unneutralized formula in ${label}: ${cell.value}`).toBe(false);
							}
						});
					});
				}
			}
			// 4h. Zip-slip / invalid zip to /api/rules/import-bundle -> 400 (not 500)
			const evilZip = buildZip([{ name: "../../pwned.json", data: Buffer.from('{"rules":[]}') }]);
			const zipRes = await req(f.origin, "POST", "/api/rules/import-bundle", {
				cookie: f.adminCookie,
				headers: { "content-type": "application/zip" },
				rawBody: evilZip,
			});
			expect(zipRes.status).toBe(400);
			// 4i. Brute-force invalid fill token rate limiting (>20 attempts -> 429)
			let hit429 = false;
			for (let i = 0; i < 25; i++) {
				const bogus = `${"Z".repeat(40)}${String(i).padStart(3, "0")}`;
				const r = await req(f.origin, "GET", `/api/fill/${bogus}`);
				if (r.status === 429) {
					hit429 = true;
					break;
				}
			}
			expect(hit429).toBe(true);
			// Touch itemId & campId so linter sees them used cleanly
			expect(campId && itemId).toBeTruthy();
		},
	);
});
