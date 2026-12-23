import { mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import ExcelJS from "exceljs";
import { afterEach, describe, expect, it } from "vitest";
import type { z } from "zod";
import { parseServerConfig } from "../src/config.js";
import { openDatabase } from "../src/db.js";
import type { CompletionOptions, StructuredLlm } from "../src/llm/llm-client.js";
import type { ModelRole } from "../src/llm/model-library.js";
import { createManagerServer, type ManagerInstance } from "../src/server.js";

const repoRoot = resolve(fileURLToPath(new URL("../../../", import.meta.url)));
const noticeDocx = readFileSync(fileURLToPath(new URL("./fixtures/step4-notice.docx", import.meta.url)));
const cycloneDx = JSON.parse(
	readFileSync(fileURLToPath(new URL("./fixtures/step4-sbom-cdx.json", import.meta.url)), "utf8"),
) as unknown;
const extracted = {
	title: "Tomcat production inspection",
	riskTypes: ["component risk"],
	scopeDescription: "Production Java systems",
	affectedProducts: [{ name: "tomcat", ecosystem: "maven", versionConstraint: "<9.0.85", keywords: ["Apache Tomcat"] }],
	deadlineAt: "2027-03-15T18:00:00+08:00",
	checklistItems: [
		{
			title: "Tomcat version inspection",
			category: "middleware",
			requirement: "Read deployed Tomcat version",
			fillGuide: "Attach redacted version output",
			suggestedProbeKey: "service_version",
			requiredEvidence: "command_output",
		},
	],
};

class MockInspectionLlm implements StructuredLlm {
	readonly roles: ModelRole[] = [];
	async complete<T>(
		role: ModelRole,
		schema: z.ZodType<T>,
		_system: string,
		user: string,
		_options?: CompletionOptions,
	): Promise<T> {
		this.roles.push(role);
		if (role === "extractor") return schema.parse(extracted);
		if (role === "matcher") {
			const request = JSON.parse(user) as { systems: Array<{ id: string }> };
			return schema.parse({
				matches: request.systems.map((system) => ({
					systemId: system.id,
					confidence: 0.62,
					reason: "AI semantic candidate requiring human confirmation",
				})),
			});
		}
		if (role === "triage")
			return schema.parse({ flag: "verified", reason: "Mock model suggests no contradiction", confidence: 0.9 });
		return schema.parse({ summary: "Private mock model draft", limitations: "Human review is required" });
	}
}

interface Reply {
	status: number;
	bytes: Buffer;
	value: unknown;
	headers: Headers;
}
interface Fixture {
	dir: string;
	db: DatabaseSync;
	server: ManagerInstance;
	origin: string;
	llm: MockInspectionLlm;
}
const fixtures: Fixture[] = [];

async function fixture(): Promise<Fixture> {
	const dir = mkdtempSync(join(repoRoot, ".step4-business-"));
	const config = parseServerConfig(["--no-gate", "--no-tls"], { SENTINEL_DATA_DIR: dir, SENTINEL_HOST: "127.0.0.1" });
	config.port = 0;
	const db = openDatabase(join(dir, "sentinel.db"));
	const llm = new MockInspectionLlm();
	const server = createManagerServer(config, { database: db, llm });
	try {
		const address = await server.listen();
		const result = { dir, db, server, origin: `http://127.0.0.1:${address.port}`, llm };
		fixtures.push(result);
		return result;
	} catch (error) {
		await server.close();
		db.close();
		throw error;
	}
}
async function request(
	f: Fixture,
	path: string,
	method = "GET",
	body?: unknown,
	cookie?: string,
	extra: Record<string, string> = {},
): Promise<Reply> {
	const headers = new Headers(extra);
	if (cookie) headers.set("Cookie", cookie);
	let payload: string | Buffer | undefined;
	if (body !== undefined) {
		if (Buffer.isBuffer(body)) payload = body;
		else {
			payload = JSON.stringify(body);
			headers.set("Content-Type", "application/json");
		}
	}
	const response = await fetch(`${f.origin}${path}`, { method, headers, ...(payload ? { body: payload } : {}) });
	const bytes = Buffer.from(await response.arrayBuffer());
	const value: unknown = response.headers.get("content-type")?.includes("application/json")
		? (JSON.parse(bytes.toString("utf8")) as unknown)
		: bytes;
	return { status: response.status, bytes, value, headers: response.headers };
}
function object(value: unknown): Record<string, unknown> {
	if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Expected JSON object");
	return value as Record<string, unknown>;
}
function array(value: unknown): Array<Record<string, unknown>> {
	if (!Array.isArray(value) || value.some((item) => !item || typeof item !== "object" || Array.isArray(item)))
		throw new Error("Expected object array");
	return value as Array<Record<string, unknown>>;
}
function identifier(value: unknown): string {
	if (typeof value !== "string" || !value) throw new Error("Expected nonempty identifier");
	return value;
}
async function admin(f: Fixture): Promise<string> {
	const response = await request(f, "/api/auth/setup", "POST", {
		username: "admin",
		password: "correct horse battery staple",
	});
	expect(response.status).toBe(201);
	const cookie = response.headers.get("set-cookie")?.split(";")[0];
	if (!cookie) throw new Error("Missing administrator cookie");
	return cookie;
}
afterEach(async () => {
	for (const item of fixtures.splice(0)) {
		await item.server.close();
		item.db.close();
		const target = realpathSync(item.dir);
		if (!target.startsWith(`${realpathSync(repoRoot)}${sep}`))
			throw new Error("Refusing to delete an external fixture");
		rmSync(target, { recursive: true, force: true });
	}
});

describe("real HTTP five-stage business workflow", () => {
	it("runs notice → assets/SBOM → confirmation → two scoped fill tokens → triage → four-sheet ledger and archived report", async () => {
		const f = await fixture();
		const cookie = await admin(f);
		const systemAResponse = await request(
			f,
			"/api/inventory/systems",
			"POST",
			{ code: "APP-A", name: "Payment Portal", department: "Finance", techStack: ["Java"] },
			cookie,
		);
		const systemBResponse = await request(
			f,
			"/api/inventory/systems",
			"POST",
			{ code: "APP-B", name: "HR Portal", department: "HR", techStack: ["Java"] },
			cookie,
		);
		expect([systemAResponse.status, systemBResponse.status]).toEqual([201, 201]);
		const systemA = identifier(object(systemAResponse.value).id);
		const systemB = identifier(object(systemBResponse.value).id);
		for (const [systemId, owner] of [
			[systemA, "alice"],
			[systemB, "bob"],
		] as const) {
			const created = await request(
				f,
				`/api/inventory/systems/${systemId}/owners`,
				"POST",
				{ name: owner, imChannel: "feishu", imUserId: owner },
				cookie,
			);
			expect(created.status).toBe(201);
		}
		expect((await request(f, `/api/inventory/systems/${systemA}/sbom`, "POST", cycloneDx, cookie)).status).toBe(201);
		expect(
			(
				await request(
					f,
					"/api/rules",
					"POST",
					{
						id: "tomcat-rule",
						category: "middleware",
						title: "Tomcat version inspection",
						description: "Read deployed Tomcat version",
						probeKey: "service_version",
						tags: ["tomcat"],
					},
					cookie,
				)
			).status,
		).toBe(201);

		const notice = await request(f, "/api/notices", "POST", noticeDocx, cookie, {
			"x-filename": "inspection.docx",
			"content-type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
		});
		expect(notice.status).toBe(201);
		const noticeId = identifier(object(object(notice.value).record).id);
		expect(object(object(notice.value).extracted).title).toBe("Tomcat production inspection");
		const duplicate = await request(f, "/api/notices", "POST", noticeDocx, cookie, {
			"x-filename": "inspection.docx",
			"content-type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
		});
		expect(object(object(duplicate.value).record).id).toBe(noticeId);
		expect(f.llm.roles.filter((role) => role === "extractor")).toHaveLength(1);

		const deadlineAt = Date.now() + 2 * 24 * 60 * 60 * 1000;
		const created = await request(
			f,
			"/api/campaigns",
			"POST",
			{
				noticeId,
				title: "Tomcat special inspection",
				riskType: "component",
				scopeSummary: "Production Java applications",
				deadlineAt,
			},
			cookie,
		);
		expect(created.status).toBe(201);
		const campaignId = identifier(object(object(created.value).campaign).id);
		const checklistId = identifier(array(object(created.value).checklistItems)[0]?.id);
		expect(array(object(created.value).checklistItems)[0]?.mapped_rule_id).toBe("tomcat-rule");
		const matched = await request(f, `/api/campaigns/${campaignId}/match`, "POST", undefined, cookie);
		expect(matched.status).toBe(200);
		const matches = array(object(matched.value).matches);
		expect(matches).toHaveLength(2);
		expect(matches.find((row) => row.system_id === systemA)).toMatchObject({ match_mode: "deterministic_sbom" });
		expect(matches.find((row) => row.system_id === systemB)).toMatchObject({
			match_mode: "ai_semantic",
			confidence: 0.62,
		});
		for (const row of matches) {
			const confirmed = await request(
				f,
				`/api/campaigns/${campaignId}/matches/${identifier(row.id)}/decision`,
				"POST",
				{ decision: "confirmed_in" },
				cookie,
			);
			expect(confirmed.status).toBe(200);
		}

		const dispatchAResponse = await request(
			f,
			`/api/campaigns/${campaignId}/dispatch`,
			"POST",
			{ systemId: systemA },
			cookie,
		);
		const dispatchBResponse = await request(
			f,
			`/api/campaigns/${campaignId}/dispatch`,
			"POST",
			{ systemId: systemB },
			cookie,
		);
		expect([dispatchAResponse.status, dispatchBResponse.status]).toEqual([201, 201]);
		const dispatchA = object(dispatchAResponse.value);
		const dispatchB = object(dispatchBResponse.value);
		const tokenA = identifier(dispatchA.fillToken);
		const tokenB = identifier(dispatchB.fillToken);
		expect(tokenA).not.toBe(tokenB);
		expect(dispatchA.queued).toBe(true); // no private IM gateway configured: queue, do not block
		expect((await request(f, `/api/fill/${tokenA}`)).status).toBe(200);
		expect(object(object((await request(f, `/api/fill/${tokenB}`)).value).system).id).toBe(systemB);
		expect(object(object((await request(f, `/api/fill/${tokenA}`)).value).system).id).toBe(systemA);
		expect((await request(f, "/api/campaigns", "GET")).status).toBe(401);

		const evidence = await request(
			f,
			`/api/fill/${tokenA}/evidence`,
			"POST",
			Buffer.from("redacted tomcat version output"),
			undefined,
			{ "content-type": "text/plain" },
		);
		expect(evidence.status).toBe(201);
		const evidenceId = identifier(object(evidence.value).id);
		expect((await request(f, `/api/fill/${tokenA}/evidence/${evidenceId}`)).status).toBe(200);
		expect((await request(f, `/api/fill/${tokenB}/evidence/${evidenceId}`)).status).toBe(404);
		const answer = {
			answers: [
				{
					checklistItemId: checklistId,
					verdict: "clear",
					evidenceText: "Owner states no affected Tomcat version",
					evidenceFiles: [evidenceId],
				},
			],
		};
		expect((await request(f, `/api/fill/${tokenA}`, "POST", { ...answer, systemId: systemB })).status).toBe(400);
		expect((await request(f, `/api/fill/${tokenA}`, "POST", answer)).status).toBe(201);
		expect((await request(f, `/api/fill/${tokenA}`, "POST", answer)).status).toBe(409);
		const firstDispatchId = identifier(object(dispatchA.dispatch).id);
		expect((await request(f, `/api/dispatches/${firstDispatchId}/evidence/${evidenceId}`)).status).toBe(401);
		f.db.prepare("UPDATE campaign_dispatches SET deadline_at=? WHERE id=?").run(Date.now() - 1, firstDispatchId);
		expect((await request(f, `/api/fill/${tokenA}/evidence/${evidenceId}`)).status).toBe(410);
		const archivedEvidence = await request(
			f,
			`/api/dispatches/${firstDispatchId}/evidence/${evidenceId}`,
			"GET",
			undefined,
			cookie,
		);
		expect(archivedEvidence.status).toBe(200);
		expect(archivedEvidence.bytes.toString("utf8")).toBe("redacted tomcat version output");
		expect(object(object((await request(f, `/api/fill/${tokenB}`)).value).dispatch).fillStatus).toBe("pending");
		const secondDispatch = object(dispatchB.dispatch);
		f.db
			.prepare("UPDATE campaign_dispatches SET deadline_at=? WHERE id=?")
			.run(Date.now() - 1, identifier(secondDispatch.id));
		expect((await request(f, `/api/fill/${tokenB}`)).status).toBe(410);

		const triaged = await request(f, `/api/campaigns/${campaignId}/triage`, "POST", undefined, cookie);
		expect(triaged.status).toBe(200);
		const merged = array(object(triaged.value).results);
		expect(merged).toHaveLength(1);
		expect(merged[0]).toMatchObject({ source_type: "merged", ai_triage_flag: "suspected_fn" });
		expect(f.llm.roles).toContain("triage");
		const final = await request(
			f,
			`/api/results/${identifier(merged[0]?.id)}/finalize`,
			"POST",
			{ verdict: "hit" },
			cookie,
		);
		expect(final.status).toBe(200);
		expect(object(final.value).human_verdict).toBe("hit");

		const ledger = await request(f, `/api/campaigns/${campaignId}/ledger`, "GET", undefined, cookie);
		expect(ledger.status).toBe(200);
		const workbook = new ExcelJS.Workbook();
		await workbook.xlsx.load(ledger.bytes);
		expect(workbook.worksheets.map((sheet) => sheet.name)).toEqual([
			"概览统计",
			"系统及整改明细",
			"误报漏报复核",
			"终端异常退出审计",
		]);
		expect(workbook.getWorksheet("误报漏报复核")?.getCell("C2").value).toBe("suspected_fn");
		const report = await request(f, `/api/campaigns/${campaignId}/report`, "POST", undefined, cookie);
		expect(report.status).toBe(201);
		expect(object(report.value)).toMatchObject({ campaign_id: campaignId });
		expect(object(report.value).markdown_content).toContain("Private mock model draft");
		expect(object(report.value).html_content).toContain("<article");
		expect(f.llm.roles).toContain("reporter");
		const reportId = identifier(object(report.value).id);
		const revised = await request(
			f,
			`/api/reports/${reportId}`,
			"PATCH",
			{
				title: "Human-reviewed draft",
				markdown_content: "# Review\n<script>alert('x')</script>",
			},
			cookie,
		);
		expect(revised.status).toBe(200);
		expect(object(revised.value).title).toBe("Human-reviewed draft");
		expect(object(revised.value).html_content).toContain("&lt;script&gt;");
		expect(object(revised.value).html_content).not.toContain("<script>");
		const unauthenticated = await request(f, `/api/reports/${reportId}`, "PATCH", { title: "forged" });
		expect(unauthenticated.status).toBe(401);
	}, 20_000);
});
