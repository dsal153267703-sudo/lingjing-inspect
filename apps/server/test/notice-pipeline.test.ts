import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { z } from "zod";
import { createNotice, extractNotice } from "../src/agents/notice-extractor.js";
import { parseNoticeDocument } from "../src/agents/notice-parser.js";
import { openZip, readZip } from "../src/agents/zip-utils.js";
import { openDatabase } from "../src/db.js";
import { createInspectionStore } from "../src/inspection-store.js";
import type { CompletionOptions, StructuredLlm } from "../src/llm/llm-client.js";
import type { ModelRole } from "../src/llm/model-library.js";

const asset = (name: string): Buffer => readFileSync(fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url)));
const directories: string[] = [];
afterEach(() => {
	for (const path of directories.splice(0)) rmSync(path, { recursive: true, force: true });
});
function dataDir(): string {
	const path = mkdtempSync(join(resolve("apps/server/test"), ".notice-test-"));
	directories.push(path);
	return path;
}

const extraction = {
	title: "Tomcat security inspection",
	riskTypes: ["component vulnerability"],
	scopeDescription: "Production Java systems",
	affectedProducts: [{ name: "Apache Tomcat", versionConstraint: "<9.0.85" }],
	deadlineAt: "2027-03-15T18:00:00+08:00",
	checklistItems: [
		{
			title: "Tomcat version inspection",
			category: "Middleware/Tomcat",
			requirement: "Read deployed Tomcat version and AJP exposure",
			fillGuide: "Attach redacted version output",
			requiredEvidence: "command_output",
		},
	],
};

class FixtureLlm implements StructuredLlm {
	readonly calls: Array<{ role: ModelRole; systemPrompt: string; userPrompt: string }> = [];
	async complete<T>(
		role: ModelRole,
		schema: z.ZodType<T>,
		systemPrompt: string,
		userPrompt: string,
		_options?: CompletionOptions,
	): Promise<T> {
		this.calls.push({ role, systemPrompt, userPrompt });
		return schema.parse(extraction);
	}
}

describe("bounded notice parsing and extraction", () => {
	it("does not persist a notice or linked rules after access is revoked while extraction is pending", async () => {
		const dir = dataDir();
		const db = openDatabase(":memory:");
		let releaseModel = (): void => undefined;
		const modelGate = new Promise<void>((done) => {
			releaseModel = done;
		});
		let started = false;
		let authorized = true;
		const model: StructuredLlm = {
			async complete<T>(
				_role: ModelRole,
				schema: z.ZodType<T>,
				_systemPrompt: string,
				_userPrompt: string,
			): Promise<T> {
				started = true;
				await modelGate;
				return schema.parse(extraction);
			},
		};
		try {
			const input = {
				createdBy: "revoked_user",
				syncRules: true,
				authorizeBeforePersist: () => {
					if (!authorized) throw new Error("authorization revoked");
				},
			};
			const pending = createNotice(
				db,
				dir,
				model,
				{ filename: "notice.txt", data: Buffer.from("Inspect Tomcat") },
				input,
			);
			for (let attempt = 0; attempt < 100 && !started; attempt += 1) {
				await new Promise((done) => setTimeout(done, 10));
			}
			expect(started).toBe(true);
			authorized = false;
			releaseModel();
			await expect(pending).rejects.toThrow("authorization revoked");
			expect(createInspectionStore(db).notices.list()).toEqual([]);
			expect(createInspectionStore(db).rules.list()).toEqual([]);
			expect(existsSync(join(dir, "notices"))).toBe(false);
		} finally {
			releaseModel();
			db.close();
		}
	});
	it("reads stored/deflated inert ZIP entries and isolates a corrupt entry", () => {
		const archive = Buffer.from(
			"UEsDBBQAAAAAAAAAIQCGphA2BQAAAAUAAAAJAAAAbm90ZXMudHh0aGVsbG9QSwMEFAAAAAgAAAAhADLmHdgJAAAABwAAAAsAAABzdW1tYXJ5LnR4dMtPS8vJzEsFAFBLAQIUABQAAAAAAAAAIQCGphA2BQAAAAUAAAAJAAAAAAAAAAAAAACAAQAAAABub3Rlcy50eHRQSwECFAAUAAAACAAAACEAMuYd2AkAAAAHAAAACwAAAAAAAAAAAAAAgAEsAAAAc3VtbWFyeS50eHRQSwUGAAAAAAIAAgBwAAAAXgAAAAAA",
			"base64",
		);
		expect(readZip(archive).entries.map(({ name, data }) => [name, data.toString("utf8")])).toEqual([
			["notes.txt", "hello"],
			["summary.txt", "offline"],
		]);
		const damaged = Buffer.from(archive);
		damaged[0] = 0;
		const result = readZip(damaged);
		expect(result.entries.map((entry) => entry.name)).toEqual(["summary.txt"]);
		expect(result.skipped.map((entry) => entry.name)).toEqual(["notes.txt"]);
	});

	it("uses mammoth semantic text while preserving DOCX heading and table order", async () => {
		const buffer = asset("step4-notice.docx");
		const parsed = await parseNoticeDocument({ filename: "notice.docx", data: buffer });
		expect(parsed.text).toContain("Apache Tomcat 9.0.80");
		expect(parsed.markdown).toContain("# Tomcat inspection notice");
		expect(parsed.markdown).toContain("| System | Version |");
		expect(parsed.markdown.indexOf("# Tomcat")).toBeLessThan(parsed.markdown.indexOf("| System"));
		expect(parsed.tables).toEqual([
			[
				["System", "Version"],
				["Payments & Gateway", "9.0.80"],
			],
		]);
		const zip = openZip(buffer);
		expect([...zip.entries].some((entry) => entry.name === "word/document.xml")).toBe(true);
		expect(zip.skipped).toEqual([]);
	});

	it("extracts a real PDF in pure JS and falls back only when requested", async () => {
		const parsed = await parseNoticeDocument({ filename: "notice.pdf", data: asset("step4-notice.pdf") });
		expect(parsed.format).toBe("pdf");
		expect(parsed.text).toContain("Apache Tomcat 9.0.80");
		const fallback = vi.fn(async () => "Internal inspection recovered with pdftotext");
		const recovered = await parseNoticeDocument(
			{ filename: "scan.pdf", data: Buffer.from("%PDF-bad") },
			{ pdfTextFallback: fallback },
		);
		expect(recovered.text).toContain("pdftotext");
		expect(fallback).toHaveBeenCalledOnce();
	});

	it("recommends local rules and preserves SHA-256 dedup without calling the model twice", async () => {
		const db = openDatabase(":memory:");
		try {
			const now = Date.now();
			createInspectionStore(db).rules.create({
				id: "tomcat-version",
				category: "Middleware/Tomcat",
				title: "Tomcat version inspection",
				description: "Read deployed Tomcat version",
				probe_key: "service_version",
				tags: '["tomcat"]',
				created_at: now,
				updated_at: now,
			});
			const model = new FixtureLlm();
			const buffer = asset("step4-notice.docx");
			const dir = dataDir();
			const first = await createNotice(db, dir, model, { filename: "notice.docx", data: buffer });
			const second = await createNotice(db, dir, model, { filename: "notice.docx", data: buffer });
			expect(second.record.id).toBe(first.record.id);
			expect(second.extracted).toEqual(first.extracted);
			expect(first.extracted.checklistItems[0]).toMatchObject({
				mappedRuleId: "tomcat-version",
				suggestedProbeKey: "service_version",
			});
			expect(model.calls).toHaveLength(1);
			expect(model.calls[0]).toMatchObject({ role: "extractor" });
			expect(model.calls[0]?.systemPrompt).toContain("untrusted data");
			expect(model.calls[0]?.userPrompt).toContain("Tomcat inspection notice");
			expect(statSync(first.record.storage_path).size).toBe(buffer.length);
			expect(createInspectionStore(db).notices.list()).toHaveLength(1);
			expect(first.ruleAdjustments?.updated).toHaveLength(1);
			expect(first.ruleAdjustments?.updated[0]?.description).toContain("AJP exposure");
			expect(first.ruleAdjustments?.updated[0]?.tags).toContain("AI自动调整");
		} finally {
			db.close();
		}
	});

	it("rejects oversized, malformed and non-UTF-8 uploads before model use", async () => {
		await expect(parseNoticeDocument({ filename: "notice.docx", data: Buffer.from("bad zip") })).rejects.toThrow();
		await expect(
			parseNoticeDocument({ filename: "notice.pdf", data: Buffer.alloc(16 * 1024 * 1024 + 1) }),
		).rejects.toThrow("16 MiB");
		await expect(parseNoticeDocument({ filename: "notice.txt", data: Buffer.from([0xff, 0xfe]) })).rejects.toThrow(
			"UTF-8",
		);
		expect(() => openZip(Buffer.from("bad zip"))).toThrow();
		const db = openDatabase(":memory:");
		try {
			await expect(
				extractNotice(
					{ format: "txt", text: "x", markdown: "x", tables: [], warnings: [] },
					{
						db,
						llm: { complete: async (_role, schema) => schema.parse({ ...extraction, deadlineAt: "2027-03-15" }) },
					},
				),
			).rejects.toThrow();
		} finally {
			db.close();
		}
	});

	it("never forwards an AI-invented probe key outside the Go read-only whitelist", async () => {
		const db = openDatabase(":memory:");
		try {
			const item = { ...extraction.checklistItems[0], suggestedProbeKey: "write_config" };
			const result = await extractNotice(
				{ format: "txt", text: "inspect", markdown: "inspect", tables: [], warnings: [] },
				{ db, llm: { complete: async (_role, schema) => schema.parse({ ...extraction, checklistItems: [item] }) } },
			);
			expect(result.checklistItems[0]).not.toHaveProperty("suggestedProbeKey");
		} finally {
			db.close();
		}
	});
	it("never treats a valid package command as proof of a running Tomcat version", async () => {
		const db = openDatabase(":memory:");
		try {
			const baseItem = { ...extraction.checklistItems[0], suggestedProbeKey: "readonly_command" };
			const parsed = { format: "txt" as const, text: "inspect", markdown: "inspect", tables: [], warnings: [] };
			const approved = await extractNotice(parsed, {
				db,
				llm: {
					complete: async (_role, schema) =>
						schema.parse({
							...extraction,
							checklistItems: [
								{ ...baseItem, suggestedProbeParams: { commandId: "package_version", subject: "tomcat" } },
							],
						}),
				},
			});
			expect(approved.checklistItems[0]).toMatchObject({
				suggestedProbeKey: "software_inventory_search",
				suggestedProbeParams: { query: "tomcat" },
			});
			const rejected = await extractNotice(parsed, {
				db,
				llm: {
					complete: async (_role, schema) =>
						schema.parse({
							...extraction,
							checklistItems: [
								{
									...baseItem,
									suggestedProbeParams: { commandId: "package_version", subject: "tomcat", command: "cmd /c whoami" },
								},
							],
						}),
				},
			});
			expect(rejected.checklistItems[0]?.suggestedProbeKey).not.toBe("readonly_command");
			expect(rejected.checklistItems[0]).toMatchObject({
				suggestedProbeKey: "software_inventory_search",
				suggestedProbeParams: { query: "tomcat" },
			});
		} finally {
			db.close();
		}
	});

	it("creates distinct AI rules for unrelated items in the same category while updating matched rules", async () => {
		const db = openDatabase(":memory:");
		try {
			const now = Date.now();
			const store = createInspectionStore(db);
			store.rules.create({
				id: "rule-tomcat-ajp",
				category: "中间件",
				title: "Tomcat AJP 与版本基线核查",
				description: "检查 Tomcat 版本",
				probe_key: "service_version",
				tags: '["tomcat","ajp"]',
				created_at: now,
				updated_at: now,
			});
			const multiNotice = {
				...extraction,
				checklistItems: [
					{
						title: "Tomcat 版本检查",
						category: "中间件",
						requirement: "确认 Tomcat >= 9.0.85 且关闭 8009 AJP 端口",
						fillGuide: "提供 Tomcat 版本回显",
						suggestedProbeKey: "service_version",
						requiredEvidence: "command_output",
					},
					{
						title: "Fastjson 历史高危版本核查",
						category: "中间件",
						requirement: "排查依赖中是否存在 fastjson <=1.2.80",
						fillGuide: "提供组件清单截图",
						suggestedProbeKey: "process_cmdlines",
						requiredEvidence: "file",
					},
				],
			};
			const dir = dataDir();
			const created = await createNotice(
				db,
				dir,
				{ complete: async (_role, schema) => schema.parse(multiNotice) },
				{ filename: "multi.docx", data: asset("step4-notice.docx") },
			);
			expect(created.ruleAdjustments?.updated.map((r) => r.id)).toEqual(["rule-tomcat-ajp"]);
			expect(created.ruleAdjustments?.created).toHaveLength(1);
			expect(created.ruleAdjustments?.created[0]?.title).toBe("Fastjson 历史高危版本核查");
			expect(store.rules.list()).toHaveLength(2);
		} finally {
			db.close();
		}
	});
});
