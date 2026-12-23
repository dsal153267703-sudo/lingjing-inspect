import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { createNotice } from "../src/agents/notice-extractor.js";
import { compileChecklistProbePlan } from "../src/agents/probe-compiler.js";
import { openDatabase } from "../src/db.js";
import type { StructuredLlm } from "../src/llm/llm-client.js";

const repoRoot = resolve(fileURLToPath(new URL("../../../", import.meta.url)));

function removeFixtureDir(dir: string): void {
	if (!existsSync(dir)) return;
	const actual = realpathSync(dir);
	const relativePath = relative(realpathSync(repoRoot), actual);
	if (!relativePath || relativePath === ".." || relativePath.startsWith(`..${sep}`)) {
		throw new Error("Refusing to remove a directory outside the test repository");
	}
	rmSync(actual, { recursive: true, force: true });
}

describe("uploaded notice to fixed local command plan", () => {
	it("extracts real DOCX and PDF before rejecting an OS-package command as running Tomcat proof", async () => {
		const dir = mkdtempSync(join(repoRoot, ".readonly-command-document-"));
		const db = openDatabase(join(dir, "test.db"));
		try {
			const llm: StructuredLlm = {
				async complete(_role, schema, _systemPrompt, userPrompt) {
					expect(userPrompt).toContain("Apache Tomcat 9.0.80");
					return schema.parse({
						title: "Tomcat 版本核查",
						riskTypes: ["组件漏洞"],
						scopeDescription: "隔离测试主机",
						affectedProducts: [{ name: "tomcat", versionConstraint: "<9.0.85" }],
						deadlineAt: null,
						checklistItems: [
							{
								title: "核查 Tomcat 版本",
								category: "版本",
								requirement: "Tomcat 版本至少 9.0.85",
								fillGuide: "由 Agent 本机只读命令查询包管理器",
								suggestedProbeKey: "readonly_command",
								suggestedProbeParams: { commandId: "package_version", subject: "tomcat" },
								requiredEvidence: "command_output",
							},
						],
					});
				},
			};
			for (const extension of ["docx", "pdf"]) {
				const data = readFileSync(fileURLToPath(new URL(`./fixtures/step4-notice.${extension}`, import.meta.url)));
				const uploaded = await createNotice(db, dir, llm, { filename: `notice.${extension}`, data });
				expect(uploaded.record.file_type).toContain(extension);
				expect(uploaded.extracted.checklistItems[0]?.suggestedProbeKey).toBe("software_inventory_search");
				expect(uploaded.extracted.checklistItems[0]?.suggestedProbeParams).toEqual({ query: "tomcat" });
			}
		} finally {
			db.close();
			removeFixtureDir(dir);
		}
	});

	it("retains only an approved structured package_version proposal from a mock extractor", async () => {
		const dir = mkdtempSync(join(repoRoot, ".readonly-command-notice-"));
		const db = openDatabase(join(dir, "test.db"));
		try {
			const llm: StructuredLlm = {
				async complete(_role, schema) {
					return schema.parse({
						title: "无害软件包版本核查夹具",
						riskTypes: ["版本核查"],
						scopeDescription: "仅测试已登记的隔离 Agent 主机",
						affectedProducts: [{ name: "SentinelQaDefinitelyMissing", versionConstraint: ">=1.0" }],
						deadlineAt: new Date(Date.now() + 86_400_000).toISOString(),
						checklistItems: [
							{
								title: "核查夹具软件包版本",
								category: "软件清单",
								requirement: "只读核查 SentinelQaDefinitelyMissing 是否安装及版本；未安装不得判为合规",
								fillGuide: "检查目标主机本机包管理器的只读输出",
								suggestedProbeKey: "readonly_command",
								suggestedProbeParams: {
									commandId: "package_version",
									subject: "SentinelQaDefinitelyMissing",
								},
								requiredEvidence: "command_output",
							},
						],
					});
				},
			};
			const uploaded = await createNotice(db, dir, llm, {
				filename: "harmless-package-notice.txt",
				data: Buffer.from("请只读核查 SentinelQaDefinitelyMissing 软件包版本。", "utf8"),
			});
			expect(uploaded.record.id).toBeTruthy();
			const item = uploaded.extracted.checklistItems[0];
			expect(item).toBeDefined();
			expect(item?.suggestedProbeKey).toBe("readonly_command");
			expect(item?.suggestedProbeParams).toEqual({
				commandId: "package_version",
				subject: "SentinelQaDefinitelyMissing",
			});
			const plan = compileChecklistProbePlan(
				{
					title: item?.title ?? "",
					category: item?.category ?? "",
					requirement: item?.requirement ?? "",
					fillGuide: item?.fillGuide ?? "",
					suggestedProbeKey: item?.suggestedProbeKey,
					suggestedProbeParams: item?.suggestedProbeParams,
				},
				uploaded.extracted.affectedProducts,
			);
			expect(plan).toEqual({
				probeKey: "readonly_command",
				probeParams: { commandId: "package_version", subject: "SentinelQaDefinitelyMissing" },
			});
		} finally {
			db.close();
			removeFixtureDir(dir);
		}
	});
});
