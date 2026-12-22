import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import type { z } from "zod";
import { collectInventoryAssetIssues, resolveEffectiveNoticeProducts } from "../src/agents/inventory-exporter.js";
import {
	createNotice,
	type ExtractedNotice,
	syncRulesFromAllNotices,
	syncRulesFromNotice,
} from "../src/agents/notice-extractor.js";
import { openDatabase } from "../src/db.js";
import { createInspectionStore } from "../src/inspection-store.js";
import { createInventoryStore } from "../src/inventory-store.js";
import type { StructuredLlm } from "../src/llm/llm-client.js";

const docxFixture = readFileSync(fileURLToPath(new URL("./fixtures/step4-notice.docx", import.meta.url)));
const tempDirs: string[] = [];

afterEach(() => {
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function makeDataDir(): string {
	const dir = mkdtempSync(join(resolve("apps/server/test"), ".rule-precedence-"));
	tempDirs.push(dir);
	return dir;
}

function mockLlm(payload: unknown): StructuredLlm {
	return {
		async complete<T>(_role: unknown, schema: z.ZodType<T>): Promise<T> {
			return schema.parse(payload);
		},
	};
}

describe("chronological latest-file-wins adaptive rule precedence", () => {
	it("overrides conflicting rules with the latest uploaded notice while preserving uncovered rules from older notices", async () => {
		const db = openDatabase(":memory:");
		const dir = makeDataDir();
		try {
			const oldPayload = {
				title: "2026 Q1 综合漏洞通报",
				riskTypes: ["组件漏洞"],
				scopeDescription: "生产环境业务系统",
				affectedProducts: [
					{ name: "Apache Tomcat", versionConstraint: "<9.0.85", keywords: ["tomcat"] },
					{ name: "Fastjson", versionConstraint: "<=1.2.80", keywords: ["fastjson"] },
				],
				deadlineAt: "2027-06-01T18:00:00+08:00",
				checklistItems: [
					{
						title: "Apache Tomcat 安全版本检查",
						category: "中间件",
						requirement: "确认 Tomcat 升级至 9.0.85 及以上版本",
						fillGuide: "上传 Tomcat 版本命令输出",
						suggestedProbeKey: "service_version",
						requiredEvidence: "command_output",
					},
					{
						title: "Fastjson 历史高危版本核查",
						category: "中间件",
						requirement: "排查依赖中是否存在 fastjson <=1.2.80",
						fillGuide: "上传组件依赖清单",
						suggestedProbeKey: "software_inventory_search",
						requiredEvidence: "file",
					},
					{
						title: "OpenSSH 禁止 root 远程密码登录基线",
						category: "主机基线",
						requirement: "检查 sshd_config 中 PermitRootLogin 必须为 no",
						fillGuide: "上传 sshd_config 截图",
						suggestedProbeKey: "config_audit",
						requiredEvidence: "screenshot",
					},
				],
			};

			const newPayload = {
				title: "2026 Q2 Tomcat 紧急安全更新通报",
				riskTypes: ["紧急高危漏洞"],
				scopeDescription: "全部 Java Web 中间件",
				affectedProducts: [{ name: "Tomcat", versionConstraint: "<9.0.95", keywords: ["catalina"] }],
				deadlineAt: "2027-07-01T18:00:00+08:00",
				checklistItems: [
					{
						title: "Tomcat CVE-2026-99999 紧急版本升级与残留排查",
						category: "中间件",
						requirement: "最新要求：Tomcat 必须升级至 9.0.95 及以上，并全盘核查旧版 catalina.jar",
						fillGuide: "上传升级后版本及全盘核查回显",
						suggestedProbeKey: "file_indicator_check",
						requiredEvidence: "command_output",
					},
				],
			};

			const first = await createNotice(
				db,
				dir,
				mockLlm(oldPayload),
				{ filename: "old-q1-notice.txt", data: Buffer.from("Q1 Tomcat Fastjson OpenSSH") },
				{ createdBy: "admin" },
			);
			const second = await createNotice(
				db,
				dir,
				mockLlm(newPayload),
				{ filename: "new-q2-notice.txt", data: Buffer.from("Q2 Tomcat 9.0.95 urgent") },
				{ createdBy: "admin" },
			);

			expect(second.record.created_at).toBeGreaterThan(first.record.created_at);
			expect(first.ruleAdjustments?.created).toHaveLength(3);
			expect(second.ruleAdjustments?.created).toHaveLength(0);
			expect(second.ruleAdjustments?.updated).toHaveLength(1);
			expect(second.ruleAdjustments?.skippedOlder).toHaveLength(0);

			const store = createInspectionStore(db);
			const allRules = store.rules.list({ limit: 50, offset: 0 });
			expect(allRules).toHaveLength(3);

			const tomcatRule = allRules.find((r) => r.title.includes("Tomcat"));
			const fastjsonRule = allRules.find((r) => r.title.includes("Fastjson"));
			const sshRule = allRules.find((r) => r.title.includes("OpenSSH"));

			// Conflicting rule: latest file wins completely
			expect(tomcatRule).toBeDefined();
			expect(tomcatRule?.title).toBe("Tomcat CVE-2026-99999 紧急版本升级与残留排查");
			expect(tomcatRule?.probe_key).toBe("file_indicator_check");
			expect(tomcatRule?.source_notice_id).toBe(second.record.id);
			expect(tomcatRule?.source_filename).toBe("new-q2-notice.txt");
			expect(tomcatRule?.source_uploaded_at).toBe(second.record.created_at);
			expect(tomcatRule?.description).toContain("9.0.95");
			expect(tomcatRule?.description).toContain(
				"最新生效来源：new-q2-notice.txt（已按上传先后覆盖旧文件《old-q1-notice.txt》的冲突规则）",
			);
			const tomcatTags = JSON.parse(tomcatRule?.tags ?? "[]") as string[];
			expect(tomcatTags).toContain("来源:new-q2-notice.txt");
			expect(tomcatTags).toContain("Tomcat <9.0.95");
			expect(tomcatTags).not.toContain("来源:old-q1-notice.txt");
			expect(tomcatTags).not.toContain("Apache Tomcat <9.0.85");

			// Uncovered rules from older notice remain 100% intact
			expect(fastjsonRule?.source_notice_id).toBe(first.record.id);
			expect(fastjsonRule?.source_filename).toBe("old-q1-notice.txt");
			expect(fastjsonRule?.source_uploaded_at).toBe(first.record.created_at);
			expect(fastjsonRule?.probe_key).toBe("software_inventory_search");
			expect(fastjsonRule?.description).toContain("<=1.2.80");
			expect(fastjsonRule?.description).not.toContain("new-q2-notice.txt");

			expect(sshRule?.source_notice_id).toBe(first.record.id);
			expect(sshRule?.source_filename).toBe("old-q1-notice.txt");
			expect(sshRule?.probe_key).toBe("config_audit");
			expect(sshRule?.description).toContain("PermitRootLogin");
		} finally {
			db.close();
		}
	});

	it("keeps separate check aspects for the same product intact when newer file only updates one aspect", async () => {
		const db = openDatabase(":memory:");
		const dir = makeDataDir();
		try {
			const oldSsh = {
				title: "OpenSSH 基线与版本通报",
				riskTypes: ["主机安全"],
				scopeDescription: "所有 Linux 服务器",
				affectedProducts: [{ name: "OpenSSH", versionConstraint: "<9.8", keywords: ["sshd"] }],
				deadlineAt: "2027-06-01T18:00:00+08:00",
				checklistItems: [
					{
						title: "OpenSSH CVE-2024-6387 版本升级排查",
						category: "主机服务",
						requirement: "确认 OpenSSH 版本升级到 9.8 及以上",
						fillGuide: "提供 ssh -V 输出",
						suggestedProbeKey: "service_version",
						requiredEvidence: "command_output",
					},
					{
						title: "OpenSSH 禁止 root 密码登录配置基线",
						category: "主机基线",
						requirement: "确认 sshd_config 配置 PermitRootLogin no 与 PasswordAuthentication no",
						fillGuide: "提供配置审计结果",
						suggestedProbeKey: "config_audit",
						requiredEvidence: "command_output",
					},
				],
			};

			const newSshVersion = {
				title: "OpenSSH 最新紧急版本通报",
				riskTypes: ["组件漏洞"],
				scopeDescription: "所有 Linux 服务器",
				affectedProducts: [{ name: "OpenSSH", versionConstraint: "<10.0", keywords: ["openssh-server"] }],
				deadlineAt: "2027-07-01T18:00:00+08:00",
				checklistItems: [
					{
						title: "OpenSSH CVE-2026-0001 紧急版本核查",
						category: "主机服务",
						requirement: "最新基线：OpenSSH 必须升级到 10.0 及以上",
						fillGuide: "提供最新 ssh -V 输出",
						suggestedProbeKey: "service_version",
						requiredEvidence: "command_output",
					},
				],
			};

			await createNotice(db, dir, mockLlm(oldSsh), { filename: "old-ssh.txt", data: Buffer.from("old-ssh") });
			const second = await createNotice(db, dir, mockLlm(newSshVersion), {
				filename: "new-ssh-ver.txt",
				data: Buffer.from("new-ssh-ver"),
			});

			const rules = createInspectionStore(db).rules.list({ limit: 50, offset: 0 });
			expect(rules).toHaveLength(2);
			expect(second.ruleAdjustments?.updated).toHaveLength(1);
			expect(second.ruleAdjustments?.created).toHaveLength(0);

			const versionRule = rules.find((r) => r.probe_key === "service_version");
			const configRule = rules.find((r) => r.probe_key === "config_audit");
			expect(versionRule?.source_filename).toBe("new-ssh-ver.txt");
			expect(versionRule?.description).toContain("10.0");
			expect(configRule?.source_filename).toBe("old-ssh.txt");
			expect(configRule?.description).toContain("PermitRootLogin");
		} finally {
			db.close();
		}
	});

	it("never lets an older notice overwrite a rule already updated by a newer notice, and syncRulesFromAllNotices is idempotent", () => {
		const db = openDatabase(":memory:");
		try {
			const olderExtracted: ExtractedNotice = {
				title: "旧版 Tomcat 通报",
				riskTypes: ["组件漏洞"],
				scopeDescription: "Java 服务",
				affectedProducts: [{ name: "Apache Tomcat", versionConstraint: "<9.0.85", keywords: ["tomcat"] }],
				deadlineAt: "2027-06-01T18:00:00+08:00",
				checklistItems: [
					{
						title: "Tomcat 版本基线排查",
						category: "中间件",
						requirement: "旧要求：Tomcat 需升级至 9.0.85 以上",
						fillGuide: "提供版本号",
						suggestedProbeKey: "service_version",
						requiredEvidence: "command_output",
					},
				],
			};
			const newerExtracted: ExtractedNotice = {
				title: "新版 Tomcat 通报",
				riskTypes: ["紧急漏洞"],
				scopeDescription: "Java 服务",
				affectedProducts: [{ name: "Apache Tomcat", versionConstraint: "<9.0.99", keywords: ["tomcat"] }],
				deadlineAt: "2027-07-01T18:00:00+08:00",
				checklistItems: [
					{
						title: "Tomcat 紧急版本排查",
						category: "中间件",
						requirement: "新要求：Tomcat 需升级至 9.0.99 以上",
						fillGuide: "提供最新版本号",
						requiredEvidence: "command_output",
					},
				],
			};

			// First sync newer notice at t=2000 (with probe), then try out-of-order older notice at t=1000
			const baseNewerItem = newerExtracted.checklistItems[0];
			if (!baseNewerItem) throw new Error("expected newer item");
			const newSync = syncRulesFromNotice(
				db,
				{
					...newerExtracted,
					checklistItems: [{ ...baseNewerItem, suggestedProbeKey: "config_audit" }],
				},
				"newer-2026-04.docx",
				{ noticeId: "notice-new", uploadedAt: 2000 },
			);
			expect(newSync.adjustment.created).toHaveLength(1);

			const outOfOrder = syncRulesFromNotice(db, olderExtracted, "older-2026-01.docx", {
				noticeId: "notice-old",
				uploadedAt: 1000,
			});
			expect(outOfOrder.adjustment.created).toHaveLength(0);
			expect(outOfOrder.adjustment.updated).toHaveLength(0);
			expect(outOfOrder.adjustment.skippedOlder).toHaveLength(1);

			const store = createInspectionStore(db);
			const [rule] = store.rules.list({ limit: 10, offset: 0 });
			expect(rule?.source_filename).toBe("newer-2026-04.docx");
			expect(rule?.source_uploaded_at).toBe(2000);
			expect(rule?.probe_key).toBe("config_audit");
			expect(rule?.description).toContain("9.0.99");

			// Newer notice at t=3000 without suggestedProbeKey preserves existing valid probe while overriding description/source
			const noProbeNewer = syncRulesFromNotice(db, newerExtracted, "newest-2026-05.docx", {
				noticeId: "notice-newest",
				uploadedAt: 3000,
			});
			expect(noProbeNewer.adjustment.updated).toHaveLength(1);
			expect(noProbeNewer.adjustment.updated[0]?.probe_key).toBe("config_audit");
			expect(noProbeNewer.adjustment.updated[0]?.source_filename).toBe("newest-2026-05.docx");
			expect(noProbeNewer.adjustment.updated[0]?.description).toContain("newer-2026-04.docx");

			// Persist notices and verify syncRulesFromAllNotices replays cleanly & idempotently
			store.notices.create({
				id: "notice-old",
				title: olderExtracted.title,
				source_filename: "older-2026-01.docx",
				file_type: "docx",
				file_sha256: "a".repeat(64),
				storage_path: "/tmp/old.docx",
				raw_text: "old",
				extracted_json: JSON.stringify(olderExtracted),
				parse_status: "parsed",
				parse_error: null,
				created_by: "admin",
				created_at: 1000,
				updated_at: 1000,
			});
			store.notices.create({
				id: "notice-newest",
				title: newerExtracted.title,
				source_filename: "newest-2026-05.docx",
				file_type: "docx",
				file_sha256: "b".repeat(64),
				storage_path: "/tmp/newest.docx",
				raw_text: "newest",
				extracted_json: JSON.stringify(noProbeNewer.extracted),
				parse_status: "parsed",
				parse_error: null,
				created_by: "admin",
				created_at: 3000,
				updated_at: 3000,
			});

			const replay = syncRulesFromAllNotices(db);
			expect(replay.syncedNotices).toBe(2);
			expect(replay.createdCount).toBe(0);
			expect(replay.updatedCount).toBe(0);
			expect(replay.skippedOlderCount).toBe(1);
		} finally {
			db.close();
		}
	});

	it("prevents disjoint products in the same category from overwriting each other (including custom products)", async () => {
		const db = openDatabase(":memory:");
		const dir = makeDataDir();
		try {
			const notice1 = {
				title: "Nginx 与 Grafana 安全通报",
				riskTypes: ["组件漏洞"],
				scopeDescription: "监控与网关",
				affectedProducts: [
					{ name: "Nginx", versionConstraint: "<1.26.0", keywords: ["nginx"] },
					{ name: "Grafana", versionConstraint: "<10.2.0", keywords: ["grafana"] },
				],
				deadlineAt: "2027-06-01T18:00:00+08:00",
				checklistItems: [
					{
						title: "Nginx 版本安全核查",
						category: "中间件",
						requirement: "确认 Nginx 升级至 1.26.0 及以上",
						fillGuide: "提供 nginx -v",
						suggestedProbeKey: "service_version",
						requiredEvidence: "command_output",
					},
					{
						title: "Grafana 版本安全核查",
						category: "中间件",
						requirement: "确认 Grafana 升级至 10.2.0 及以上",
						fillGuide: "提供版本截图",
						suggestedProbeKey: "software_inventory_search",
						requiredEvidence: "screenshot",
					},
				],
			};
			const notice2 = {
				title: "Jenkins 安全通报",
				riskTypes: ["组件漏洞"],
				scopeDescription: "CI/CD 平台",
				affectedProducts: [{ name: "Jenkins", versionConstraint: "<2.442", keywords: ["jenkins"] }],
				deadlineAt: "2027-07-01T18:00:00+08:00",
				checklistItems: [
					{
						title: "Jenkins 版本安全核查",
						category: "中间件",
						requirement: "确认 Jenkins 升级至 2.442 及以上",
						fillGuide: "提供版本截图",
						suggestedProbeKey: "software_inventory_search",
						requiredEvidence: "screenshot",
					},
				],
			};

			await createNotice(db, dir, mockLlm(notice1), { filename: "n1.docx", data: docxFixture });
			const second = await createNotice(db, dir, mockLlm(notice2), {
				filename: "n2.txt",
				data: Buffer.from("Jenkins 2.442"),
			});

			expect(second.ruleAdjustments?.updated).toHaveLength(0);
			expect(second.ruleAdjustments?.created).toHaveLength(1);
			const rules = createInspectionStore(db).rules.list({ limit: 20, offset: 0 });
			expect(rules).toHaveLength(3);
			expect(rules.find((r) => r.title.includes("Nginx"))?.source_filename).toBe("n1.docx");
			expect(rules.find((r) => r.title.includes("Grafana"))?.source_filename).toBe("n1.docx");
			expect(rules.find((r) => r.title.includes("Jenkins"))?.source_filename).toBe("n2.txt");
		} finally {
			db.close();
		}
	});

	it("applies latest-file-wins precedence per canonical product on standalone notices in asset issue evaluation while keeping uncovered products active", () => {
		const db = openDatabase(":memory:");
		try {
			const inventory = createInventoryStore(db);
			const inspection = createInspectionStore(db);
			const sys = inventory.createSystem({
				name: "核心支付网关",
				code: "SYS-PAY-01",
				department: "支付技术部",
				criticality: "core",
				environment: "prod",
				techStack: ["Apache Tomcat 9.0.83", "Fastjson 1.2.78"],
			});
			inventory.createComponent({
				systemId: sys.id,
				source: "agent_sbom",
				ecosystem: "middleware",
				name: "apache-tomcat",
				version: "9.0.83",
				purl: "pkg:generic/apache-tomcat@9.0.83",
				cpe: "",
				installPath: "/opt/tomcat",
			});
			inventory.createComponent({
				systemId: sys.id,
				source: "agent_sbom",
				ecosystem: "maven",
				name: "fastjson",
				version: "1.2.78",
				purl: "pkg:maven/com.alibaba/fastjson@1.2.78",
				cpe: "",
				installPath: "/opt/app/lib/fastjson-1.2.78.jar",
			});

			const noticeOld = inspection.notices.create({
				id: "n-old",
				title: "旧版 Tomcat 与 Fastjson 通知",
				source_filename: "old-advisory.docx",
				file_type: "docx",
				file_sha256: "1".repeat(64),
				storage_path: "/tmp/old-advisory.docx",
				raw_text: "old",
				extracted_json: JSON.stringify({
					title: "旧版 Tomcat 与 Fastjson 通知",
					riskTypes: ["组件漏洞"],
					scopeDescription: "生产环境",
					affectedProducts: [
						{ name: "Apache Tomcat", versionConstraint: "<9.0.85", keywords: ["tomcat"] },
						{ name: "Fastjson", versionConstraint: "<=1.2.80", keywords: ["fastjson"] },
					],
					deadlineAt: null,
					checklistItems: [
						{
							title: "check",
							category: "中间件",
							requirement: "check",
							fillGuide: "check",
							requiredEvidence: "text",
						},
					],
				}),
				parse_status: "parsed",
				parse_error: null,
				created_by: "admin",
				created_at: 1000,
				updated_at: 1000,
			});

			// Newer notice narrows Tomcat affected range to <9.0.70 (so 9.0.83 is NOT affected!) and omits Fastjson
			const noticeNewNarrow = inspection.notices.create({
				id: "n-new-narrow",
				title: "新版 Tomcat 范围修正通知",
				source_filename: "new-narrow.docx",
				file_type: "docx",
				file_sha256: "2".repeat(64),
				storage_path: "/tmp/new-narrow.docx",
				raw_text: "new narrow",
				extracted_json: JSON.stringify({
					title: "新版 Tomcat 范围修正通知",
					riskTypes: ["组件漏洞"],
					scopeDescription: "生产环境",
					affectedProducts: [{ name: "Tomcat", versionConstraint: "<9.0.70", keywords: [] }],
					deadlineAt: null,
					checklistItems: [
						{
							title: "check",
							category: "中间件",
							requirement: "check",
							fillGuide: "check",
							requiredEvidence: "text",
						},
					],
				}),
				parse_status: "parsed",
				parse_error: null,
				created_by: "admin",
				created_at: 2000,
				updated_at: 2000,
			});

			const effective = resolveEffectiveNoticeProducts([noticeOld, noticeNewNarrow]);
			expect(effective).toHaveLength(2);
			const tomcatEff = effective.find((e) => e.canonicalKey === "apachetomcat");
			const fastjsonEff = effective.find((e) => e.canonicalKey === "fastjson");
			expect(tomcatEff?.notice.source_filename).toBe("new-narrow.docx");
			expect(tomcatEff?.product.versionConstraint).toBe("<9.0.70");
			expect(tomcatEff?.supersededNotices).toEqual(["old-advisory.docx"]);
			expect(fastjsonEff?.notice.source_filename).toBe("old-advisory.docx");

			const reportAfterNarrow = collectInventoryAssetIssues({ inventory, inspection });
			// 9.0.83 is NOT flagged because newer <9.0.70 supersedes older <9.0.85; fastjson 1.2.78 IS STILL flagged!
			expect(reportAfterNarrow.findings).toHaveLength(1);
			expect(reportAfterNarrow.findings[0]?.componentName).toBe("fastjson");
			expect(reportAfterNarrow.findings[0]?.noticeFilename).toBe("old-advisory.docx");

			// Upload an even newer notice expanding Tomcat affected range to <9.0.95
			inspection.notices.create({
				id: "n-newest-wide",
				title: "最新 Tomcat 9.0.95 紧急通报",
				source_filename: "newest-wide.docx",
				file_type: "docx",
				file_sha256: "3".repeat(64),
				storage_path: "/tmp/newest-wide.docx",
				raw_text: "newest wide",
				extracted_json: JSON.stringify({
					title: "最新 Tomcat 9.0.95 紧急通报",
					riskTypes: ["组件漏洞"],
					scopeDescription: "生产环境",
					affectedProducts: [{ name: "Apache Tomcat", versionConstraint: "<9.0.95", keywords: [] }],
					deadlineAt: null,
					checklistItems: [
						{
							title: "check",
							category: "中间件",
							requirement: "check",
							fillGuide: "check",
							requiredEvidence: "text",
						},
					],
				}),
				parse_status: "parsed",
				parse_error: null,
				created_by: "admin",
				created_at: 3000,
				updated_at: 3000,
			});

			const reportAfterWide = collectInventoryAssetIssues({ inventory, inspection });
			expect(reportAfterWide.findings).toHaveLength(2);
			const tomcatFinding = reportAfterWide.findings.find((f) => f.componentName === "apache-tomcat");
			const fastjsonFinding = reportAfterWide.findings.find((f) => f.componentName === "fastjson");
			expect(tomcatFinding?.noticeFilename).toBe("newest-wide.docx");
			expect(tomcatFinding?.versionRule).toBe("<9.0.95");
			expect(tomcatFinding?.basis).toContain("已覆盖旧文件");
			expect(fastjsonFinding?.noticeFilename).toBe("old-advisory.docx");
		} finally {
			db.close();
		}
	});
});
