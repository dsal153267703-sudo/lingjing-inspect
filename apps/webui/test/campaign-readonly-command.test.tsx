import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { ALL_PROBE_OPTIONS, probeKeyLabel } from "../src/lib/labels.js";
import {
	approvalForFileContentProbe,
	FileContentProbeApprovalControl,
	noticeChecklistDraft,
	ReadonlyCommandFields,
	validateChecklistDrafts,
} from "../src/pages/CampaignsPage.js";

const baseItem = {
	title: "核对包或配置文件",
	category: "主机",
	requirement: "查看指定版本或配置",
	fillGuide: "填写只读核查结果",
	requiredEvidence: "command_output" as const,
};

describe("排查通知的受限只读命令模板审核", () => {
	it("保留已经由服务端编译的 AI 提议，但不传播额外 Shell 字段", () => {
		const unsafeProposal = { commandId: "package_version" as const, subject: "openssl", shell: "id" };
		const [draft] = noticeChecklistDraft({
			title: "测试通知",
			riskTypes: [],
			scopeDescription: "测试范围",
			deadlineAt: null,
			checklistItems: [
				{
					...baseItem,
					suggestedProbeKey: "readonly_command",
					suggestedProbeParams: unsafeProposal,
				},
			],
		});
		expect(ALL_PROBE_OPTIONS.some((option) => option.value === "readonly_command")).toBe(true);
		expect(probeKeyLabel("readonly_command")).toContain("只读命令模板");
		expect(draft?.probeKey).toBe("readonly_command");
		expect(draft?.probeParams).toEqual({ commandId: "package_version", subject: "openssl" });
		expect(() => validateChecklistDrafts(draft ? [draft] : [])).not.toThrow();
	});

	it("包版本仅接受单个包名；文件匹配需要受限绝对路径、正则与预期", () => {
		const item = { ...baseItem, probeKey: "readonly_command" as const };
		const unsafeParams = { commandId: "package_version" as const, subject: "openssl", shell: "id" };
		expect(() =>
			validateChecklistDrafts([{ ...item, probeParams: { commandId: "package_version", subject: "openssl" } }]),
		).not.toThrow();
		expect(() =>
			validateChecklistDrafts([{ ...item, probeParams: { commandId: "package_version", subject: "openssl;id" } }]),
		).toThrow();
		expect(() => validateChecklistDrafts([{ ...item, probeParams: unsafeParams }])).toThrow();
		expect(() =>
			validateChecklistDrafts([
				{
					...item,
					probeParams: {
						commandId: "file_grep",
						subject: "/etc/ssh/sshd_config",
						pattern: "^PermitRootLogin\\s+no",
						expect: "must_match",
					},
				},
			]),
		).not.toThrow();
		expect(() =>
			validateChecklistDrafts([
				{ ...item, probeParams: { commandId: "file_grep", subject: "/etc/shadow", pattern: "root" } },
			]),
		).toThrow();
		expect(() =>
			validateChecklistDrafts([
				{ ...item, probeParams: { commandId: "file_grep", subject: "/tmp/check.conf", pattern: "root" } },
			]),
		).toThrow();
		expect(() =>
			validateChecklistDrafts([
				{ ...item, probeParams: { commandId: "file_grep", subject: "/etc/ssh/sshd_config", pattern: "" } },
			]),
		).toThrow();
		expect(() =>
			validateChecklistDrafts([
				{ ...item, probeParams: { commandId: "file_grep", subject: "/etc/ssh/sshd_config", pattern: "[" } },
			]),
		).toThrow();
	});

	it("审核表单只展示固定模板的包名或文件/模式/预期，没有自由命令输入框", () => {
		const packageHtml = renderToStaticMarkup(
			<ReadonlyCommandFields
				index={0}
				params={{ commandId: "package_version", subject: "openssl" }}
				onChange={() => {}}
			/>,
		);
		expect(packageHtml).toContain("检查项1软件包名");
		expect(packageHtml).toContain("只读命令模板");
		expect(packageHtml).not.toContain("检查项1配置文件绝对路径");
		const fileHtml = renderToStaticMarkup(
			<ReadonlyCommandFields
				index={0}
				params={{
					commandId: "file_grep",
					subject: "/etc/ssh/sshd_config",
					pattern: "^PermitRootLogin",
					expect: "must_match",
				}}
				onChange={() => {}}
			/>,
		);
		expect(fileHtml).toContain("检查项1配置文件绝对路径");
		expect(fileHtml).toContain("检查项1只读匹配模式");
		expect(fileHtml).toContain("检查项1只读匹配预期");
		expect(fileHtml).not.toContain("检查项1自由命令");
	});

	it("文件内容探针须管理员主动确认，包版本探针不要求也不发送确认", () => {
		const packageItem = {
			...baseItem,
			probeKey: "readonly_command" as const,
			probeParams: { commandId: "package_version" as const, subject: "openssl" },
		};
		const fileItem = {
			...baseItem,
			probeKey: "readonly_command" as const,
			probeParams: {
				commandId: "file_grep" as const,
				subject: "/etc/ssh/sshd_config",
				pattern: "^PermitRootLogin",
				expect: "must_match" as const,
			},
		};
		expect(approvalForFileContentProbe([packageItem], "admin", false)).toBe(false);
		expect(() => approvalForFileContentProbe([fileItem], "user", true)).toThrow("仅允许管理员");
		expect(() => approvalForFileContentProbe([fileItem], "admin", false)).toThrow("显式确认");
		expect(approvalForFileContentProbe([fileItem], "admin", true)).toBe(true);
		const adminHtml = renderToStaticMarkup(
			<FileContentProbeApprovalControl visible userRole="admin" approved={false} onChange={() => {}} />,
		);
		const userHtml = renderToStaticMarkup(
			<FileContentProbeApprovalControl visible userRole="user" approved={false} onChange={() => {}} />,
		);
		const hiddenHtml = renderToStaticMarkup(
			<FileContentProbeApprovalControl visible={false} userRole="admin" approved={false} onChange={() => {}} />,
		);
		expect(adminHtml).toContain("管理员批准只读配置文件内容采集");
		expect(adminHtml).not.toContain('checked=""');
		expect(userHtml).toContain("当前账号不能批准");
		expect(userHtml).not.toContain("管理员批准只读配置文件内容采集");
		expect(hiddenHtml).toBe("");
	});
});
