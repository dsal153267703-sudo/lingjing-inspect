import { describe, expect, it } from "vitest";
import { evaluateAgentProbeCompliance, validateProbeSpec } from "../src/agents/probe-compiler.js";

const nginx = [{ name: "nginx", versionConstraint: "<1.25.0" }];

describe("Agent evidence completeness gates", () => {
	it("never treats a partial or legacy inventory search with no matches as compliant", () => {
		const base = {
			probe: "software_inventory_search",
			keywords: ["nginx"],
			matchedCount: 0,
			matches: [],
		};
		for (const evidence of [
			base,
			{ ...base, collectionComplete: false, matchesTruncated: false },
			{ ...base, collectionComplete: true, matchesTruncated: true },
		]) {
			const result = evaluateAgentProbeCompliance({
				probeKey: "software_inventory_search",
				params: { query: "nginx" },
				rawOutput: JSON.stringify(evidence),
				affectedProducts: nginx,
			});
			expect(result.verdict).toBe("na");
		}
	});

	it("does not clear an unscoped version rule from a bare collectionComplete flag", () => {
		const result = evaluateAgentProbeCompliance({
			probeKey: "software_inventory_search",
			params: { query: "nginx" },
			rawOutput: JSON.stringify({
				probe: "software_inventory_search",
				collectionComplete: true,
				matchesTruncated: false,
				matchedCount: 0,
				matches: [],
			}),
			affectedProducts: nginx,
		});
		expect(result.verdict).toBe("na");
	});

	it("clears an explicitly OS-package-scoped rule only with a matching complete package scope", () => {
		const evidence = {
			probe: "software_inventory_search",
			keywords: ["nginx"],
			collectionComplete: true,
			matchesTruncated: false,
			matchedCount: 0,
			matches: [],
			runtimeFrameworkCoverage: "partial",
			scopeResults: [{ scope: "os_pkg", status: "completed", componentCount: 0 }],
		};
		const input = {
			probeKey: "software_inventory_search" as const,
			params: { query: "nginx" },
			affectedProducts: nginx,
			requirement: "仅核查操作系统软件包 nginx 是否安装",
		};
		expect(evaluateAgentProbeCompliance({ ...input, rawOutput: JSON.stringify(evidence) }).verdict).toBe("clear");
		expect(
			evaluateAgentProbeCompliance({
				...input,
				rawOutput: JSON.stringify({ ...evidence, scopeResults: [{ scope: "os_pkg", status: "timed_out" }] }),
			}).verdict,
		).toBe("na");
	});

	it("clears only a proven full static-deployment absence, never a partial scan", () => {
		const scopes = ["middleware_runtime", "os_pkg", "java_jar", "python_pip", "node_npm", "web_frameworks"];
		const evidence = {
			probe: "software_inventory_search",
			keywords: ["novaflow"],
			collectionComplete: true,
			matchesTruncated: false,
			matchedCount: 0,
			matches: [],
			runtimeFrameworkCoverage: "partial",
			scopeResults: scopes.map((scope) => ({ scope, status: "completed", componentCount: 0 })),
		};
		const input = {
			probeKey: "software_inventory_search" as const,
			params: { query: "NovaFlow" },
			affectedProducts: [{ name: "NovaFlow", versionConstraint: "<3.2.0" }],
			requirement: "禁止部署受影响 NovaFlow 构件",
		};
		expect(evaluateAgentProbeCompliance({ ...input, rawOutput: JSON.stringify(evidence) }).verdict).toBe("clear");
		expect(
			evaluateAgentProbeCompliance({
				...input,
				rawOutput: JSON.stringify({
					...evidence,
					scopeResults: evidence.scopeResults.map((row) =>
						row.scope === "java_jar" ? { ...row, status: "timed_out" } : row,
					),
				}),
			}).verdict,
		).toBe("na");
	});

	it("does not infer KB success from other software evidence or Agent-supplied keywords", () => {
		const result = evaluateAgentProbeCompliance({
			probeKey: "software_inventory_search",
			params: { query: "KB5034441", includeKb: true },
			rawOutput: JSON.stringify({
				keywords: ["nginx"],
				collectionComplete: false,
				matchesTruncated: false,
				windowsKbsChecked: false,
				matches: [],
			}),
			affectedProducts: [],
		});
		expect(result.verdict).toBe("na");
	});

	it("rejects false clear when a file search was truncated or scanned no root", () => {
		for (const evidence of [
			{ truncated: true, rootsScanned: ["/opt"], matchCount: 0, matches: [] },
			{ truncated: false, rootsScanned: [], matchCount: 0, matches: [] },
		]) {
			const result = evaluateAgentProbeCompliance({
				probeKey: "file_indicator_check",
				params: { root: "full_disk", filename: "indicator.jsp" },
				rawOutput: JSON.stringify(evidence),
				affectedProducts: [],
			});
			expect(result.verdict).toBe("na");
		}
	});

	it("rejects a compliant config status without a completed file read", () => {
		for (const evidence of [
			{ status: "compliant", filesChecked: 0, complete: true },
			{ status: "compliant", filesChecked: 1, complete: false },
		]) {
			const result = evaluateAgentProbeCompliance({
				probeKey: "config_audit",
				params: { target: "nginx.conf", pattern: "server_tokens", expect: "must_not_match" },
				rawOutput: JSON.stringify(evidence),
				affectedProducts: [],
			});
			expect(result.verdict).toBe("na");
		}
	});

	it("accepts only structured AI-proposed read-only command templates", () => {
		expect(validateProbeSpec("readonly_command", { commandId: "package_version", subject: "nginx" })).not.toBeNull();
		expect(
			validateProbeSpec("readonly_command", {
				commandId: "file_grep",
				subject: "/etc/nginx/nginx.conf",
				pattern: "server_tokens",
				expect: "must_not_match",
			}),
		).not.toBeNull();
		for (const params of [
			{ commandId: "package_version", subject: "nginx; whoami" },
			{ commandId: "package_version", subject: "nginx.." },
			{ commandId: "package_version", subject: "nginx", shell: "cmd.exe" },
			{ commandId: "file_grep", subject: "/etc/../etc/shadow", pattern: ".*" },
			{ commandId: "file_grep", subject: "/etc/nginx/conf..old.conf", pattern: "x" },
			{ commandId: "file_grep", subject: "/home/user/secrets.txt", pattern: "anything" },
			{ commandId: "file_grep", subject: "/etc/nginx/nginx.conf", pattern: "(a+)+" },
		]) {
			expect(validateProbeSpec("readonly_command", params)).toBeNull();
		}
	});

	it("evaluates only complete local command evidence against the notice rule", () => {
		const params = { commandId: "package_version", subject: "nginx" };
		const base = {
			probe: "readonly_command",
			commandId: "package_version",
			subject: "nginx",
			tool: "rpm",
			exitCode: 0,
			stdout: "nginx 1.24.0",
			status: "observed",
			installed: true,
			version: "1.24.0",
		};
		const incomplete = evaluateAgentProbeCompliance({
			probeKey: "readonly_command",
			params,
			rawOutput: JSON.stringify({ ...base, complete: false }),
			affectedProducts: nginx,
		});
		expect(incomplete.verdict).toBe("na");
		const complete = evaluateAgentProbeCompliance({
			probeKey: "readonly_command",
			params,
			rawOutput: JSON.stringify({ ...base, complete: true }),
			affectedProducts: nginx,
		});
		expect(complete.verdict).toBe("hit");
	});

	it("uses the specified must-match direction for a local file-content command", () => {
		const params = {
			commandId: "file_grep",
			subject: "/etc/nginx/nginx.conf",
			pattern: "server_tokens",
			expect: "must_match",
		};
		const evidence = {
			probe: "readonly_command",
			commandId: "file_grep",
			subject: params.subject,
			pattern: params.pattern,
			tool: "grep",
			exitCode: 1,
			stdout: "",
			matched: false,
			status: "non_compliant",
			complete: true,
		};
		const result = evaluateAgentProbeCompliance({
			probeKey: "readonly_command",
			params,
			rawOutput: JSON.stringify(evidence),
			affectedProducts: [],
		});
		expect(result.verdict).toBe("hit");
	});

	it("never accepts a fabricated successful file-command envelope as a clear result", () => {
		const params = {
			commandId: "file_grep",
			subject: "/etc/nginx/nginx.conf",
			pattern: "server_tokens",
			expect: "must_not_match",
		};
		const base = {
			probe: "readonly_command",
			commandId: "file_grep",
			subject: params.subject,
			pattern: params.pattern,
			tool: "grep",
			exitCode: 0,
			stdout: "",
			matched: false,
			status: "compliant",
			complete: true,
		};
		for (const fake of [
			{ ...base, tool: "fake" },
			{ ...base, exitCode: -1 },
			{ ...base, pattern: "different" },
			{ ...base, status: "observed" },
		]) {
			const result = evaluateAgentProbeCompliance({
				probeKey: "readonly_command",
				params,
				rawOutput: JSON.stringify(fake),
				affectedProducts: [],
			});
			expect(result.verdict).toBe("na");
		}
	});
});
