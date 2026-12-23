import { describe, expect, it } from "vitest";
import { compileChecklistProbePlan, evaluateAgentProbeCompliance } from "../src/agents/probe-compiler.js";

const product = [{ name: "spring-boot", versionConstraint: "<2.7.18", keywords: ["spring-boot"] }];

function report(matches: unknown[], coverage = "partial"): string {
	return JSON.stringify({
		probe: "software_inventory_search",
		collectionComplete: true,
		matchesTruncated: false,
		runtimeFrameworkCoverage: coverage,
		matchedCount: matches.length,
		matches,
	});
}

describe("running framework version evidence cannot silently clear or masquerade as loaded classes", () => {
	it.each(["Quarkus", "Micronaut", "NovaFlow"])(
		"does not clear an unlisted framework %s from a complete but runtime-partial inventory",
		(name) => {
			const result = evaluateAgentProbeCompliance({
				probeKey: "software_inventory_search",
				params: { query: name },
				rawOutput: JSON.stringify({
					probe: "software_inventory_search",
					keywords: [name.toLowerCase()],
					collectionComplete: true,
					matchesTruncated: false,
					matchedCount: 0,
					matches: [],
					runtimeFrameworkCoverage: "partial",
					scopeResults: [
						{ scope: "middleware_runtime", status: "completed" },
						{ scope: "os_pkg", status: "completed" },
						{ scope: "java_jar", status: "completed" },
						{ scope: "python_pip", status: "completed" },
						{ scope: "node_npm", status: "completed" },
						{ scope: "web_frameworks", status: "completed" },
					],
				}),
				affectedProducts: [{ name, versionConstraint: "<3.2.0" }],
				requirement: `核查 ${name} 版本`,
			});
			expect(result.verdict).toBe("na");
		},
	);

	it("keeps an unlisted framework's process-linked archive version as a candidate, not a running verdict", () => {
		const result = evaluateAgentProbeCompliance({
			probeKey: "software_inventory_search",
			params: { query: "micronaut" },
			rawOutput: report([
				{
					Ecosystem: "maven",
					Name: "micronaut-core",
					Version: "3.1.0",
					InstallPath: "/opt/app/lib/micronaut-core-3.1.0.jar",
					RuntimeStatus: "running_artifact",
					PID: 4120,
					EvidenceSource: "live_java_classpath",
				},
			]),
			affectedProducts: [{ name: "micronaut-core", versionConstraint: "<3.2.0" }],
			requirement: "核查 Micronaut 版本",
		});
		expect(result.verdict).toBe("na");
		expect(result.summary).toContain("PID 4120");
	});

	it.each([
		["process_cmdlines", { filter: "java" }],
		["readonly_command", { commandId: "package_version", subject: "spring-boot" }],
		["file_indicator_check", { root: "full_disk", filename: "*spring*.jar" }],
	] as const)(
		"overrides AI suggestion %s with PID-associated framework inventory",
		(suggestedProbeKey, suggestedProbeParams) => {
			const plan = compileChecklistProbePlan(
				{
					title: "查询当前运行的 Spring Boot 版本",
					category: "框架版本",
					requirement: "获取当前运行中 Spring Boot 版本号，不停止服务",
					fillGuide: "记录进程 PID 与证据来源",
					suggestedProbeKey,
					suggestedProbeParams,
				},
				product,
			);
			expect(plan).toMatchObject({ probeKey: "software_inventory_search" });
			expect(String(plan?.probeParams.query)).toContain("spring-boot");
		},
	);

	it("does not misroute an OS version requirement just because the notice affects a framework", () => {
		expect(
			compileChecklistProbePlan(
				{
					title: "查询当前操作系统版本",
					category: "系统基线",
					requirement: "操作系统版本须为受支持版本",
					fillGuide: "记录系统版本",
					suggestedProbeKey: "service_version",
					suggestedProbeParams: { service: "os" },
				},
				product,
			),
		).toEqual({ probeKey: "service_version", probeParams: { service: "os" } });
	});

	it("does not clear a running Spring Boot requirement from an empty full-disk result", () => {
		const result = evaluateAgentProbeCompliance({
			probeKey: "service_version",
			params: { service: "spring-boot" },
			rawOutput: report([]),
			affectedProducts: product,
			requirement: "查询当前运行的 Spring Boot 版本",
		});
		expect(result.verdict).toBe("na");
		expect(result.summary).toContain("运行框架覆盖未获完整证明");
	});

	it("does not trust an Agent claim of complete runtime coverage for an empty result", () => {
		const result = evaluateAgentProbeCompliance({
			probeKey: "software_inventory_search",
			params: { query: "spring-boot" },
			rawOutput: report([], "complete"),
			affectedProducts: product,
			requirement: "核查正在运行的 Spring Boot 版本",
		});
		expect(result.verdict).toBe("na");
	});

	it.each(["struts2", "log4j-core", "apache-tomcat"])(
		"does not clear an alias %s just because inventory reported complete",
		(name) => {
			const result = evaluateAgentProbeCompliance({
				probeKey: "software_inventory_search",
				params: { query: name },
				rawOutput: report([], "complete"),
				affectedProducts: [{ name, versionConstraint: "<2.0" }],
			});
			expect(result.verdict).toBe("na");
		},
	);

	it("does not treat an absent OS package as proof that no framework is running", () => {
		const result = evaluateAgentProbeCompliance({
			probeKey: "service_version",
			params: { service: "spring-boot" },
			rawOutput: "spring-boot: not installed or not found on host",
			affectedProducts: product,
		});
		expect(result.verdict).toBe("na");
		expect(result.summary).toContain("不能用包管理器输出证明进程内版本");
	});

	it("does not treat a service CLI version as a verified Tomcat loaded version", () => {
		const result = evaluateAgentProbeCompliance({
			probeKey: "service_version",
			params: { service: "tomcat" },
			rawOutput: "Apache Tomcat 9.0.85",
			affectedProducts: [{ name: "tomcat", versionConstraint: "<9.0.80" }],
			requirement: "禁止存在受影响 Tomcat 部署构件",
		});
		expect(result.verdict).toBe("na");
		expect(result.summary).toContain("未返回可关联运行进程的结构化框架证据");
	});

	it("does not treat an OS package command as a framework runtime version verdict", () => {
		const result = evaluateAgentProbeCompliance({
			probeKey: "readonly_command",
			params: { commandId: "package_version", subject: "log4j-core" },
			rawOutput: JSON.stringify({
				probe: "readonly_command",
				commandId: "package_version",
				subject: "log4j-core",
				complete: true,
				tool: "rpm",
				exitCode: 0,
				stdout: "log4j-core 2.14.1",
				status: "observed",
				installed: true,
				version: "2.14.1",
			}),
			affectedProducts: [{ name: "log4j-core", versionConstraint: "<2.17.1" }],
			requirement: "查询当前运行的 Log4j 版本",
		});
		expect(result.verdict).toBe("na");
		expect(result.summary).toContain("系统包版本");
		expect(result.matchedComponents).toMatchObject([{ name: "log4j-core", version: "2.14.1" }]);
	});

	it("shows an affected version linked to a live PID but requires runtime confirmation", () => {
		const result = evaluateAgentProbeCompliance({
			probeKey: "software_inventory_search",
			params: { query: "spring-boot" },
			rawOutput: report([
				{
					Ecosystem: "maven",
					Name: "spring-boot",
					Version: "2.7.10",
					InstallPath: "/srv/app/billing.jar",
					RuntimeStatus: "running_artifact",
					PID: 9123,
					ProcessName: "java",
					EvidenceSource: "live_java_fatjar",
					ProcessIdentityVerified: true,
				},
			]),
			affectedProducts: product,
			requirement: "查询正在运行的 Spring Boot 框架版本",
		});
		expect(result.verdict).toBe("na");
		expect(result.summary).toContain("spring-boot@2.7.10");
		expect(result.summary).toContain("PID 9123/java");
		expect(result.summary).toContain("live_java_fatjar");
		expect(result.summary).toContain("PID 启动标识双读通过");
		expect(result.matchedComponents).toMatchObject([{ name: "spring-boot", version: "2.7.10" }]);
	});

	it("does not trust an Agent forged verified runtime status to declare a framework hit", () => {
		const result = evaluateAgentProbeCompliance({
			probeKey: "software_inventory_search",
			params: { query: "spring-boot" },
			rawOutput: report(
				[
					{
						Ecosystem: "maven",
						Name: "spring-boot",
						Version: "2.7.10",
						RuntimeStatus: "running_live_verified",
						PID: 9123,
						EvidenceSource: "jvm_runtime_attested",
						ProcessIdentityVerified: true,
					},
				],
				"complete",
			),
			affectedProducts: product,
			requirement: "核查正在运行的 Spring Boot 版本",
		});
		expect(result.verdict).toBe("na");
		expect(result.summary).toContain("自报运行版本");
		expect(result.summary).toContain("spring-boot@2.7.10");
	});

	it("never presents a replaced on-disk JAR version as proven in-memory safety", () => {
		const result = evaluateAgentProbeCompliance({
			probeKey: "service_version",
			params: { service: "spring-boot" },
			rawOutput: report([
				{
					Ecosystem: "maven",
					Name: "spring-boot",
					Version: "2.7.20",
					InstallPath: "/srv/app/billing.jar",
					RuntimeStatus: "running_artifact",
					PID: 9123,
					ProcessName: "java",
					EvidenceSource: "live_java_fatjar",
				},
			]),
			affectedProducts: product,
		});
		expect(result.verdict).toBe("na");
		expect(result.summary).toContain("spring-boot@2.7.20");
		expect(result.summary).toContain("不等于进程内已加载版本");
	});

	it("does not clear a framework version from a safe-looking disk artifact even without explicit runtime wording", () => {
		const result = evaluateAgentProbeCompliance({
			probeKey: "software_inventory_search",
			params: { query: "spring-boot" },
			rawOutput: report([
				{
					Ecosystem: "maven",
					Name: "spring-boot",
					Version: "2.7.20",
					InstallPath: "/srv/app/billing.jar",
					RuntimeStatus: "disk_static",
					EvidenceSource: "disk_sbom",
				},
			]),
			affectedProducts: product,
		});
		expect(result.verdict).toBe("na");
		expect(result.summary).toContain("spring-boot@2.7.20");
		expect(result.summary).toContain("不能在不停服且无运行时证明的条件下确认进程内已加载版本");
	});

	it("only reports a vulnerable deployed framework artifact as hit for an explicit deployment rule", () => {
		const match = {
			Ecosystem: "maven",
			Name: "spring-boot",
			Version: "2.7.10",
			InstallPath: "/srv/app/billing.jar",
			RuntimeStatus: "disk_static",
			EvidenceSource: "disk_sbom",
		};
		const ambiguous = evaluateAgentProbeCompliance({
			probeKey: "software_inventory_search",
			params: { query: "spring-boot" },
			rawOutput: report([match]),
			affectedProducts: product,
		});
		expect(ambiguous.verdict).toBe("na");
		const deploymentContextOnly = evaluateAgentProbeCompliance({
			probeKey: "software_inventory_search",
			params: { query: "spring-boot" },
			rawOutput: report([match]),
			affectedProducts: product,
			requirement: "查询部署应用的 Spring Boot 框架版本",
		});
		expect(deploymentContextOnly.verdict).toBe("na");
		expect(deploymentContextOnly.summary).toContain("spring-boot@2.7.10");
		const missingArtifactPath = evaluateAgentProbeCompliance({
			probeKey: "software_inventory_search",
			params: { query: "spring-boot" },
			rawOutput: report([{ ...match, InstallPath: "" }]),
			affectedProducts: product,
			requirement: "禁止存在受影响版本的 Spring Boot 部署构件",
		});
		expect(missingArtifactPath.verdict).toBe("na");
		const explicit = evaluateAgentProbeCompliance({
			probeKey: "software_inventory_search",
			params: { query: "spring-boot" },
			rawOutput: report([match]),
			affectedProducts: product,
			requirement: "禁止存在受影响版本的 Spring Boot 部署构件",
		});
		expect(explicit.verdict).toBe("hit");
		expect(explicit.summary).toContain("磁盘静态构件");
		expect(explicit.summary).not.toContain("运行版本已独立核验");
	});

	it("leaves a non-framework package absence check unchanged", () => {
		const result = evaluateAgentProbeCompliance({
			probeKey: "service_version",
			params: { service: "nginx" },
			rawOutput: "nginx: not installed or not found on host",
			affectedProducts: [{ name: "nginx", versionConstraint: "<1.25.0" }],
		});
		expect(result.verdict).toBe("clear");
	});
});
