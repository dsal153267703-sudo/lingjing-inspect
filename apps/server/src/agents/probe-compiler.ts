/**
 * Declarative, zero-upgrade CVE/CNVD probe compiler, parameter validator, and
 * automated compliance evaluator shared across notice extraction, campaign dispatch,
 * and server-driven auto-inspection.
 */
import type { ProbeKey } from "../endpoint/agent-gateway.js";
import { type AffectedProduct, componentMatchConfidence, satisfiesVersion } from "./sbom-matcher.js";

export type ProbeScalar = string | number | boolean | null;
export type ProbeParams = Record<string, ProbeScalar>;

export const ALLOWED_PROBE_KEYS = new Set<ProbeKey>([
	"process_cmdlines",
	"service_version",
	"config_grep",
	"port_listen_check",
	"software_inventory_search",
	"config_audit",
	"file_indicator_check",
]);

export const ALLOWED_SERVICE_ALIASES = new Set([
	"os",
	"kernel",
	"windows_kb",
	"nginx",
	"openresty",
	"apache2",
	"httpd",
	"tomcat",
	"iis",
	"jetty",
	"weblogic",
	"tongweb",
	"openssh",
	"sshd",
	"openssl",
	"glibc",
	"redis",
	"memcached",
	"mysql",
	"mariadb",
	"postgresql",
	"mongodb",
	"elasticsearch",
	"kafka",
	"rabbitmq",
	"nacos",
	"zookeeper",
	"etcd",
	"minio",
	"java",
	"python",
	"node",
	"php",
	"ruby",
	"go",
	"dotnet",
	"docker",
	"containerd",
	"kubelet",
	"haproxy",
	"caddy",
	"traefik",
	"grafana",
	"prometheus",
	"git",
	"curl",
	"sudo",
]);

export const ALLOWED_CONFIG_GREP_ALIASES = new Set([
	"os-release",
	"proc-version",
	"os-version",
	"sshd-config",
	"nginx-conf",
	"sysctl-conf",
	"iis-version",
]);

export const ALLOWED_FILE_ROOTS = new Set([
	"full_disk",
	"webroot",
	"opt",
	"usr_local",
	"app",
	"etc",
	"java_libs",
	"running_apps",
	"program_files",
]);

const DENIED_SECRET_PATTERN =
	/(^|[\\/._-])(shadow|gshadow|id_rsa|id_ed25519|id_ecdsa|id_dsa|htpasswd|netrc|pgpass|credentials?|secrets?|master\.key|private|ntds\.dit|sam|security|truststore|keytab|wallet)([\\/._-]|$)|\.(key|pem|pfx|p12|p8|ppk|jks|keystore|kdbx|kdb|keytab|env)$/i;
const SAFE_CONFIG_TARGET = /^[A-Za-z0-9._-]{1,128}$/;
const SAFE_FILENAME_GLOB = /^[A-Za-z0-9._*? -]{1,128}$/;

function hasBackreference(pattern: string): boolean {
	for (let i = 0; i < pattern.length - 1; i += 1) {
		if (pattern[i] === "\\") {
			const next = pattern[i + 1] ?? "";
			if (next >= "1" && next <= "9") return true;
			i += 1; // skip escaped char (handles \\1 as literal backslash + '1')
		}
	}
	return false;
}

function hasCatastrophicQuantifier(pattern: string): boolean {
	// Reject nested quantifiers such as (a+)+, (a*)*, ([a-z]+){2,}, ((a+)b)+, or possessive quantifiers (a++)
	if (/[+*?]\+|\*\+|\+\*/.test(pattern)) return true;
	const groupHasQuantifier: boolean[] = [];
	let inCharClass = false;
	for (let i = 0; i < pattern.length; i += 1) {
		const ch = pattern[i] ?? "";
		if (ch === "\\") {
			i += 1;
			continue;
		}
		if (inCharClass) {
			if (ch === "]") inCharClass = false;
			continue;
		}
		if (ch === "[") {
			inCharClass = true;
			continue;
		}
		if (ch === "(") {
			groupHasQuantifier.push(false);
			continue;
		}
		if (ch === ")") {
			const innerHadQuantifier = groupHasQuantifier.pop() ?? false;
			const next = pattern[i + 1] ?? "";
			const groupIsQuantified = next === "+" || next === "*" || next === "{";
			if (innerHadQuantifier && groupIsQuantified) return true;
			if (groupHasQuantifier.length > 0 && (innerHadQuantifier || groupIsQuantified)) {
				groupHasQuantifier[groupHasQuantifier.length - 1] = true;
			}
			continue;
		}
		if ((ch === "+" || ch === "*" || ch === "{") && groupHasQuantifier.length > 0) {
			groupHasQuantifier[groupHasQuantifier.length - 1] = true;
		}
	}
	return false;
}

function isValidRegex(pattern: string): boolean {
	if (!pattern || pattern.length > 128) return false;
	// Reject non-RE2 constructs (lookarounds, atomic groups, JS named groups, backreferences) & ReDoS nested quantifiers
	if (/\(\?[=!<>]/.test(pattern)) return false;
	if (hasBackreference(pattern)) return false;
	if (hasCatastrophicQuantifier(pattern)) return false;
	try {
		new RegExp(pattern);
		return true;
	} catch {
		return false;
	}
}

/** Validate a probeKey + params pair strictly against the Go Agent allowlist. */
export function validateProbeSpec(probeKey: string | null | undefined, params: unknown): ProbeParams | null {
	if (!probeKey || !ALLOWED_PROBE_KEYS.has(probeKey as ProbeKey)) return null;
	if (!params || typeof params !== "object" || Array.isArray(params)) return null;
	const entries = Object.entries(params as Record<string, unknown>);
	if (entries.length > 32) return null;
	for (const [k, v] of entries) {
		if (!/^[A-Za-z0-9_.:-]{1,160}$/.test(k)) return null;
		if (
			!(
				v === null ||
				typeof v === "boolean" ||
				(typeof v === "number" && Number.isSafeInteger(v)) ||
				(typeof v === "string" && v.length <= 2048)
			)
		) {
			return null;
		}
	}
	const record = params as ProbeParams;
	const names = Object.keys(record);
	switch (probeKey as ProbeKey) {
		case "process_cmdlines":
			if (names.length === 0) return record;
			if (
				names.length === 1 &&
				names[0] === "filter" &&
				typeof record.filter === "string" &&
				isValidRegex(record.filter)
			)
				return record;
			return null;
		case "service_version":
			if (
				names.length === 1 &&
				names[0] === "service" &&
				typeof record.service === "string" &&
				ALLOWED_SERVICE_ALIASES.has(record.service)
			)
				return record;
			return null;
		case "config_grep":
			if (
				names.length === 2 &&
				typeof record.config === "string" &&
				ALLOWED_CONFIG_GREP_ALIASES.has(record.config) &&
				typeof record.pattern === "string" &&
				isValidRegex(record.pattern)
			)
				return record;
			return null;
		case "port_listen_check":
			for (const name of names) {
				if (name !== "port" && name !== "publicOnly") return null;
			}
			if (record.port !== undefined) {
				if (
					typeof record.port !== "number" ||
					!Number.isSafeInteger(record.port) ||
					record.port < 1 ||
					record.port > 65535
				)
					return null;
			}
			if (record.publicOnly !== undefined && typeof record.publicOnly !== "boolean") return null;
			return record;
		case "software_inventory_search":
			for (const name of names) {
				if (name !== "query" && name !== "includeKb") return null;
			}
			if (typeof record.query !== "string" || record.query.trim().length === 0 || record.query.length > 256)
				return null;
			if (record.includeKb !== undefined && typeof record.includeKb !== "boolean") return null;
			return record;
		case "config_audit":
			for (const name of names) {
				if (name !== "target" && name !== "pattern" && name !== "expect") return null;
			}
			if (
				typeof record.target !== "string" ||
				!SAFE_CONFIG_TARGET.test(record.target) ||
				record.target.includes("..") ||
				DENIED_SECRET_PATTERN.test(record.target)
			)
				return null;
			if (typeof record.pattern !== "string" || !isValidRegex(record.pattern)) return null;
			if (
				record.expect !== undefined &&
				record.expect !== "must_match" &&
				record.expect !== "must_not_match" &&
				record.expect !== "report_only"
			)
				return null;
			return record;
		case "file_indicator_check":
			for (const name of names) {
				if (name !== "root" && name !== "filename" && name !== "contentPattern" && name !== "maxDepth") return null;
			}
			if (typeof record.root !== "string" || !ALLOWED_FILE_ROOTS.has(record.root)) return null;
			if (
				typeof record.filename !== "string" ||
				!SAFE_FILENAME_GLOB.test(record.filename) ||
				record.filename.includes("..") ||
				DENIED_SECRET_PATTERN.test(record.filename)
			)
				return null;
			if (
				record.contentPattern !== undefined &&
				(typeof record.contentPattern !== "string" || !isValidRegex(record.contentPattern))
			)
				return null;
			if (
				record.maxDepth !== undefined &&
				(typeof record.maxDepth !== "number" ||
					!Number.isSafeInteger(record.maxDepth) ||
					record.maxDepth < 1 ||
					record.maxDepth > 32)
			)
				return null;
			return record;
	}
}

export interface CompiledProbePlan {
	probeKey: ProbeKey;
	probeParams: ProbeParams;
}

const SERVICE_KEYWORDS: Array<[RegExp, string]> = [
	[/\bopenresty\b/i, "openresty"],
	[/\bnginx\b/i, "nginx"],
	[/\b(?:apache\s*httpd|httpd|apache2|apache\s+http\s+server)\b/i, "httpd"],
	[/\b(?:apache[-_\s]?tomcat|tomcat)\b/i, "tomcat"],
	[/\biis\b|internet\s+information\s+services/i, "iis"],
	[/\bopenssh\b|\bsshd\b/i, "openssh"],
	[/\bopenssl\b/i, "openssl"],
	[/\bglibc\b|\blibc6\b/i, "glibc"],
	[/\bredis\b/i, "redis"],
	[/\bmemcached\b/i, "memcached"],
	[/\bmariadb\b/i, "mariadb"],
	[/\bmysql\b/i, "mysql"],
	[/\bpostgres(?:ql)?\b/i, "postgresql"],
	[/\bmongodb\b|\bmongod\b/i, "mongodb"],
	[/\belasticsearch\b/i, "elasticsearch"],
	[/\bkafka\b/i, "kafka"],
	[/\brabbitmq\b/i, "rabbitmq"],
	[/\bnacos\b/i, "nacos"],
	[/\bzookeeper\b/i, "zookeeper"],
	[/\betcd\b/i, "etcd"],
	[/\bminio\b/i, "minio"],
	[/\bweblogic\b/i, "weblogic"],
	[/\btongweb\b|东方通/i, "tongweb"],
	[/\bjetty\b/i, "jetty"],
	[/\bdocker\b/i, "docker"],
	[/\bcontainerd\b/i, "containerd"],
	[/\bkubelet\b|\bkubernetes\b|\bk8s\b/i, "kubelet"],
	[/\bhaproxy\b/i, "haproxy"],
	[/\bcaddy\b/i, "caddy"],
	[/\btraefik\b/i, "traefik"],
	[/\bgrafana\b/i, "grafana"],
	[/\bprometheus\b/i, "prometheus"],
	[/\b(?:linux\s*kernel|内核)\b/i, "kernel"],
];

const CONFIG_AUDIT_HEURISTICS: Array<{
	match: RegExp;
	target: string;
	pattern: string;
	expect: "must_match" | "must_not_match";
}> = [
	{
		match: /PermitRootLogin|禁止\s*root\s*(?:直接|远程)?登录|root\s*ssh/i,
		target: "sshd",
		pattern: "^\\s*PermitRootLogin\\s+no\\b",
		expect: "must_match",
	},
	{
		match: /PasswordAuthentication|禁止(?:ssh)?密码登录|仅允许密钥登录/i,
		target: "sshd",
		pattern: "^\\s*PasswordAuthentication\\s+no\\b",
		expect: "must_match",
	},
	{
		match: /server_tokens|隐藏\s*nginx\s*版本|关闭版本号显示/i,
		target: "nginx",
		pattern: "server_tokens\\s+off",
		expect: "must_match",
	},
	{
		match: /autoindex\s+on|目录遍历|目录列表|关闭\s*autoindex/i,
		target: "nginx",
		pattern: "^\\s*autoindex\\s+on\\b",
		expect: "must_not_match",
	},
	{
		match: /redis.*(?:requirepass|空口令|未授权|密码认证)|(?:requirepass|空口令|未授权).*redis/i,
		target: "redis",
		pattern: "^\\s*requirepass\\s+\\S+",
		expect: "must_match",
	},
	{
		match: /redis.*(?:bind\s+0\.0\.0\.0|protected-mode\s+no)|protected-mode\s+no/i,
		target: "redis",
		pattern: "^\\s*(?:bind\\s+0\\.0\\.0\\.0|protected-mode\\s+no)\\b",
		expect: "must_not_match",
	},
	{
		match: /tomcat.*readonly\s*=?\s*false|CVE-2025-24813|DefaultServlet.*readonly/i,
		target: "tomcat",
		pattern: "readonly\\s*</param-name>\\s*<param-value>\\s*false",
		expect: "must_not_match",
	},
	{
		match: /TLSv1(?:\.0|\.1)?|禁用弱\s*TLS|SSLv[23]/i,
		target: "nginx",
		pattern: "ssl_protocols.*(?:SSLv2|SSLv3|TLSv1(?:\\s|;|\\.0|\\.1))",
		expect: "must_not_match",
	},
	{
		match: /actuator|management\.endpoints\.web\.exposure\.include\s*=\s*\*/i,
		target: "application.yml",
		pattern: "exposure[\\s\\S]{0,60}\\*",
		expect: "must_not_match",
	},
	{
		match: /docker.*insecure-registries|daemon\.json/i,
		target: "docker",
		pattern: "insecure-registries",
		expect: "must_not_match",
	},
];

/**
 * Automatically compile ANY Word/PDF checklist requirement into a safe, strictly-validated
 * read-only Agent check plan so the server can inspect hosts without ever updating the Agent.
 */
export function compileChecklistProbePlan(
	item: {
		title: string;
		category: string;
		requirement: string;
		fillGuide: string;
		suggestedProbeKey?: string | undefined;
		suggestedProbeParams?: Record<string, ProbeScalar> | undefined;
	},
	affectedProducts: readonly AffectedProduct[],
): CompiledProbePlan | null {
	// 1. Honor valid AI-emitted probeKey + probeParams first.
	if (item.suggestedProbeKey && item.suggestedProbeParams) {
		const valid = validateProbeSpec(item.suggestedProbeKey, item.suggestedProbeParams);
		if (valid) {
			return { probeKey: item.suggestedProbeKey as ProbeKey, probeParams: valid };
		}
	}

	const combined = `${item.title}\n${item.category}\n${item.requirement}\n${item.fillGuide}`;

	// 2. Windows KB patch requirement -> software_inventory_search with includeKb=true.
	const kbMatches = [...new Set((combined.match(/\bKB\d{6,8}\b/gi) ?? []).map((s) => s.toUpperCase()))];
	if (kbMatches.length > 0) {
		return {
			probeKey: "software_inventory_search",
			probeParams: { query: kbMatches.slice(0, 6).join(","), includeKb: true },
		};
	}

	// 3. Explicit configuration / baseline rules -> config_audit.
	for (const rule of CONFIG_AUDIT_HEURISTICS) {
		if (rule.match.test(combined)) {
			const params: ProbeParams = { target: rule.target, pattern: rule.pattern, expect: rule.expect };
			if (validateProbeSpec("config_audit", params)) {
				return { probeKey: "config_audit", probeParams: params };
			}
		}
	}

	// 4. High-risk port exposure check -> port_listen_check.
	const portHint = /(?:端口|port|监听|暴露|开放)\s*[:：]?\s*(\d{2,5})\b|\b(\d{2,5})\s*(?:端口|\/tcp|\/udp)/i.exec(
		combined,
	);
	if (portHint && /端口|监听|暴露|开放|port|listen/i.test(combined)) {
		const port = Number(portHint[1] ?? portHint[2]);
		if (Number.isSafeInteger(port) && port >= 1 && port <= 65535) {
			const publicOnly = /公网|全网|0\.0\.0\.0|对外暴露|未授权访问/i.test(combined);
			return {
				probeKey: "port_listen_check",
				probeParams: publicOnly ? { port, publicOnly: true } : { port },
			};
		}
	}

	// 5. Explicit vulnerable file / JSP / WAR / OA file indicator check -> file_indicator_check.
	const fileMatch = /\b([A-Za-z0-9._*-]{2,64}\.(?:jsp|jspx|php|war|jar|xml|conf|properties|yml|yaml|dll|so))\b/i.exec(
		combined,
	);
	if (
		fileMatch?.[1] &&
		/文件|路径|存在|接口|后门|补丁|webshell|目录|部署|file|indicator/i.test(combined) &&
		!DENIED_SECRET_PATTERN.test(fileMatch[1])
	) {
		const filename = fileMatch[1];
		// Default to EDR-grade full-disk silent scanning so arbitrary custom paths across
		// thousands of heterogeneous enterprise servers are never missed.
		const params: ProbeParams = { root: "full_disk", filename, maxDepth: 24 };
		if (validateProbeSpec("file_indicator_check", params)) {
			return { probeKey: "file_indicator_check", probeParams: params };
		}
	}

	// 6. Specific dangerous process / JVM flag check -> process_cmdlines with RE2 filter.
	const jvmFlag = /(-D[A-Za-z0-9._-]+=[A-Za-z0-9._-]+|--[a-z0-9-]{4,40})/.exec(combined);
	if (jvmFlag?.[1] && /进程|命令行|启动参数|jvm|process|cmdline/i.test(combined)) {
		const safeFilter = jvmFlag[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
		if (validateProbeSpec("process_cmdlines", { filter: safeFilter })) {
			return { probeKey: "process_cmdlines", probeParams: { filter: safeFilter } };
		}
	}

	// 7. ANY software, middleware, framework, OA, library, or OS/kernel version check ->
	//    Prefer universal `software_inventory_search` covering all 8 live layers (zero agent update needed!).
	const searchTerms: string[] = [];
	const seen = new Set<string>();
	const pushTerm = (term: string) => {
		const clean = term.trim().slice(0, 60);
		if (!clean || clean.length < 2) return;
		const key = clean.toLowerCase();
		if (seen.has(key) || searchTerms.length >= 6) return;
		seen.add(key);
		searchTerms.push(clean);
	};
	for (const product of affectedProducts) {
		const pLower = product.name.toLowerCase();
		if (
			combined.toLowerCase().includes(pLower) ||
			(product.keywords ?? []).some((kw) => combined.toLowerCase().includes(kw.toLowerCase())) ||
			affectedProducts.length === 1
		) {
			pushTerm(product.name);
			for (const kw of product.keywords ?? []) pushTerm(kw);
		}
	}
	for (const [pattern, alias] of SERVICE_KEYWORDS) {
		if (pattern.test(combined)) {
			pushTerm(alias);
		}
	}
	if (searchTerms.length > 0) {
		const query = searchTerms.join(",").slice(0, 250);
		const wantsKb = /windows|补丁|hotfix|kb\d+/i.test(combined);
		// If the AI specifically requested `service_version` for a single known service AND there are no extra framework keywords:
		if (
			item.suggestedProbeKey === "service_version" &&
			searchTerms.length === 1 &&
			ALLOWED_SERVICE_ALIASES.has(searchTerms[0] ?? "")
		) {
			return { probeKey: "service_version", probeParams: { service: searchTerms[0] ?? "os" } };
		}
		return {
			probeKey: "software_inventory_search",
			probeParams: wantsKb ? { query, includeKb: true } : { query },
		};
	}

	// 8. If suggestedProbeKey is `process_cmdlines` or `port_listen_check` without params, preserve it safely.
	if (item.suggestedProbeKey === "process_cmdlines") {
		return { probeKey: "process_cmdlines", probeParams: {} };
	}
	if (item.suggestedProbeKey === "port_listen_check") {
		return { probeKey: "port_listen_check", probeParams: {} };
	}
	return null;
}

export interface ProbeEvaluationResult {
	verdict: "hit" | "clear" | "na";
	summary: string;
	matchedComponents: Array<{
		ecosystem: string;
		name: string;
		version: string;
		installPath?: string;
	}>;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}
function cleanAgentString(value: unknown, maxLen: number): string {
	if (typeof value !== "string") return "";
	let out = "";
	for (let i = 0; i < value.length && out.length < maxLen; i += 1) {
		const code = value.charCodeAt(i);
		out += code < 32 || code === 127 ? " " : (value[i] ?? "");
	}
	return out.trim();
}
const MAX_EVAL_MATCHES = 500;
const MAX_EVAL_FINDINGS = 100;

/**
 * Automatically evaluate a read-only Agent probe response against the Word/PDF
 * notice's affected products / compliance requirements.
 */
export function evaluateAgentProbeCompliance(options: {
	probeKey: ProbeKey;
	params: ProbeParams;
	rawOutput: string;
	affectedProducts: readonly AffectedProduct[];
	requirement?: string;
}): ProbeEvaluationResult {
	const { probeKey, params, rawOutput, affectedProducts } = options;
	const trimmed = rawOutput.trim();

	if (probeKey === "software_inventory_search") {
		let rawParsed: unknown;
		try {
			rawParsed = JSON.parse(trimmed) as unknown;
		} catch {
			return { verdict: "na", summary: `UNASSESSED_COLLECTED:${trimmed.slice(0, 4000)}`, matchedComponents: [] };
		}
		if (!isPlainRecord(rawParsed)) {
			return { verdict: "na", summary: `UNASSESSED_COLLECTED:${trimmed.slice(0, 4000)}`, matchedComponents: [] };
		}
		const rawMatches = Array.isArray(rawParsed.matches) ? rawParsed.matches.slice(0, MAX_EVAL_MATCHES) : [];
		const matches = rawMatches.filter(isPlainRecord).map((m) => ({
			Ecosystem: cleanAgentString(m.Ecosystem, 64),
			Name: cleanAgentString(m.Name, 256),
			Version: cleanAgentString(m.Version, 128),
			InstallPath: cleanAgentString(m.InstallPath, 512),
		}));
		const keywords = Array.isArray(rawParsed.keywords)
			? rawParsed.keywords
					.slice(0, 32)
					.map((kw) => cleanAgentString(kw, 128))
					.filter(Boolean)
			: [];
		const windowsKbsChecked = rawParsed.windowsKbsChecked === true;

		// Windows KB hotfix compliance check
		const queriedKbs = keywords.filter((kw) => /^kb\d{6,8}$/i.test(kw)).map((kw) => kw.toUpperCase());
		if (queriedKbs.length > 0) {
			const installedKbs = new Set(
				matches.filter((m) => m.Ecosystem === "windows_kb" && m.Name).map((m) => m.Name.toUpperCase()),
			);
			const missing = queriedKbs.filter((kb) => !installedKbs.has(kb));
			if (windowsKbsChecked) {
				if (missing.length > 0) {
					return {
						verdict: "hit",
						summary: `不符合文档规定：目标 Windows 主机缺少安全补丁 ${missing.join("、")}（已核验系统补丁库）`,
						matchedComponents: missing.map((kb) => ({ ecosystem: "windows_kb", name: kb, version: "missing" })),
					};
				}
				return {
					verdict: "clear",
					summary: `符合文档规定：目标主机已安装要求的安全补丁 ${queriedKbs.join("、")}`,
					matchedComponents: [],
				};
			}
		}

		if (matches.length === 0) {
			return {
				verdict: "clear",
				summary: `符合文档规定：实时全维度检索关键词 [${keywords.join(", ")}] 未发现受影响的软件/中间件/框架`,
				matchedComponents: [],
			};
		}

		// Check discovered versions against notice affectedProducts version constraints
		const vulnerableHits: Array<{
			ecosystem: string;
			name: string;
			version: string;
			installPath?: string;
			rule: string;
		}> = [];
		const safeObserved: string[] = [];
		const unversionedHits: Array<{ ecosystem: string; name: string; version: string; installPath?: string }> = [];

		for (const item of matches) {
			const compName = item.Name ?? "";
			const compVer = item.Version ?? "";
			const compEco = item.Ecosystem ?? "other";
			const compPath = item.InstallPath ?? "";
			if (!compName) continue;

			if (affectedProducts.length === 0) {
				unversionedHits.push({
					ecosystem: compEco,
					name: compName,
					version: compVer || "unknown",
					...(compPath ? { installPath: compPath } : {}),
				});
				continue;
			}

			let matchedAnyProduct = false;
			let isVulnerable = false;
			for (const product of affectedProducts) {
				const confidence = componentMatchConfidence(
					{ name: compName, version: compVer, purl: "", cpe: "", ecosystem: compEco },
					product,
				);
				if (confidence !== null) {
					matchedAnyProduct = true;
					isVulnerable = true;
					vulnerableHits.push({
						ecosystem: compEco,
						name: compName,
						version: compVer,
						...(compPath ? { installPath: compPath } : {}),
						rule: product.versionConstraint ? `${product.name} ${product.versionConstraint}` : product.name,
					});
					break;
				}
				// Check if name matches product but version is SAFE (outside constraint)
				const { versionConstraint: _vc, ...nameOnlyProduct } = product;
				const nameOnlyConfidence = componentMatchConfidence(
					{ name: compName, version: compVer, purl: "", cpe: "", ecosystem: compEco },
					nameOnlyProduct,
				);
				if (nameOnlyConfidence !== null && product.versionConstraint) {
					matchedAnyProduct = true;
					const sat = compVer ? satisfiesVersion(compEco, compVer, product.versionConstraint) : null;
					if (sat === false) {
						safeObserved.push(`${compName}@${compVer}${compPath ? ` (${compPath})` : ""}`);
					} else if (sat === null) {
						unversionedHits.push({
							ecosystem: compEco,
							name: compName,
							version: compVer || "unknown",
							...(compPath ? { installPath: compPath } : {}),
						});
					}
				}
			}
			if (
				!matchedAnyProduct &&
				!isVulnerable &&
				(compVer === "running" || compVer === "present" || compVer === "shaded-detected")
			) {
				unversionedHits.push({
					ecosystem: compEco,
					name: compName,
					version: compVer,
					...(compPath ? { installPath: compPath } : {}),
				});
			}
		}

		if (vulnerableHits.length > 0) {
			const detail = vulnerableHits
				.slice(0, 8)
				.map((h) => `${h.name}@${h.version}${h.installPath ? ` [${h.installPath}]` : ""} (触发规则: ${h.rule})`)
				.join("；");
			return {
				verdict: "hit",
				summary: `不符合文档规定：实时核查发现 ${vulnerableHits.length} 项受影响版本 — ${detail}`,
				matchedComponents: vulnerableHits.map(({ ecosystem, name, version, installPath }) => ({
					ecosystem,
					name,
					version,
					...(installPath ? { installPath } : {}),
				})),
			};
		}
		if (safeObserved.length > 0 && unversionedHits.length === 0) {
			return {
				verdict: "clear",
				summary: `符合文档规定：检测到已安装安全版本 ${safeObserved.slice(0, 6).join("、")}，不在通报受影响版本范围内`,
				matchedComponents: [],
			};
		}
		if (unversionedHits.length > 0) {
			const detail = unversionedHits
				.slice(0, 6)
				.map((h) => `${h.name}@${h.version}${h.installPath ? ` [${h.installPath}]` : ""}`)
				.join("；");
			return {
				verdict: "hit",
				summary: `检测到目标软件/运行实例（需结合版本号确认是否受影响）：${detail}`,
				matchedComponents: unversionedHits,
			};
		}
		return {
			verdict: "clear",
			summary: `符合文档规定：实时检索到的相关组件均未命中受影响版本条件`,
			matchedComponents: [],
		};
	}

	if (probeKey === "config_audit") {
		let rawParsed: unknown;
		try {
			rawParsed = JSON.parse(trimmed) as unknown;
		} catch {
			return { verdict: "na", summary: `UNASSESSED_COLLECTED:${trimmed.slice(0, 4000)}`, matchedComponents: [] };
		}
		if (!isPlainRecord(rawParsed)) {
			return { verdict: "na", summary: `UNASSESSED_COLLECTED:${trimmed.slice(0, 4000)}`, matchedComponents: [] };
		}
		const target = cleanAgentString(rawParsed.target, 128) || String(params.target ?? "");
		const status = typeof rawParsed.status === "string" ? rawParsed.status : "";
		const filesChecked =
			typeof rawParsed.filesChecked === "number" &&
			Number.isSafeInteger(rawParsed.filesChecked) &&
			rawParsed.filesChecked >= 0
				? rawParsed.filesChecked
				: 0;
		const totalMatches =
			typeof rawParsed.totalMatches === "number" &&
			Number.isSafeInteger(rawParsed.totalMatches) &&
			rawParsed.totalMatches >= 0
				? rawParsed.totalMatches
				: 0;
		const findings = Array.isArray(rawParsed.findings)
			? rawParsed.findings.slice(0, MAX_EVAL_FINDINGS).filter(isPlainRecord)
			: [];
		const snippets = findings
			.flatMap((f) => {
				const path = cleanAgentString(f.path, 256) || target;
				const lines = Array.isArray(f.matchedLines) ? f.matchedLines.slice(0, 20) : [];
				return lines
					.map((line) => cleanAgentString(line, 256))
					.filter(Boolean)
					.map((line) => `${path}: ${line}`);
			})
			.slice(0, 5)
			.join(" | ");
		if (status === "non_compliant") {
			return {
				verdict: "hit",
				summary: `不符合文档配置规定：目标 [${target}] 配置核查不合规（已检查 ${filesChecked} 个文件，命中 ${totalMatches} 处）${snippets ? `；关键配置：${snippets}` : ""}`,
				matchedComponents: [],
			};
		}
		if (status === "compliant") {
			return {
				verdict: "clear",
				summary: `符合文档配置规定：目标 [${target}] 配置已满足基线要求（已检查 ${filesChecked} 个文件）${snippets ? `；依据：${snippets}` : ""}`,
				matchedComponents: [],
			};
		}
		if (status === "not_found") {
			return {
				verdict: "na",
				summary: `未在主机发现目标配置文件 [${target}]，请结合业务部署形态确认是否适用`,
				matchedComponents: [],
			};
		}
		return {
			verdict: "na",
			summary: `UNASSESSED_COLLECTED:${trimmed.slice(0, 4000)}`,
			matchedComponents: [],
		};
	}

	if (probeKey === "file_indicator_check") {
		let rawParsed: unknown;
		try {
			rawParsed = JSON.parse(trimmed) as unknown;
		} catch {
			return { verdict: "na", summary: `UNASSESSED_COLLECTED:${trimmed.slice(0, 4000)}`, matchedComponents: [] };
		}
		if (!isPlainRecord(rawParsed)) {
			return { verdict: "na", summary: `UNASSESSED_COLLECTED:${trimmed.slice(0, 4000)}`, matchedComponents: [] };
		}
		const root = cleanAgentString(rawParsed.root, 64) || String(params.root ?? "");
		const filename = cleanAgentString(rawParsed.filename, 128) || String(params.filename ?? "");
		const count =
			typeof rawParsed.matchCount === "number" &&
			Number.isSafeInteger(rawParsed.matchCount) &&
			rawParsed.matchCount >= 0
				? rawParsed.matchCount
				: 0;
		const rawFileMatches = Array.isArray(rawParsed.matches)
			? rawParsed.matches.slice(0, MAX_EVAL_FINDINGS).filter(isPlainRecord)
			: [];
		if (count > 0 || rawFileMatches.length > 0) {
			const effectiveCount = Math.max(count, rawFileMatches.length);
			const paths = rawFileMatches
				.slice(0, 6)
				.map((m) => {
					const path = cleanAgentString(m.path, 256);
					const jars = Array.isArray(m.jarComponents)
						? m.jarComponents
								.slice(0, 16)
								.map((j) => cleanAgentString(j, 128))
								.filter(Boolean)
						: [];
					return `${path}${jars.length ? ` (${jars.join(", ")})` : ""}`;
				})
				.filter(Boolean)
				.join("；");
			return {
				verdict: "hit",
				summary: `不符合文档规定：在 [${root}] 下发现 ${effectiveCount} 处匹配特征文件 [${filename}] — ${paths}`,
				matchedComponents: [],
			};
		}
		return {
			verdict: "clear",
			summary: `符合文档规定：在 [${root}] 下未发现匹配特征文件 [${filename}]`,
			matchedComponents: [],
		};
	}

	if (probeKey === "port_listen_check" && typeof params.port === "number") {
		if (trimmed.length > 0) {
			const firstLine = trimmed.split(/\r?\n/)[0]?.trim() ?? "";
			return {
				verdict: "hit",
				summary: `不符合文档规定：检测到端口 ${params.port} 处于${params.publicOnly ? "对外暴露" : ""}监听状态（${firstLine.slice(0, 180)}）`,
				matchedComponents: [],
			};
		}
		return {
			verdict: "clear",
			summary: `符合文档规定：端口 ${params.port} 未处于${params.publicOnly ? "对外暴露" : ""}监听状态`,
			matchedComponents: [],
		};
	}

	if (probeKey === "process_cmdlines" && typeof params.filter === "string" && params.filter.length > 0) {
		if (trimmed.length > 0) {
			const preview = trimmed.split(/\r?\n/).slice(0, 3).join(" | ").slice(0, 400);
			return {
				verdict: "hit",
				summary: `不符合文档规定：检测到匹配条件 [${params.filter}] 的运行进程/启动参数 — ${preview}`,
				matchedComponents: [],
			};
		}
		return {
			verdict: "clear",
			summary: `符合文档规定：未检测到匹配条件 [${params.filter}] 的运行进程或危险参数`,
			matchedComponents: [],
		};
	}

	if (probeKey === "service_version" && typeof params.service === "string" && affectedProducts.length > 0) {
		const service = params.service;
		if (/not installed|not found|not applicable/i.test(trimmed)) {
			return {
				verdict: "clear",
				summary: `符合文档规定：目标主机未安装服务 ${service}`,
				matchedComponents: [],
			};
		}
		const verMatch =
			/(?:nginx|openresty|Apache|OpenSSH[_-]|OpenSSL\s+|Ver\s+|v=|version\s+"|go)([0-9]+(?:\.[0-9]+){1,3}(?:p[0-9]+|[a-z])?)/i.exec(
				trimmed,
			) ?? /\bv?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[._-][A-Za-z0-9]+)?)\b/.exec(trimmed);
		if (verMatch?.[1]) {
			const observedVer = verMatch[1];
			for (const product of affectedProducts) {
				if (
					componentMatchConfidence(
						{ name: service, version: observedVer, purl: "", cpe: "", ecosystem: "middleware" },
						product,
					) !== null
				) {
					return {
						verdict: "hit",
						summary: `不符合文档规定：实时探测到 ${service}@${observedVer} 命中受影响规则 ${product.name} ${product.versionConstraint ?? ""}`,
						matchedComponents: [{ ecosystem: "middleware", name: service, version: observedVer }],
					};
				}
				const { versionConstraint: _svc, ...nameOnlyProduct } = product;
				const nameOnly = componentMatchConfidence(
					{ name: service, version: observedVer, purl: "", cpe: "", ecosystem: "middleware" },
					nameOnlyProduct,
				);
				if (nameOnly !== null && product.versionConstraint) {
					const sat = satisfiesVersion("middleware", observedVer, product.versionConstraint);
					if (sat === false) {
						return {
							verdict: "clear",
							summary: `符合文档规定：实时探测到 ${service}@${observedVer}，不在受影响版本范围 (${product.versionConstraint}) 内`,
							matchedComponents: [],
						};
					}
				}
			}
		}
	}

	return {
		verdict: "na",
		summary: `UNASSESSED_COLLECTED:${trimmed.slice(0, 64 * 1024)}`,
		matchedComponents: [],
	};
}
