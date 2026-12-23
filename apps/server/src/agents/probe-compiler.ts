/**
 * Declarative, zero-upgrade CVE/CNVD probe compiler, parameter validator, and
 * automated compliance evaluator shared across notice extraction, campaign dispatch,
 * and server-driven auto-inspection.
 */
import { createHash } from "node:crypto";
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
	"readonly_command",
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
	// Live zero-downtime framework aliases
	"spring-boot",
	"spring-framework",
	"springframework",
	"struts2",
	"shiro",
	"fastjson",
	"log4j2",
	"jackson",
	"undertow",
	"druid",
	"mybatis",
	"django",
	"flask",
	"fastapi",
	"express",
	"nextjs",
	"nuxtjs",
	"vue",
	"react",
	"thinkphp",
	"laravel",
	"symfony",
	"wordpress",
	"aspnetcore",
	"gin",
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
const SAFE_PACKAGE_SUBJECT = /^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$/;
const SAFE_CONFIG_FILENAME =
	/^(?:[A-Za-z0-9][A-Za-z0-9._ -]{0,127}\.(?:conf|cfg|ini|xml|yml|yaml|properties|txt|json|toml|config|defs)|os-release|sshd_config)$/i;

function isAllowedCommandFile(subject: string): boolean {
	if (
		subject.length > 512 ||
		subject.includes("..") ||
		[...subject].some((char) => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127) ||
		/[<>|;&`$%]/.test(subject) ||
		DENIED_SECRET_PATTERN.test(subject)
	)
		return false;
	if (
		subject.includes("//") ||
		subject.includes("\\\\") ||
		subject.split(/[\\/]/).some((part) => part === "." || part === "..")
	)
		return false;
	const linuxRoots = ["/etc", "/opt", "/srv", "/usr/local", "/var/www"];
	const linux = linuxRoots.some((root) => subject.startsWith(`${root}/`));
	const windowsRoots = ["C:\\ProgramData", "C:\\Program Files", "C:\\Program Files (x86)"];
	const windows = windowsRoots.some((root) => subject.toLowerCase().startsWith(`${root.toLowerCase()}\\`));
	if (!linux && !windows) return false;
	return SAFE_CONFIG_FILENAME.test(subject.split(/[\\/]/).at(-1) ?? "");
}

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
		case "readonly_command":
			if (record.commandId === "package_version") {
				return names.length === 2 &&
					names.includes("subject") &&
					typeof record.subject === "string" &&
					SAFE_PACKAGE_SUBJECT.test(record.subject) &&
					!record.subject.includes("..")
					? record
					: null;
			}
			if (record.commandId === "file_grep") {
				if (names.some((name) => !["commandId", "subject", "pattern", "expect"].includes(name))) return null;
				if (typeof record.subject !== "string" || !isAllowedCommandFile(record.subject)) return null;
				if (typeof record.pattern !== "string" || !isValidRegex(record.pattern)) return null;
				if (
					record.expect !== undefined &&
					!["must_match", "must_not_match", "report_only"].includes(String(record.expect))
				)
					return null;
				return record;
			}
			return null;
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
	[/\bspring[\s-]?boot\b/i, "spring-boot"],
	[/\bspring[\s-]?(?:framework|webmvc|core)\b/i, "spring-framework"],
	[/\bstruts\s*2\b/i, "struts2"],
	[/\b(?:apache\s+)?shiro\b/i, "shiro"],
	[/\bfastjson2?\b/i, "fastjson"],
	[/\blog4j\s*2?\b/i, "log4j2"],
	[/\bjackson(?:-databind)?\b/i, "jackson"],
	[/\bundertow\b/i, "undertow"],
	[/\bdruid\b/i, "druid"],
	[/\bmybatis\b/i, "mybatis"],
	[/\bdjango\b/i, "django"],
	[/\bflask\b/i, "flask"],
	[/\bfastapi\b/i, "fastapi"],
	[/\bexpress(?:\.js)?\b/i, "express"],
	[/\bnext\.?js\b/i, "nextjs"],
	[/\bnuxt\.?js\b/i, "nuxtjs"],
	[/\bthinkphp\b/i, "thinkphp"],
	[/\blaravel\b/i, "laravel"],
	[/\bsymfony\b/i, "symfony"],
	[/\bwordpress\b/i, "wordpress"],
	[/\basp\.?net\s*core\b|\baspnetcore\b/i, "aspnetcore"],
	[/\bgin-gonic\b/i, "gin"],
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
	const combined = `${item.title}\n${item.category}\n${item.requirement}\n${item.fillGuide}`;
	// A syntactically valid AI suggestion is not necessarily semantically
	// sufficient. A process-name/file-existence/OS-package probe cannot prove
	// the version loaded by a running framework. Route these requests through
	// PID-associated inventory evidence first, which remains NA until verified.
	const namedFrameworkInItem = hasFrameworkName({ query: combined }, []);
	if (
		(namedFrameworkInItem || (/框架|framework/i.test(combined) && hasFrameworkName({}, affectedProducts))) &&
		/(?:运行|版本|当前|runtime|running|loaded|version)/i.test(combined)
	) {
		const terms: string[] = [];
		const add = (term: string) => {
			const clean = term.trim().slice(0, 60);
			if (clean && !terms.some((prior) => prior.toLowerCase() === clean.toLowerCase()) && terms.length < 6) {
				terms.push(clean);
			}
		};
		for (const product of affectedProducts) {
			if (
				hasFrameworkName({ service: product.name }, []) &&
				(!namedFrameworkInItem ||
					[product.name, ...(product.keywords ?? [])].some((name) =>
						combined.toLowerCase().includes(name.toLowerCase()),
					))
			)
				add(product.name);
		}
		for (const [pattern, alias] of SERVICE_KEYWORDS) {
			if (RUNTIME_FRAMEWORK_NAMES.includes(alias) && pattern.test(combined)) add(alias);
		}
		for (const alias of RUNTIME_FRAMEWORK_NAMES) {
			if (new RegExp(`(?:^|[^a-z0-9])${alias}(?:$|[^a-z0-9])`, "i").test(combined)) add(alias);
		}
		const query = terms.join(",").slice(0, 250);
		if (validateProbeSpec("software_inventory_search", { query })) {
			return { probeKey: "software_inventory_search", probeParams: { query } };
		}
	}
	// 1. Honor valid AI-emitted probeKey + probeParams first.
	if (item.suggestedProbeKey && item.suggestedProbeParams) {
		const valid = validateProbeSpec(item.suggestedProbeKey, item.suggestedProbeParams);
		if (valid) {
			return { probeKey: item.suggestedProbeKey as ProbeKey, probeParams: valid };
		}
	}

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

function formatLiveProvenance(m: {
	RuntimeStatus?: string;
	PID?: number;
	ProcessName?: string;
	EvidenceSource?: string;
	ProcessIdentityVerified?: boolean;
}): string {
	const proc = m.PID ? `PID ${m.PID}${m.ProcessName ? `/${m.ProcessName}` : ""}` : m.ProcessName || "运行进程";
	const source = m.EvidenceSource ? `，来源 ${m.EvidenceSource}` : "";
	const identity = m.ProcessIdentityVerified ? "，PID 启动标识双读通过" : "，PID 启动标识未证实";
	if (m.RuntimeStatus === "running_live_verified")
		return `（${proc} 自报运行版本${source}${identity}；服务端未取得独立内存证明，仅供复核）`;
	if (m.RuntimeStatus === "running_artifact" || m.RuntimeStatus === "running_live")
		return `（${proc} 关联构件文件${source}${identity}；不等于进程内已加载版本）`;
	if (m.RuntimeStatus === "disk_static") return `（磁盘静态构件${source}）`;
	return "（来源未核实）";
}

const RUNTIME_FRAMEWORK_NAMES = [
	"spring-boot",
	"spring-framework",
	"spring-cloud",
	"spring-cloud-gateway",
	"spring-core",
	"spring-webmvc",
	"log4j",
	"log4j2",
	"log4j-core",
	"struts",
	"struts2",
	"shiro",
	"tomcat",
	"apache-tomcat",
	"jetty",
	"weblogic",
	"tongweb",
	"nacos",
	"kafka",
	"zookeeper",
	"undertow",
	"druid",
	"mybatis",
	"fastjson",
	"jackson",
	"django",
	"flask",
	"fastapi",
	"express",
	"next",
	"nextjs",
	"nuxt",
	"nuxtjs",
	"vue",
	"react",
	"thinkphp",
	"laravel",
	"symfony",
	"wordpress",
	"aspnetcore",
	"gin",
];

function hasFrameworkName(params: ProbeParams, affectedProducts: readonly AffectedProduct[]): boolean {
	const names = [params.service, params.query, ...affectedProducts.map((product) => product.name)]
		.filter((value): value is string => typeof value === "string")
		.join(" ")
		.toLowerCase()
		.replace(/\bspring[\s._-]+boot\b/g, "spring-boot");
	return RUNTIME_FRAMEWORK_NAMES.some((name) => new RegExp(`(?:^|[^a-z0-9])${name}(?:$|[^a-z0-9])`).test(names));
}

function isExplicitDeploymentPresenceRule(requirement?: string): boolean {
	return /(?:禁止|严禁|不得|不允许|不应|不能|必须不|确保不|切勿)(?:存在|部署|安装|包含|含有)|\b(?:must\s+not|should\s+not|do\s+not|no)\s+(?:be\s+)?(?:contain|deploy|install|present|exist)/i.test(
		requirement ?? "",
	);
}

function isExplicitOSPackageRule(requirement?: string): boolean {
	return /操作系统(?:软件)?包|系统(?:软件)?包|发行版(?:软件)?包|\b(?:os|system)\s+packages?\b|\b(?:rpm|dpkg|apt|yum|dnf)\s+(?:software\s+)?packages?\b/i.test(
		requirement ?? "",
	);
}

function hasCompleteInventoryScopeEvidence(
	rawParsed: Record<string, unknown>,
	keywords: readonly string[],
	requiredScopes: readonly string[],
): boolean {
	if (rawParsed.probe !== "software_inventory_search" || rawParsed.collectionComplete !== true) return false;
	if (!Array.isArray(rawParsed.keywords) || !Array.isArray(rawParsed.scopeResults)) return false;
	const reportedRawKeywords: readonly unknown[] = rawParsed.keywords;
	const reportedScopes: readonly unknown[] = rawParsed.scopeResults;
	const reportedKeywords = new Set(
		reportedRawKeywords.filter((word): word is string => typeof word === "string").map((word) => word.toLowerCase()),
	);
	if (keywords.length === 0 || !keywords.every((word) => reportedKeywords.has(word.toLowerCase()))) return false;
	return requiredScopes.every((scope) => {
		const rows = reportedScopes.filter(
			(row) => isPlainRecord(row) && row.scope === scope && row.status === "completed",
		);
		return rows.length === 1;
	});
}

const STATIC_INVENTORY_SCOPES = [
	"middleware_runtime",
	"os_pkg",
	"java_jar",
	"python_pip",
	"node_npm",
	"web_frameworks",
] as const;

function isOSPackageEcosystem(ecosystem: string): boolean {
	return ["deb", "dpkg", "rpm", "windows_uninstall"].includes(ecosystem.toLowerCase());
}

function hasDeploymentArtifactEvidence(m: {
	RuntimeStatus?: string;
	InstallPath?: string;
	EvidenceSource?: string;
}): boolean {
	if (m.RuntimeStatus !== "disk_static" && m.RuntimeStatus !== "running_artifact") return false;
	if (!m.EvidenceSource || !m.InstallPath) return false;
	// A process name, missing path, or relative JAR name is not enough to
	// identify the deployed bytes that a prohibition rule refers to.
	return /^(?:[a-z]:[\\/]|\/|\\\\[^\\/]+[\\/])/i.test(m.InstallPath);
}

function isRuntimeFrameworkRequest(
	params: ProbeParams,
	affectedProducts: readonly AffectedProduct[],
	requirement?: string,
): boolean {
	if (/运行中|正在运行|当前运行|运行环境|runtime|running|loaded|加载中/i.test(requirement ?? "")) return true;
	if (isExplicitDeploymentPresenceRule(requirement)) return false;
	// A rule such as "forbid any vulnerable Log4j archive" is a disk-presence
	// check and may legitimately hit. Only a runtime-version request needs the
	// stronger proof that the process actually loaded that version.
	return (
		hasFrameworkName(params, affectedProducts) &&
		(typeof params.service === "string" || /版本|version/i.test(requirement ?? ""))
	);
}

function evaluateInventorySearchJson(
	rawParsed: Record<string, unknown>,
	affectedProducts: readonly AffectedProduct[],
	params: ProbeParams,
	requirement?: string,
): ProbeEvaluationResult {
	const allMatches = Array.isArray(rawParsed.matches) ? rawParsed.matches : [];
	const rawMatches = allMatches.slice(0, MAX_EVAL_MATCHES);
	const parsedMatches = rawMatches.filter(isPlainRecord).map((m) => ({
		Ecosystem: cleanAgentString(m.Ecosystem, 64),
		Name: cleanAgentString(m.Name, 256),
		Version: cleanAgentString(m.Version, 128),
		InstallPath: cleanAgentString(m.InstallPath, 512),
		RuntimeStatus: cleanAgentString(m.RuntimeStatus, 32),
		EvidenceSource: cleanAgentString(m.EvidenceSource, 80),
		PID: typeof m.PID === "number" && Number.isSafeInteger(m.PID) && m.PID > 0 ? m.PID : 0,
		ProcessName: cleanAgentString(m.ProcessName, 128),
		ProcessIdentityVerified: m.ProcessIdentityVerified === true,
	}));
	// Derive the requested scope from the approved job, not from Agent-supplied text.
	const keywords =
		typeof params.query === "string"
			? params.query
					.split(/[,;|，；]/)
					.map((kw) => kw.trim())
					.filter(Boolean)
			: [];
	const windowsKbsChecked = rawParsed.windowsKbsChecked === true;
	const matchedCount = typeof rawParsed.matchedCount === "number" ? rawParsed.matchedCount : Number.NaN;
	const matchesComplete =
		rawParsed.matchesTruncated === false &&
		allMatches.length <= MAX_EVAL_MATCHES &&
		parsedMatches.length === allMatches.length &&
		Number.isSafeInteger(matchedCount) &&
		matchedCount === allMatches.length;
	const collectionComplete = rawParsed.collectionComplete === true && matchesComplete;
	const runtimeFrameworkRequest = isRuntimeFrameworkRequest(params, affectedProducts, requirement);
	const frameworkNamedQuery = hasFrameworkName(params, affectedProducts);
	// An Agent response is not an independent proof of JVM loaded classes or
	// exhaustive framework coverage. Only an explicitly deployment-scoped rule
	// may turn a vulnerable archive observed on disk into a positive finding.
	const explicitDeploymentPresenceRule = isExplicitDeploymentPresenceRule(requirement);
	const explicitOSPackageRule = isExplicitOSPackageRule(requirement);
	const matches = explicitOSPackageRule
		? parsedMatches.filter((item) => isOSPackageEcosystem(item.Ecosystem))
		: parsedMatches;
	const scopeProvenForClear =
		collectionComplete &&
		!runtimeFrameworkRequest &&
		(explicitOSPackageRule
			? hasCompleteInventoryScopeEvidence(rawParsed, keywords, ["os_pkg"])
			: explicitDeploymentPresenceRule &&
				hasCompleteInventoryScopeEvidence(rawParsed, keywords, STATIC_INVENTORY_SCOPES));

	// Windows KB hotfix compliance check
	const queriedKbs = keywords.filter((kw) => /^kb\d{6,8}$/i.test(kw)).map((kw) => kw.toUpperCase());
	if (queriedKbs.length > 0) {
		if (!windowsKbsChecked || !matchesComplete) {
			return {
				verdict: "na",
				summary: `UNASSESSED_COLLECTED: Windows 补丁核查未完成，不能判定 ${queriedKbs.join("、")} 是否已安装`,
				matchedComponents: [],
			};
		}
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
		const canClear = scopeProvenForClear && affectedProducts.length > 0 && !frameworkNamedQuery;
		return {
			verdict: canClear ? "clear" : "na",
			summary: canClear
				? `符合文档规定：已完成本机只读扫描，未发现受影响的软件/中间件/框架 [${keywords.join(", ")}]`
				: `UNASSESSED_COLLECTED: 本机采集或运行框架覆盖未获完整证明，不能仅凭空结果判合规 [${keywords.join(", ")}]`,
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
		provenance: string;
	}> = [];
	const safeObserved: string[] = [];
	const unversionedHits: Array<{
		ecosystem: string;
		name: string;
		version: string;
		installPath?: string;
		provenance: string;
	}> = [];
	const associatedObservations: Array<{
		ecosystem: string;
		name: string;
		version: string;
		installPath?: string;
		provenance: string;
	}> = [];

	for (const item of matches) {
		const compName = item.Name ?? "";
		const compVer = item.Version ?? "";
		const compEco = item.Ecosystem ?? "other";
		const compPath = item.InstallPath ?? "";
		const provenance = formatLiveProvenance(item);
		if (!compName) continue;

		if (affectedProducts.length === 0) {
			unversionedHits.push({
				ecosystem: compEco,
				name: compName,
				version: compVer || "unknown",
				...(compPath ? { installPath: compPath } : {}),
				provenance,
			});
			continue;
		}
		if (
			runtimeFrameworkRequest ||
			(!explicitOSPackageRule && !explicitDeploymentPresenceRule) ||
			(!explicitOSPackageRule && explicitDeploymentPresenceRule && !hasDeploymentArtifactEvidence(item))
		) {
			associatedObservations.push({
				ecosystem: compEco,
				name: compName,
				version: compVer || "unknown",
				...(compPath ? { installPath: compPath } : {}),
				provenance,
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
					provenance,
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
					safeObserved.push(`${compName}@${compVer}${provenance}${compPath ? ` (${compPath})` : ""}`);
				} else if (sat === null) {
					unversionedHits.push({
						ecosystem: compEco,
						name: compName,
						version: compVer || "unknown",
						...(compPath ? { installPath: compPath } : {}),
						provenance,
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
				provenance,
			});
		}
	}

	if (vulnerableHits.length > 0) {
		const detail = vulnerableHits
			.slice(0, 8)
			.map(
				(h) =>
					`${h.name}@${h.version}${h.provenance}${h.installPath ? ` [${h.installPath}]` : ""} (触发规则: ${h.rule})`,
			)
			.join("；");
		return {
			verdict: "hit",
			summary: `不符合文档规定：本机只读核查发现 ${vulnerableHits.length} 项受影响版本 — ${detail}`,
			matchedComponents: vulnerableHits.map(({ ecosystem, name, version, installPath }) => ({
				ecosystem,
				name,
				version,
				...(installPath ? { installPath } : {}),
			})),
		};
	}
	if (associatedObservations.length > 0) {
		const detail = associatedObservations
			.slice(0, 8)
			.map(
				(item) => `${item.name}@${item.version}${item.provenance}${item.installPath ? ` [${item.installPath}]` : ""}`,
			)
			.join("；");
		const missingExactVersion = associatedObservations.some((item) =>
			["unknown", "running", "present", "shaded-detected"].includes(item.version),
		);
		return {
			verdict: "na",
			summary: `UNASSESSED_COLLECTED: 已发现运行进程关联或磁盘中的框架构件${missingExactVersion ? "，其中缺少可核实版本" : "候选版本"}，但不能在不停服且无运行时证明的条件下确认进程内已加载版本：${detail}`,
			matchedComponents: associatedObservations.map(({ ecosystem, name, version, installPath }) => ({
				ecosystem,
				name,
				version,
				...(installPath ? { installPath } : {}),
			})),
		};
	}
	if (safeObserved.length > 0 && unversionedHits.length === 0) {
		const canClear = scopeProvenForClear && !frameworkNamedQuery;
		return {
			verdict: canClear ? "clear" : "na",
			summary: canClear
				? `符合文档规定：实时检测到安全版本 ${safeObserved.slice(0, 6).join("、")}，不在通报受影响版本范围内`
				: `UNASSESSED_COLLECTED: 检测到当前构件版本 ${safeObserved.slice(0, 6).join("、")}，但本机采集或实际运行框架版本尚未证实，不能排除其他受影响实例`,
			matchedComponents: [],
		};
	}
	if (unversionedHits.length > 0) {
		const detail = unversionedHits
			.slice(0, 6)
			.map((h) => `${h.name}@${h.version}${h.provenance}${h.installPath ? ` [${h.installPath}]` : ""}`)
			.join("；");
		return {
			verdict: "na",
			summary: `UNASSESSED_COLLECTED: 检测到目标软件/运行实例，但缺少可核实版本，不能直接判定不合规：${detail}`,
			matchedComponents: unversionedHits.map(({ ecosystem, name, version, installPath }) => ({
				ecosystem,
				name,
				version,
				...(installPath ? { installPath } : {}),
			})),
		};
	}
	const canClear = scopeProvenForClear && !frameworkNamedQuery;
	return {
		verdict: canClear ? "clear" : "na",
		summary: canClear
			? `符合文档规定：完整本机采集的相关组件均未命中受影响版本条件`
			: `UNASSESSED_COLLECTED: 本机采集或运行框架版本未获完整证明，不能仅凭现有组件判合规`,
		matchedComponents: [],
	};
}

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
	if (probeKey === "readonly_command") {
		let parsed: unknown;
		try {
			parsed = JSON.parse(trimmed) as unknown;
		} catch {
			return { verdict: "na", summary: "UNASSESSED_COLLECTED: 本机命令未返回结构化证据", matchedComponents: [] };
		}
		if (
			!isPlainRecord(parsed) ||
			parsed.probe !== "readonly_command" ||
			parsed.commandId !== params.commandId ||
			parsed.subject !== params.subject ||
			parsed.complete !== true
		) {
			return {
				verdict: "na",
				summary: "UNASSESSED_COLLECTED: 本机命令证据不完整或与下发任务不一致",
				matchedComponents: [],
			};
		}
		const tool = cleanAgentString(parsed.tool, 64);
		if (
			!tool ||
			typeof parsed.exitCode !== "number" ||
			!Number.isSafeInteger(parsed.exitCode) ||
			typeof parsed.stdout !== "string" ||
			parsed.stdout.length > 1_048_576
		) {
			return { verdict: "na", summary: "UNASSESSED_COLLECTED: 缺少本机命令执行记录", matchedComponents: [] };
		}
		const outputHash = createHash("sha256").update(parsed.stdout, "utf8").digest("hex");
		const safePreview = parsed.stdout
			.split(/\r?\n/)
			.slice(0, 3)
			.map((line) =>
				/password|passwd|token|secret|credential|private.?key|api.?key|authorization|bearer/i.test(line)
					? "<redacted>"
					: cleanAgentString(line, 160),
			)
			.filter(Boolean)
			.join(" | ");
		const executionEvidence = `exit=${parsed.exitCode} sha256=${outputHash}${safePreview ? ` output=${safePreview}` : ""}`;
		if (params.commandId === "file_grep") {
			if (
				(tool !== "grep" && tool !== "findstr") ||
				(parsed.exitCode !== 0 && parsed.exitCode !== 1) ||
				parsed.pattern !== params.pattern ||
				typeof parsed.matched !== "boolean" ||
				(parsed.matched && (parsed.exitCode !== 0 || parsed.stdout.trim() === "")) ||
				(!parsed.matched && parsed.stdout.trim() !== "")
			) {
				return { verdict: "na", summary: "UNASSESSED_COLLECTED: 文件命令输出与下发规则不一致", matchedComponents: [] };
			}
			const expect = params.expect ?? "report_only";
			const detail = `${tool} 对 ${String(params.subject)} 执行只读内容查询；匹配=${parsed.matched}；${executionEvidence}`;
			const status =
				expect === "report_only"
					? "observed"
					: (expect === "must_match" ? parsed.matched : !parsed.matched)
						? "compliant"
						: "non_compliant";
			if (parsed.status !== status) {
				return { verdict: "na", summary: "UNASSESSED_COLLECTED: 文件命令判定与匹配证据不一致", matchedComponents: [] };
			}
			if (expect === "report_only") {
				return { verdict: "na", summary: `UNASSESSED_COLLECTED: ${detail}；规则未指定合规方向`, matchedComponents: [] };
			}
			const compliant = expect === "must_match" ? parsed.matched : !parsed.matched;
			return {
				verdict: compliant ? "clear" : "hit",
				summary: `${compliant ? "符合" : "不符合"}文档规定：${detail}`,
				matchedComponents: [],
			};
		}
		if (params.commandId === "package_version") {
			if (
				(tool !== "rpm" && tool !== "dpkg-query" && tool !== "reg") ||
				parsed.exitCode !== 0 ||
				parsed.status !== "observed"
			) {
				return { verdict: "na", summary: "UNASSESSED_COLLECTED: 软件包版本命令执行记录不一致", matchedComponents: [] };
			}
			if (parsed.installed !== true) {
				return {
					verdict: "na",
					summary: `UNASSESSED_COLLECTED: 本机命令未确认软件包 ${String(params.subject)} 已安装`,
					matchedComponents: [],
				};
			}
			const version = cleanAgentString(parsed.version, 128);
			if (!version || !/^[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,127}$/.test(version) || !parsed.stdout.includes(version)) {
				return {
					verdict: "na",
					summary: `UNASSESSED_COLLECTED: 本机命令未取得软件包 ${String(params.subject)} 的可靠版本`,
					matchedComponents: [],
				};
			}
			const subject = String(params.subject).toLowerCase();
			const frameworkPackageQuery = hasFrameworkName({ service: subject }, affectedProducts);
			if (frameworkPackageQuery && !isExplicitDeploymentPresenceRule(options.requirement)) {
				return {
					verdict: "na",
					summary: `UNASSESSED_COLLECTED: ${tool} 取得 ${subject}@${version} 的系统包版本，但未证明同名框架在进程内实际加载；${executionEvidence}`,
					matchedComponents: [{ ecosystem: "os_pkg", name: subject, version }],
				};
			}
			const relevant = affectedProducts.filter((product) =>
				[product.name, ...(product.keywords ?? [])].some((name) => {
					const normalized = name.toLowerCase();
					return normalized.length >= 3 && (subject.includes(normalized) || normalized.includes(subject));
				}),
			);
			if (relevant.length === 0 || relevant.some((product) => !product.versionConstraint)) {
				return {
					verdict: "na",
					summary: `UNASSESSED_COLLECTED: 已由 ${tool} 取得 ${String(params.subject)}@${version}，但通知缺少可对应的版本判定条件；${executionEvidence}`,
					matchedComponents: [],
				};
			}
			const checks = relevant.map((product) => satisfiesVersion("os_pkg", version, product.versionConstraint ?? ""));
			if (checks.some((check) => check === null)) {
				return {
					verdict: "na",
					summary: `UNASSESSED_COLLECTED: ${String(params.subject)}@${version} 的版本区间无法可靠比较；${executionEvidence}`,
					matchedComponents: [],
				};
			}
			const affected = checks.some((check) => check === true);
			if (frameworkPackageQuery && !affected) {
				return {
					verdict: "na",
					summary: `UNASSESSED_COLLECTED: ${tool} 取得 ${subject}@${version} 的系统包版本，但不能排除其他受影响框架构件；${executionEvidence}`,
					matchedComponents: [{ ecosystem: "os_pkg", name: subject, version }],
				};
			}
			return {
				verdict: affected ? "hit" : "clear",
				summary: `${affected ? "不符合" : "符合"}文档规定：本机 ${tool} 取得 ${String(params.subject)}@${version}，已与通知版本范围比较；${executionEvidence}`,
				matchedComponents: affected ? [{ ecosystem: "os_pkg", name: String(params.subject), version }] : [],
			};
		}
		return { verdict: "na", summary: "UNASSESSED_COLLECTED: 未知本机命令模板", matchedComponents: [] };
	}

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
		return evaluateInventorySearchJson(rawParsed, affectedProducts, params, options.requirement);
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
		const complete = rawParsed.complete === true;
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
			// A partial search cannot prove a required value is absent; a found
			// forbidden value is positive evidence even if other files were skipped.
			if (
				filesChecked === 0 ||
				(params.expect === "must_not_match" && totalMatches === 0) ||
				(params.expect === "must_match" && totalMatches > 0) ||
				(!complete && (params.expect !== "must_not_match" || totalMatches === 0))
			) {
				return {
					verdict: "na",
					summary: `UNASSESSED_COLLECTED: 配置核查未完整完成 [${target}]`,
					matchedComponents: [],
				};
			}
			return {
				verdict: "hit",
				summary: `不符合文档配置规定：目标 [${target}] 配置核查不合规（已检查 ${filesChecked} 个文件，命中 ${totalMatches} 处）${snippets ? `；关键配置：${snippets}` : ""}`,
				matchedComponents: [],
			};
		}
		if (status === "compliant") {
			if (!complete || filesChecked === 0) {
				return {
					verdict: "na",
					summary: `UNASSESSED_COLLECTED: 配置核查未完整完成 [${target}]`,
					matchedComponents: [],
				};
			}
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
		const rootsScanned = Array.isArray(rawParsed.rootsScanned) ? rawParsed.rootsScanned.length : 0;
		const complete = rawParsed.truncated === false && rootsScanned > 0;
		return {
			verdict: complete ? "clear" : "na",
			summary: complete
				? `符合文档规定：在 [${root}] 下未发现匹配特征文件 [${filename}]`
				: `UNASSESSED_COLLECTED: 文件扫描未完成、被截断或未遍历任何根目录 [${root}/${filename}]，不能判合规`,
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

	if (probeKey === "service_version" && typeof params.service === "string") {
		if (trimmed.startsWith("{")) {
			try {
				const rawParsed = JSON.parse(trimmed) as unknown;
				if (isPlainRecord(rawParsed) && rawParsed.probe === "software_inventory_search") {
					return evaluateInventorySearchJson(rawParsed, affectedProducts, params, options.requirement);
				}
			} catch {
				// Fall through to text version parsing below
			}
		}
		if (
			hasFrameworkName(params, affectedProducts) ||
			isRuntimeFrameworkRequest(params, affectedProducts, options.requirement)
		) {
			return {
				verdict: "na",
				summary: `UNASSESSED_COLLECTED: ${params.service} 未返回可关联运行进程的结构化框架证据，不能用包管理器输出证明进程内版本`,
				matchedComponents: [],
			};
		}
	}

	if (probeKey === "service_version" && typeof params.service === "string" && affectedProducts.length > 0) {
		const service = params.service;
		if (/not installed|not found|not applicable/i.test(trimmed)) {
			if (isRuntimeFrameworkRequest(params, affectedProducts, options.requirement)) {
				return {
					verdict: "na",
					summary: `UNASSESSED_COLLECTED: ${service} 未从软件包命令检出，不等于运行中的框架实例不存在`,
					matchedComponents: [],
				};
			}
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
