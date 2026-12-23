/** Centralized plain-Chinese display labels and safe audit reason extraction. */

export interface TagMeta {
	label: string;
	color: string;
}

export const AUDIT_EVENT_LABELS: Record<string, string> = {
	guard_detected_kill: "进程被强行终止",
	agent_guard_claim: "Agent 自报守护异常（未独立验证）",
	legacy_guard_claim: "旧版守护异常申报（未独立验证）",
	guard_heartbeat_stale: "Guard 独立心跳失联",
	guard_exit_claim_rejected: "Guard 退出声明未通过授权校验",
	guard_key_provisioned: "Guard 独立密钥已初始化",
	initial_enrollment_replaced: "首次安装凭据已重置",
	exit_permit_issued: "退出许可已签发，等待 Guard 确认",
	abnormal_exit_attempt: "未授权退出拦截",
	abnormal_offline: "异常离线",
	agent_job_result_quarantined: "任务结果已隔离，待管理员核查",
	exit_authorized: "已授权退出",
	offline_exit_reported: "离线退出补报",
	offline_exit_historical_verified: "历史离线退出已核验",
	host_shutdown: "宿主机关机申报",
	host_shutdown_late_report: "宿主机关机延迟补报",
	audit_replay_summary: "离线审计日志补传摘要",
	tamper_detected: "检测到异常干预",
	exit_code_wrong: "退出校验码错误",
};

const GUARD_EVIDENCE_EVENTS = new Set([
	"guard_detected_kill",
	"tamper_detected",
	"offline_exit_reported",
	"exit_authorized",
	"host_shutdown",
]);

function unverifiedGuardRecord(eventType: string, detail: Record<string, unknown>): boolean {
	if (!GUARD_EVIDENCE_EVENTS.has(eventType)) return false;
	return !(
		detail.reportSource === "guard_http_v2" &&
		detail.guardKeyVersion === 2 &&
		(eventType !== "exit_authorized" || detail.grantConfirmed === true)
	);
}

export function auditEventLabel(eventType: string, detailJson?: string): string {
	if (detailJson) {
		try {
			const detail: unknown = JSON.parse(detailJson);
			if (
				eventType === "exit_authorized" &&
				detail &&
				typeof detail === "object" &&
				!Array.isArray(detail) &&
				(detail as Record<string, unknown>).phase === "offline_code_issued"
			) {
				return "离线应急码已预审批（未确认退出）";
			}
			if (
				detail &&
				typeof detail === "object" &&
				!Array.isArray(detail) &&
				unverifiedGuardRecord(eventType, detail as Record<string, unknown>)
			) {
				return "旧版或终端自行申报（未独立验证）";
			}
		} catch {
			return GUARD_EVIDENCE_EVENTS.has(eventType)
				? "来源不可验证的历史申报"
				: (AUDIT_EVENT_LABELS[eventType] ?? eventType);
		}
	}
	return AUDIT_EVENT_LABELS[eventType] ?? eventType;
}

export function severityMeta(severity: string): TagMeta {
	switch (severity) {
		case "critical":
			return { label: "严重", color: "error" };
		case "high":
			return { label: "高危", color: "volcano" };
		case "medium":
			return { label: "中危", color: "warning" };
		default:
			return { label: "提示", color: "default" };
	}
}

export function protectionStateMeta(state: string): TagMeta {
	switch (state) {
		case "protected":
			return { label: "受保护", color: "success" };
		case "exit_authorized":
			return { label: "已授权退出", color: "blue" };
		case "abnormal_offline":
			return { label: "异常离线", color: "error" };
		case "maintenance":
			return { label: "维护中", color: "gold" };
		default:
			return { label: state, color: "default" };
	}
}

export type SbomScope =
	| "os_pkg"
	| "middleware_runtime"
	| "java_jar"
	| "python_pip"
	| "node_npm"
	| "web_frameworks"
	| "os_config"
	| "ports_procs";

export type ReadOnlyProbeKey =
	| "process_cmdlines"
	| "service_version"
	| "config_grep"
	| "port_listen_check"
	| "software_inventory_search"
	| "config_audit"
	| "file_indicator_check"
	| "readonly_command";

export const ALL_SBOM_SCOPES: SbomScope[] = [
	"os_pkg",
	"middleware_runtime",
	"java_jar",
	"python_pip",
	"node_npm",
	"web_frameworks",
	"os_config",
	"ports_procs",
];

export function probeKeyLabel(probeKey: string | null | undefined): string {
	switch (probeKey) {
		case "software_inventory_search":
			return "通用软件/框架/补丁检索";
		case "service_version":
			return "服务与中间件版本核查";
		case "config_audit":
			return "配置基线合规审计";
		case "file_indicator_check":
			return "漏洞文件/应用特征核查";
		case "port_listen_check":
			return "监听端口核查";
		case "process_cmdlines":
			return "运行进程与参数核查";
		case "config_grep":
			return "系统配置只读检索";
		case "readonly_command":
			return "受限只读命令模板（需审核）";
		default:
			return "仅人工核查";
	}
}

export function scopeLabel(scope: string): string {
	switch (scope) {
		case "os_pkg":
			return "系统软件包";
		case "middleware_runtime":
			return "中间件与运行时";
		case "java_jar":
			return "Java 与框架";
		case "python_pip":
			return "Python 与框架";
		case "node_npm":
			return "Node 与前端框架";
		case "web_frameworks":
			return "PHP / Go / .NET 框架";
		case "os_config":
			return "内核与系统基线";
		case "ports_procs":
			return "端口与进程";
		default:
			return scope;
	}
}

export const ALL_SCOPE_OPTIONS: Array<{ value: SbomScope; label: string }> = ALL_SBOM_SCOPES.map((value) => ({
	value,
	label: scopeLabel(value),
}));

export const ALL_PROBE_OPTIONS: Array<{ value: ReadOnlyProbeKey; label: string }> = [
	{ value: "software_inventory_search", label: probeKeyLabel("software_inventory_search") },
	{ value: "service_version", label: probeKeyLabel("service_version") },
	{ value: "config_audit", label: probeKeyLabel("config_audit") },
	{ value: "file_indicator_check", label: probeKeyLabel("file_indicator_check") },
	{ value: "port_listen_check", label: probeKeyLabel("port_listen_check") },
	{ value: "process_cmdlines", label: probeKeyLabel("process_cmdlines") },
	{ value: "config_grep", label: probeKeyLabel("config_grep") },
	{ value: "readonly_command", label: probeKeyLabel("readonly_command") },
];

export const SERVICE_VERSION_OPTIONS: Array<{ value: string; label: string }> = [
	{ value: "os", label: "操作系统版本 (os)" },
	{ value: "kernel", label: "Linux / 系统内核 (kernel)" },
	{ value: "windows_kb", label: "Windows 已装补丁清单 (windows_kb)" },
	{ value: "nginx", label: "Nginx 代理/Web 服务器 (nginx)" },
	{ value: "openresty", label: "OpenResty (openresty)" },
	{ value: "apache2", label: "Apache HTTPd / apache2" },
	{ value: "httpd", label: "Apache HTTPd (httpd)" },
	{ value: "tomcat", label: "Apache Tomcat (tomcat)" },
	{ value: "iis", label: "Microsoft IIS (iis)" },
	{ value: "jetty", label: "Eclipse Jetty (jetty)" },
	{ value: "weblogic", label: "Oracle WebLogic (weblogic)" },
	{ value: "tongweb", label: "东方通 TongWeb (tongweb)" },
	{ value: "openssh", label: "OpenSSH 服务 (openssh)" },
	{ value: "sshd", label: "OpenSSH Daemon (sshd)" },
	{ value: "openssl", label: "OpenSSL 加密库 (openssl)" },
	{ value: "glibc", label: "GNU libc / glibc" },
	{ value: "sudo", label: "sudo 提权组件 (sudo)" },
	{ value: "redis", label: "Redis 缓存服务 (redis)" },
	{ value: "memcached", label: "Memcached (memcached)" },
	{ value: "mysql", label: "MySQL 数据库 (mysql)" },
	{ value: "mariadb", label: "MariaDB 数据库 (mariadb)" },
	{ value: "postgresql", label: "PostgreSQL 数据库 (postgresql)" },
	{ value: "mongodb", label: "MongoDB 数据库 (mongodb)" },
	{ value: "elasticsearch", label: "Elasticsearch (elasticsearch)" },
	{ value: "kafka", label: "Apache Kafka (kafka)" },
	{ value: "rabbitmq", label: "RabbitMQ (rabbitmq)" },
	{ value: "nacos", label: "Alibaba Nacos (nacos)" },
	{ value: "zookeeper", label: "Apache ZooKeeper (zookeeper)" },
	{ value: "etcd", label: "etcd 键值存储 (etcd)" },
	{ value: "minio", label: "MinIO 对象存储 (minio)" },
	{ value: "java", label: "Java / JDK 运行时 (java)" },
	{ value: "python", label: "Python 运行时 (python)" },
	{ value: "node", label: "Node.js 运行时 (node)" },
	{ value: "php", label: "PHP 运行时 (php)" },
	{ value: "ruby", label: "Ruby 运行时 (ruby)" },
	{ value: "go", label: "Go 运行时 (go)" },
	{ value: "dotnet", label: ".NET / ASP.NET 运行时 (dotnet)" },
	{ value: "docker", label: "Docker 引擎 (docker)" },
	{ value: "containerd", label: "containerd 容器运行时 (containerd)" },
	{ value: "kubelet", label: "Kubernetes kubelet (kubelet)" },
	{ value: "haproxy", label: "HAProxy 负载均衡 (haproxy)" },
	{ value: "caddy", label: "Caddy Web 服务器 (caddy)" },
	{ value: "traefik", label: "Traefik 网关 (traefik)" },
	{ value: "grafana", label: "Grafana 监控面板 (grafana)" },
	{ value: "prometheus", label: "Prometheus 监控 (prometheus)" },
	{ value: "git", label: "Git 客户端 (git)" },
	{ value: "curl", label: "curl 工具 (curl)" },
	{ value: "spring-boot", label: "Spring Boot 框架 (零停服采集，版本需复核)" },
	{ value: "spring-framework", label: "Spring Framework (零停服采集，版本需复核)" },
	{ value: "struts2", label: "Apache Struts2 (零停服采集，版本需复核)" },
	{ value: "shiro", label: "Apache Shiro (零停服采集，版本需复核)" },
	{ value: "fastjson", label: "Alibaba Fastjson (零停服采集，版本需复核)" },
	{ value: "log4j2", label: "Apache Log4j2 (零停服采集，版本需复核)" },
	{ value: "jackson", label: "Jackson Databind (零停服采集，版本需复核)" },
	{ value: "undertow", label: "Undertow 容器 (零停服采集，版本需复核)" },
	{ value: "druid", label: "Alibaba Druid (零停服采集，版本需复核)" },
	{ value: "mybatis", label: "MyBatis 框架 (零停服采集，版本需复核)" },
	{ value: "django", label: "Django 框架 (零停服采集，版本需复核)" },
	{ value: "flask", label: "Flask 框架 (零停服采集，版本需复核)" },
	{ value: "fastapi", label: "FastAPI 框架 (零停服采集，版本需复核)" },
	{ value: "express", label: "Express.js 框架 (零停服采集，版本需复核)" },
	{ value: "nextjs", label: "Next.js 框架 (零停服采集，版本需复核)" },
	{ value: "nuxtjs", label: "Nuxt.js 框架 (零停服采集，版本需复核)" },
	{ value: "vue", label: "Vue.js 框架 (零停服采集，版本需复核)" },
	{ value: "react", label: "React 框架 (零停服采集，版本需复核)" },
	{ value: "thinkphp", label: "ThinkPHP 框架 (零停服采集，版本需复核)" },
	{ value: "laravel", label: "Laravel 框架 (零停服采集，版本需复核)" },
	{ value: "symfony", label: "Symfony 框架 (零停服采集，版本需复核)" },
	{ value: "wordpress", label: "WordPress CMS (零停服采集，版本需复核)" },
	{ value: "aspnetcore", label: "ASP.NET Core (零停服采集，版本需复核)" },
	{ value: "gin", label: "Go Gin 框架 (零停服采集，版本需复核)" },
];

export const CONFIG_GREP_OPTIONS: Array<{ value: string; label: string }> = [
	{ value: "os-release", label: "系统发行信息 (os-release)" },
	{ value: "proc-version", label: "Linux 内核版本 (proc-version)" },
	{ value: "os-version", label: "Windows 系统版本 (os-version)" },
	{ value: "sshd-config", label: "OpenSSH 配置 (sshd-config)" },
	{ value: "nginx-conf", label: "Nginx 主配置 (nginx-conf)" },
	{ value: "sysctl-conf", label: "Linux 内核参数 (sysctl-conf)" },
	{ value: "iis-version", label: "Windows IIS 注册表 (iis-version)" },
];

export const CONFIG_AUDIT_TARGET_OPTIONS: Array<{ value: string; label: string }> = [
	{ value: "sshd", label: "OpenSSH 服务配置 (sshd)" },
	{ value: "nginx", label: "Nginx / OpenResty 配置 (nginx)" },
	{ value: "redis", label: "Redis 安全配置 (redis)" },
	{ value: "tomcat", label: "Tomcat web.xml / server.xml (tomcat)" },
	{ value: "httpd", label: "Apache HTTPd 配置 (httpd)" },
	{ value: "docker", label: "Docker daemon.json (docker)" },
	{ value: "sysctl", label: "Linux 内核 sysctl 配置 (sysctl)" },
	{ value: "application.yml", label: "Spring Boot 配置 (application.yml)" },
	{ value: "application.properties", label: "Spring Boot 配置 (application.properties)" },
];

export const FILE_INDICATOR_ROOT_OPTIONS: Array<{ value: string; label: string }> = [
	{ value: "full_disk", label: "全盘全路径静默扫描 (full_disk · EDR模式，推荐)" },
	{ value: "running_apps", label: "仅运行中应用进程目录 (running_apps)" },
	{ value: "webroot", label: "Web 目录优先 + 全盘兜底 (webroot)" },
	{ value: "java_libs", label: "Java 依赖优先 + 全盘兜底 (java_libs)" },
	{ value: "opt", label: "/opt 优先 + 全盘兜底 (opt)" },
	{ value: "usr_local", label: "/usr/local 优先 + 全盘兜底 (usr_local)" },
	{ value: "app", label: "/app 业务目录优先 + 全盘兜底 (app)" },
	{ value: "etc", label: "/etc 配置目录优先 + 全盘兜底 (etc)" },
	{ value: "program_files", label: "Program Files 优先 + 全盘兜底 (program_files)" },
];

export function ecosystemLabel(ecosystem: string): string {
	switch (ecosystem.toLowerCase()) {
		case "middleware":
			return "中间件 / Web 服务";
		case "database":
			return "数据库 / 缓存";
		case "runtime":
			return "运行时 / 容器";
		case "security_lib":
			return "安全基础库";
		case "os_kernel":
			return "操作系统内核";
		case "os_distro":
			return "操作系统版本";
		case "windows_kb":
			return "Windows 补丁";
		case "maven":
		case "java":
			return "Java / 框架";
		case "pypi":
		case "python":
			return "Python / 框架";
		case "npm":
		case "node":
			return "Node / 前端框架";
		case "golang":
		case "go":
			return "Go 模块";
		case "composer":
		case "php":
			return "PHP / Composer";
		case "nuget":
		case "dotnet":
			return ".NET / NuGet";
		case "gem":
		case "ruby":
			return "Ruby / Gem";
		case "rpm":
		case "deb":
		case "windows_app":
			return "系统软件包";
		default:
			return ecosystem || "其他";
	}
}

export function evidenceTypeLabel(kind: string): string {
	switch (kind) {
		case "text":
			return "文字说明";
		case "screenshot":
			return "截图凭证";
		case "command_output":
			return "命令输出";
		case "file":
			return "附件材料";
		default:
			return kind;
	}
}

export function verdictMeta(verdict: string | null | undefined): TagMeta {
	switch (verdict) {
		case "hit":
			return { label: "确认受影响", color: "error" };
		case "clear":
			return { label: "不受影响", color: "success" };
		case "na":
			return { label: "不适用", color: "default" };
		case "error":
			return { label: "核查异常", color: "warning" };
		default:
			return { label: "待终审", color: "default" };
	}
}

export function triageFlagMeta(flag: string): TagMeta {
	switch (flag) {
		case "consistent":
			return { label: "结论一致", color: "success" };
		case "suspected_fp":
			return { label: "疑似误报", color: "warning" };
		case "suspected_fn":
			return { label: "疑似漏报", color: "error" };
		default:
			return { label: "待人工复核", color: "processing" };
	}
}

export function sourceTypeLabel(source: string): string {
	switch (source) {
		case "agent_auto":
			return "终端自动核查";
		case "owner_manual":
			return "负责人自查";
		case "merged":
			return "汇总结果";
		default:
			return source;
	}
}

export function matchMethodLabel(method: string): string {
	switch (method) {
		case "deterministic_sbom":
			return "组件清单精确匹配";
		case "ai_semantic":
			return "智能语义匹配";
		case "manual":
			return "人工确认";
		default:
			return method;
	}
}

export const SYSTEM_CRITICALITY_OPTIONS = [
	{ value: "core", label: "核心系统" },
	{ value: "important", label: "重要系统" },
	{ value: "normal", label: "非核心系统" },
] as const;

export const SYSTEM_ENV_OPTIONS = [
	{ value: "prod", label: "生产环境" },
	{ value: "staging", label: "预发环境" },
	{ value: "test", label: "测试环境" },
] as const;

export function criticalityMeta(value: string): TagMeta {
	switch (value) {
		case "core":
			return { label: "核心系统", color: "red" };
		case "important":
			return { label: "重要系统", color: "orange" };
		default:
			return { label: "非核心系统", color: "blue" };
	}
}

export function envLabel(value: string): string {
	switch (value) {
		case "prod":
			return "生产环境";
		case "staging":
			return "预发环境";
		case "test":
			return "测试环境";
		default:
			return value;
	}
}

export function imChannelLabel(channel: string): string {
	switch (channel) {
		case "feishu":
			return "飞书";
		case "dingtalk":
			return "钉钉";
		case "wecom":
			return "企业微信";
		case "email":
			return "邮箱";
		default:
			return channel;
	}
}

export function ownerRoleLabel(role: string): string {
	switch (role) {
		case "owner":
			return "主负责人";
		case "primary":
			return "运维负责人";
		case "backup":
			return "备用负责人";
		case "sec_liaison":
			return "安全接口人";
		default:
			return role;
	}
}

export function osTypeLabel(osType: string): string {
	switch (osType) {
		case "windows":
			return "Windows";
		case "linux":
			return "Linux";
		case "kylinos":
			return "银河麒麟";
		default:
			return osType || "未知系统";
	}
}

export function dispatchStatusLabel(status: string): string {
	switch (status) {
		case "sent":
			return "已发送";
		case "pending":
			return "待发送";
		case "queued":
			return "队列等待中";
		case "failed":
			return "发送失败";
		case "done":
		case "completed":
		case "submitted":
			return "已完成";
		case "running":
			return "执行中";
		case "disputed":
			return "有异议";
		case "skipped":
			return "无需执行";
		case "expired":
			return "已过期";
		default:
			return status;
	}
}

export function remediationStatusMeta(status: string): TagMeta {
	switch (status) {
		case "open":
			return { label: "待整改", color: "blue" };
		case "in_progress":
			return { label: "整改中", color: "processing" };
		case "pending_verify":
			return { label: "待核验", color: "cyan" };
		case "submitted":
			return { label: "已提交待复测", color: "cyan" };
		case "retesting":
			return { label: "复测中", color: "geekblue" };
		case "verified_closed":
			return { label: "已复测关闭", color: "green" };
		case "overdue":
			return { label: "已逾期", color: "red" };
		case "disputed":
			return { label: "存在异议", color: "orange" };
		case "escalated":
			return { label: "已升级督办", color: "magenta" };
		case "accepted_risk":
			return { label: "风险接受", color: "default" };
		default:
			return { label: status, color: "default" };
	}
}

export function remediationActionLabel(action: string): string {
	switch (action) {
		case "created":
			return "创建整改工单";
		case "reminded":
			return "发送期限催办";
		case "overdue_alert":
			return "触发逾期提醒";
		case "submitted":
			return "提交整改回执";
		case "retested":
			return "执行自动复测";
		case "verified_closed":
			return "复测通过并闭环";
		case "reopen":
			return "复测未通过并重开";
		case "disputed":
			return "提交异议说明";
		case "escalated":
			return "升级人工督办";
		case "resolved":
		case "accepted_risk":
			return "人工介入处置";
		default:
			return action;
	}
}

export function formatBytes(bytes: number): string {
	if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
	if (bytes < 1024) return `${bytes} B`;
	if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
	return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

const AUDIT_HIDDEN_KEYS =
	/token|secret|password|^code$|code_?hash|walSignature|walPrevious|walSequence|guardWalSequence|guardWalPrevious|guardWalSignature|guardKeyVersion|grantConfirmed|managerExitWindowRevoked|guardSessionHash|legacyWalSequence|legacyWalPrevious|legacyWalSignature|claimedEventType|permitNonce|bootId|guardEventId|reportSource/i;

const AUDIT_KEY_LABELS: Record<string, string> = {
	killerApp: "终止应用",
	killerPid: "终止进程号",
	offlineReason: "离线原因",
	signalOrAction: "退出信号",
	action: "触发方式",
	pid: "原进程号",
	source: "记录来源",
	phase: "检测阶段",
	reason: "说明",
	authId: "授权单号",
	approvedBy: "审批人",
	mode: "审批方式",
	locked: "是否锁定",
	oldTokenId: "旧接入令牌",
	newTokenId: "新接入令牌",
};

function translateAuditValue(key: string, value: unknown): string {
	if (key === "source") {
		if (value === "guard") return "守护组件";
		if (value === "agent") return "终端本体";
		if (value === "server") return "管理端";
	}
	if (key === "phase" && value === "guard") return "守护检测";
	if (key === "mode") {
		if (value === "online") return "在线审批";
		if (value === "offline_challenge") return "离线校验码";
	}
	if (key === "signalOrAction" && typeof value === "string") {
		if (value === "signal_killed") return "强杀信号 (SIGKILL)";
		if (value === "signal_terminated") return "终止信号 (SIGTERM)";
		if (value === "exit_code_1") return "强制结束 (退出码 1)";
		if (value === "exit_code_0_without_permit") return "未经管理端授权退出";
		if (value === "agent_unresponsive_restart") return "进程无响应挂起，守护已自动重启";
		if (value === "offline_watchdog_restart") return "持续掉线超时，守护已自动重启";
		if (value === "guard_process_lost") return "守护进程失联，客户端自动触发重启";
		if (value === "websocket_closed") return "未获授权连接异常断开";
		if (value === "heartbeat_stale") return "未获授权心跳超时掉线";
		if (value === "reconnect_timeout_after_manager_start") return "管理端重启后超时未重连";
		if (value === "host_shutdown_not_recovered") return "宿主机关机重启后超时未恢复";
		if (value === "guard_heartbeat_timeout") return "Guard 独立心跳超时";
		if (value === "guard_detected_agent_exit") return "守护检测到终端非授权退出";
		if (value === "online_exit_permit_used") return "已核验在线退出许可";
		if (value === "offline_exit_permit_used") return "已核验离线退出许可";
		if (value === "host_shutdown_observed") return "守护观测到宿主机关机/重启";
	}
	if (typeof value === "boolean") return value ? "是" : "否";
	return String(value);
}

export interface ParsedAuditDetail {
	killerApp: string | null;
	killerPid: number | null;
	offlineReason: string | null;
	items: Array<{ label: string; value: string }>;
}

export function parseSafeAuditDetail(detailJson: string, eventType?: string): ParsedAuditDetail {
	try {
		const raw = JSON.parse(detailJson) as unknown;
		if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
			return { killerApp: null, killerPid: null, offlineReason: null, items: [] };
		}
		const obj = raw as Record<string, unknown>;
		if (eventType === "exit_authorized" && obj.phase === "offline_code_issued") {
			return {
				killerApp: null,
				killerPid: null,
				offlineReason: "仅签发离线应急码，尚未收到 Guard 独立退出证明",
				items: [],
			};
		}
		if (eventType === "agent_guard_claim" || eventType === "legacy_guard_claim") {
			return {
				killerApp: null,
				killerPid: null,
				offlineReason: "未经过独立 Guard v2 签名验证，不能据此确认强退或正常关机",
				items: [],
			};
		}
		if (unverifiedGuardRecord(eventType ?? "", obj)) {
			return {
				killerApp: null,
				killerPid: null,
				offlineReason:
					eventType === "host_shutdown"
						? "终端申报关机，待守护进程佐证；不能据此确认为关机或重启"
						: "旧版或终端自行申报，未经独立 Guard v2 签名验证；不能据此确认强退或退出授权",
				items: [],
			};
		}
		const killerApp =
			typeof obj.killerApp === "string" && obj.killerApp.trim()
				? obj.killerApp.trim()
				: typeof obj.killer_app === "string" && obj.killer_app.trim()
					? obj.killer_app.trim()
					: null;
		const killerPid = typeof obj.killerPid === "number" && Number.isSafeInteger(obj.killerPid) ? obj.killerPid : null;
		const guardConfirmedShutdown =
			eventType === "host_shutdown" &&
			obj.source === "guard" &&
			obj.reportSource === "guard_http_v2" &&
			obj.guardKeyVersion === 2;
		let offlineReason =
			typeof obj.offlineReason === "string" && obj.offlineReason.trim()
				? obj.offlineReason.trim()
				: killerApp
					? killerPid
						? `被「${killerApp}」(PID ${killerPid}) 终止`
						: `被「${killerApp}」终止`
					: null;
		if (eventType === "host_shutdown" && !guardConfirmedShutdown) {
			offlineReason = "终端申报关机，待守护进程佐证";
		}
		if (!offlineReason && eventType === "guard_detected_kill") {
			const sig =
				typeof obj.signalOrAction === "string" ? translateAuditValue("signalOrAction", obj.signalOrAction) : "";
			offlineReason = sig ? `被外部进程终止（${sig}）` : "被外部进程强行终止";
		} else if (!offlineReason && eventType === "abnormal_offline") {
			offlineReason = "心跳超时或网络连接中断";
		} else if (!offlineReason && guardConfirmedShutdown) {
			offlineReason = "宿主机正常关机或重启";
		} else if (!offlineReason && eventType === "exit_authorized") {
			offlineReason = "已获管理员授权正常退出";
		}
		const items = Object.entries(obj)
			.filter(([key, value]) => !AUDIT_HIDDEN_KEYS.test(key) && value !== null && value !== undefined && value !== "")
			.filter(([key]) => key !== "offlineReason" && key !== "killerApp" && key !== "killerPid" && key !== "eventType")
			.map(([key, value]) => ({
				label: AUDIT_KEY_LABELS[key] ?? key,
				value: translateAuditValue(key, value),
			}));
		return { killerApp, killerPid, offlineReason, items };
	} catch {
		return { killerApp: null, killerPid: null, offlineReason: null, items: [] };
	}
}
