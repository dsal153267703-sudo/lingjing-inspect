# 灵镜智查（LingJing Inspect）

> **政企内网 AI 安全排查闭环管理平台 & 跨平台「灵镜探针（LingJing Agent）」只读终端检查系统**
>
> 全链路零公网依赖 · 确定性规则引擎 + 四角色私有 LLM 协同 · 后台静默、受限只读核查 · Guard v2 双进程防强退与 8 位动态码授权退出

---

## 目录

- [1. 项目简介与核心特性](#1-项目简介与核心特性)
- [2. 系统架构设计](#2-系统架构设计)
  - [2.1 总体分层架构图](#21-总体分层架构图)
  - [2.2 核心模块与技术栈选型](#22-核心模块与技术栈选型)
  - [2.3 终端零信任与防反向控制安全边界](#23-终端零信任与防反向控制安全边界)
- [3. 端到端安全排查流程](#3-端到端安全排查流程)
  - [3.1 五阶段闭环检查流程图](#31-五阶段闭环检查流程图)
  - [3.2 灵镜探针 8 维度采集与 8 类只读核查原语](#32-灵镜探针-8-维度采集与-8-类只读核查原语)
  - [3.3 运行中框架/运行时零停服版本线索与证据分级](#33-运行中框架运行时零停服版本线索与证据分级)
  - [3.4 防强退守护与 8 位动态码退出流程](#34-防强退守护与-8-位动态码退出流程)
- [4. 上下文丢失、AI 幻觉与高可用断联续跑治理机制](#4-上下文丢失ai-幻觉与高可用断联续跑治理机制)
  - [4.1 上下文丢失（Context Loss）工程处理方案](#41-上下文丢失context-loss工程处理方案)
  - [4.2 AI 幻觉与提示词注入（Hallucination & Prompt Injection）防御体系](#42-ai-幻觉与提示词注入hallucination--prompt-injection防御体系)
  - [4.3 AI 可信执行与降级流水线图](#43-ai-可信执行与降级流水线图)
  - [4.4 大模型断联工作单元续跑机制](#44-大模型断联工作单元续跑机制)
  - [4.5 客户端断联持久重放与幂等落盘](#45-客户端断联持久重放与幂等落盘)
- [5. 快速上手与部署使用指南](#5-快速上手与部署使用指南)
  - [5.1 环境要求](#51-环境要求)
  - [5.2 本地开发与离线预览启动](#52-本地开发与离线预览启动)
  - [5.3 银河麒麟 OS V10 / Linux 内网生产全离线部署](#53-银河麒麟-os-v10--linux-内网生产全离线部署)
  - [5.4 三平台「灵镜探针」编译、签名与安装](#54-三平台灵镜探针编译签名与安装)
  - [5.5 日常安全排查五步实操指南](#55-日常安全排查五步实操指南)
- [6. 目录结构与自动化测试](#6-目录结构与自动化测试)
- [7. 延伸文档](#7-延伸文档)
- [8. 版本迭代记录（Changelog）](#8-版本迭代记录changelog)

---

## 1. 项目简介与核心特性

**灵镜智查（LingJing Inspect）** 面向政企内网与隔离网环境，解决“上级应急漏洞/合规通报下发后，内网成百上千套业务系统排查耗时长、手工自查漏报/误报多、服务器环境异构且无外部依赖、客户端易被误关或被反向滥用”的核心痛点。

- **五阶段全流程排查闭环与按上传先后自适应规则库**：支持 Word（`.docx`）/ PDF / TXT / Markdown 通报自动解析 → 按文件上传先后自动合并检查规则（**最新上传文件与旧文件规则冲突时优先采用最新文件规则，同时完整保留旧文件中未被新文件覆盖的规则**）→ 确定性 SBOM 精准比对 + 私有大模型语义初筛 → 企业 IM 群 `@` / 1v1 私信免登录填报 + 灵镜探针自动只读实测 → 机检与人工自查交叉甄别疑似误报/漏报 + 人工终审 → 自动整改建单、小时级催办、只读复测与 Word / 4-Sheet Excel 归档导出。
- **运行框架零停服版本线索（开发中）**：针对 Spring Boot / Log4j2 / Django / Express 等运行环境，客户端不停止、重启或注入业务进程；只读关联 PID、启动参数、构件与包元数据，输出版本候选及来源。磁盘构件版本不能单独证明进程内已加载版本，证据不足时保持待复核，不伪称精确实测。
- **大模型与客户端断联可恢复（开发中）**：SQLite 断点记录已完成的 AI 工作单元，输入修订须重新评估；服务端 `agent_jobs` 与端侧持久 Outbox 支持任务重试和回执。传输采用至少一次重发、业务写入幂等去重；断电、磁盘损坏或已失陷终端不能承诺绝对零误差，失败必须显式标记待处理，不能假报完成。
- **跨平台零依赖「灵镜探针（LingJing Agent）」**：纯 Go（`CGO_ENABLED=0`）静态编译产出 `windows-amd64`、`linux-amd64`、`linux-arm64`（覆盖 Windows Server、常规 Linux 与国产银河麒麟 OS V10 x86_64/ARM64），目标服务器无需安装 Go/Python/Node 运行时；支持后台无弹窗的有界只读文件扫描与 Spring Boot Fat JAR 零拷贝解析。权限不足、超时或命中扫描上限时须报告覆盖不完整，不可据此判定安全。
- **防反向控制与只读硬边界**：客户端不接受任意 Shell 命令或可执行文件路径；8 类受限只读核查原语由服务端与客户端双重校验，文件内容核查须管理员显式批准，并限制目录、超时、输出与敏感信息回传。
- **Guard v2 双进程隔离与 8 位码授权退出**：`sentinel-guard`（高权限独立密钥与加密链式 WAL）与 `sentinel-agent`（低权限独立 UID / Windows Restricted Code Token）权限物理隔离。非授权强杀自动捕获终止进程/应用名并实时告警、自动拉起；合法退出需管理员签发 8 位动态授权码（支持在线审批与断网 6 位挑战码离线算号）。
- **细粒度 RBAC 与数据隔离**：内置 26 项细粒度权限、业务系统级/组件级双向隔离、业务系统重要级别标记（核心/重要/非核心，集中管控），以及跨重启持久化单库 SQLite WAL。

---

## 2. 系统架构设计

### 2.1 总体分层架构图

```mermaid
flowchart TB
    subgraph ClientLayer["交互与接入平面（零公网 CDN）"]
        AdminUI["WebUI 安全管理控制台\nReact 19 + Ant Design 6 + Vite 8\n登录 / 隐藏门禁 / RBAC / 实时状态"]
        FillUI["责任人免登录独立填报页\n/fill/:43位一次性能力令牌\n仅限单系统派单与证据上传"]
        IM["企业 IM 双通道\n钉钉 / 飞书 / 企微\n群 @责任人 + 1v1 私信"]
    end

    subgraph ManagerLayer["控制与编排平面 · 灵镜智查 Manager（Node.js >= 22.19 + TypeScript ESM）"]
        HTTPS["HTTPS 控制台入口 :7777\n隐藏随机门禁 + scrypt/Cookie 鉴权\n26 项 RBAC + CSRF Origin 防护"]
        WSS["WSS 终端网关 :8443（可独立部署）\n反向长连接 / 10s 心跳 / 35s 失联判别\nGuard v2 独立 HTTPS 审计补报端点"]
        AI["AI 四角色编排器（llm-client + model-library）\nextractor / matcher / triage / reporter\n单轮无状态 JSON + Zod strictObject 校验"]
        Engine["确定性核心引擎\nnotice-parser / sbom-matcher / probe-compiler\ndispatch-service / triage-engine / remediation-cron\nreport-exporter（Word .docx & 4-Sheet Excel）"]
        DB[("单库 SQLite WAL（sentinel.db）\n业务资产 / SBOM / 排查专项 / 整改日志\n数据库级审计防篡改触发器")]
    end

    subgraph ModelLayer["私有推理平面（内网隔离）"]
        LLM["内网 OpenAI 兼容模型服务\nvLLM / Ollama / MindIE\n自定义鉴权头或无鉴权 / 私有 CA / 阻断云元数据 SSRF"]
    end

    subgraph EndpointLayer["终端执行与防护平面 · 灵镜探针 LingJing Agent（Go 静态零依赖）"]
        Guard["sentinel-guard（root / LocalSystem）\n独占 guard.secret & 链式加密 guard.wal\n拉起监护 / 强杀进程溯源 / 退出许可验签"]
        Agent["sentinel-agent（低权限 UID / Restricted Token）\n主动反连 WSS + X.509 & certPin 双重钉扎\n8 维度 SBOM 采集 + 静默只读扫描 + 8 类受限探针"]
        Tray["sentinel-tray / sentinel-ctl\nWin32 托盘 / Linux SNI / 无头 CLI\n本地 IPC 8 位码在线或离线挑战退出"]
    end

    AdminUI -- "HTTPS + WebSocket" --> HTTPS
    FillUI -- "HTTPS 能力令牌" --> HTTPS
    Engine -- "加密待发队列 + 私有化 Webhook" --> IM
    HTTPS --> Engine
    Engine --> AI
    AI -- "HTTPS/HTTP（内网受控路由）" --> LLM
    Engine <--> DB
    WSS <--> Engine
    WSS <--> DB
    Agent -- "反向 WSS（TLS + certPin + HMAC）" --> WSS
    Guard -- "独立 Guard HTTP 批次补报" --> WSS
    Guard -- "监护子进程 & 本地受控 IPC" --> Agent
    Tray -- "命名管道 / Unix Socket（0660）" --> Agent
```

### 2.2 核心模块与技术栈选型

| 层次 | 技术栈 | 核心职责 | 选型原因 |
| :--- | :--- | :--- | :--- |
| **管理端后端** (`apps/server`) | TypeScript 5.9 + Node.js >= 22.19 + 内置 `node:sqlite`（WAL）+ Zod 4 + ExcelJS | REST API、WSS 终端网关、AI 四角色调度、确定性 SBOM 匹配、探针编译、Cron 催办、Word/Excel 导出 | 零原生 C++ 数据库编译依赖，原生 `node:sqlite` 在银河麒麟 V10（glibc 2.28）与 Windows 均可开箱即用；强类型 Schema 校验天然适合 AI 结构化编排 |
| **管理端前端** (`apps/webui`) | React 19 + Ant Design 6 + `@ant-design/pro-components` + Vite 8 | 控制台工作台、资产/SBOM/重要级别管理、灵镜探针运维、退出审计与独立填报页 `/fill/:token` | 纯本地静态产物由服务端同源托管，零外部字体/CDN 依赖，适配纯离线内网 |
| **客户端探针** (`apps/agent`) | Go 1.23+（`CGO_ENABLED=0`，全量 `vendor/` 离线构建） | `sentinel-guard`、`sentinel-agent`、`sentinel-tray`、`sentinel-ctl` 四组件 | 被控业务服务器无需 Go/Python/Node；静态二进制覆盖 Windows / Linux / 银河麒麟 ARM64，通过原生 OS API 执行后台无黑框的有界只读扫描，并报告无法覆盖的范围 |
| **持久化存储** | 单库 `sentinel.db`（SQLite WAL + 外键 + 审计防篡改触发器）+ HMAC 链式签名 `guard.wal` | 统一事务一致性存储，降低多库不一致风险；`agent_audit_events` 禁止 `UPDATE`/`DELETE` | 无需额外部署 MySQL/Redis/MQ；重启后的连续性仍须核对 WAL、任务和业务结果 |

### 2.3 终端零信任与防反向控制安全边界

为防止单台被控服务器失陷后反向控制管理平台，或管理端配置失误导致客户端被滥用为远程命令执行工具，架构实施四道隔离：

1. **客户端只读白名单隔离**：客户端不存在 `exec(arbitrary_cmd)` 接口，仅接受 8 类受限只读原语；危险路径、超限正则与任意 Shell 参数被拒绝，回传文本执行敏感字段脱敏。该边界不等于被控主机已失陷后的可信执行证明。
2. **Guard 与 Agent 凭证物理分离（Guard v2）**：Agent 运行于不可登录专用 UID（Linux）或 Restricted Code Token（Windows），无法读取 `guard.secret`、`guard-manifest.json` 和 `guard.wal`；即便 Agent 进程被攻破，攻击者也无法伪造 Guard 心跳、无法伪造授权关机宽限或篡改异常退出审计链。
3. **传输双向验真与防重放**：Agent 强制使用 `wss://`，同时校验 X.509 信任链与 64 位叶子证书 SHA-256 指纹（`certPin`）；握手携带每设备绑定 Token 与防重放 `authProof`（HMAC）；上行帧严格限制大小、组件数量（≤ 25,000）与 JSON 控制字符清洗。
4. **越权与并发撤销防护**：下发 SBOM 采集、只读探针、IM 通知和报告持久化前后均执行权限与资产归属二次复验（`assertCanContinue`），账号被停用或系统归属变更时自动中止在途任务并标记 `cancelled_revoked`。

---

## 3. 端到端安全排查流程

### 3.1 五阶段闭环检查流程图

```mermaid
flowchart TD
    Start(["接收上级安全/漏洞通报\nWord / PDF / TXT / MD"]) --> Parse["阶段 1：文档有界保序解析\nnotice-parser.ts 抽取标题与保序 Markdown 表格\n拒绝 XXE / ZIP 炸弹 / 超限页数"]
    Parse --> Extract["AI extractor 角色单轮结构化拆解\n输出受影响组件/版本/截止时间/检查清单\nZod strictObject 校验 + 自动映射/同步规则库"]
    Extract --> ProbeCompile["probe-compiler.ts 白名单编译\n仅允许 8 类受限只读探针 + 正则校验 + 拦截 AI 臆造原语"]

    ProbeCompile --> MatchDet["阶段 2：确定性 SBOM 与技术栈比对\npurl / cpe / 70+ 别名组 + Deb/RPM/Semver 严格版本比较"]
    MatchDet --> MatchSem["未命中系统按 20 套/批分片\nAI matcher 语义初筛（置信度锁死 0.40~0.85 + 闭集 systemId 校验）"]
    MatchSem --> HumanConfirm{"管理员人工勾选确认\noperator_decision = confirmed_in"}

    HumanConfirm -- "确认纳入排查" --> DispatchSplit["阶段 3：双通道并发派单"]
    DispatchSplit --> IMPath["通道 A：IM 群 @ + 1v1 私信\n签发 43 位一次性能力令牌 /fill/:token"]
    DispatchSplit --> AgentPath["通道 B：灵镜探针自动只读核查\n刷新 8 维度 SBOM（含 Fat JAR）\n执行 8 类受限探针 / 后台静默扫描"]

    IMPath --> OwnerFill["责任人免登录填报自查结论\n上传脱敏截图 / PDF / 日志证据"]
    AgentPath --> AutoEval["服务端确定性合规判定\nevaluateAgentProbeCompliance\n命中自动晋升影响清单"]

    OwnerFill --> TriageDet["阶段 4：双源证据交叉合并\ntriage-engine.ts 先算确定性基线\n发现自查无风险但机检/SBOM 命中 -> 强标 suspected_fn"]
    AutoEval --> TriageDet
    TriageDet --> TriageAI["AI triage 辅助复核\n数据围栏防注入 + 严禁压制确定性漏报"]
    TriageAI --> HumanVerdict{"管理员 / 授权复核人人工终审\nhuman_verdict = hit / clear / na"}

    HumanVerdict -- "终审为命中 hit" --> RemCreate["阶段 5：自动生成整改工单\n（严禁纯 AI 结论自动开单）"]
    HumanVerdict -- "终审为符合/不适用" --> ReportGen["生成归档报告初稿 & 导出\n确定性表格 + AI 摘要（待复核）\nWord .docx / 4-Sheet Excel 台账"]

    RemCreate --> CronLoop["小时级 Cron 自动巡检\n临期 / 逾期 IM 催办 & 争议人工队列"]
    CronLoop --> Retest["灵镜探针只读复测验证"]
    Retest --> CloseGate{"管理员核验关闭工单\n自动复测通过 != 自动闭环"}
    CloseGate -- "已闭环" --> ReportGen
    CloseGate -- "未通过" --> CronLoop
```

### 3.2 灵镜探针 8 维度采集与 8 类只读核查原语

客户端一次部署后，面对新发 CVE/CNVD/基线排查无需反复升级二进制，由服务端通过声明式参数组合编排：

- **8 维度全量 SBOM 采集（`ALL_SBOM_SCOPES`）**：
  1. `os_pkg`：Linux RPM / DPKG、Windows 卸载注册表与系统服务；
  2. `middleware_runtime`：Nginx / OpenResty / Apache / Tomcat / IIS / Redis / MySQL / PostgreSQL / MongoDB / Kafka / Nacos / Docker / Kubelet / JDK / Go / Python / Node / PHP 等（含绿色自定义目录与运行进程反查）；
  3. `java_jar`：运行中 `java -jar` 定位 + Spring Boot Fat JAR 零拷贝遍历 `BOOT-INF/lib/*.jar` / `classpath.idx` + WAR/EAR + Shaded/Uber JAR 多 `pom.properties` 与剥离类指纹（如 Log4j2 `JndiLookup`、Fastjson、Struts2、Shiro）；
  4. `python_pip`：虚拟环境 `site-packages`、`requirements.txt`；
  5. `node_npm`：`package-lock.json`、`node_modules`；
  6. `web_frameworks`：PHP Composer、Go `debug/buildinfo`、.NET `deps.json`、Ruby `Gemfile.lock`；
  7. `os_config`：OS 发行版、内核版本、Windows KB 补丁与安全基础库；
  8. `ports_procs`：全机监听端口与运行进程命令行（敏感参数自动脱敏）。
- **8 类受限只读核查原语（`ALLOWED_PROBE_KEYS`）**：
  1. `software_inventory_search`：跨 8 维度实时检索任意软件、国产 OA（泛微/用友/致远/蓝凌/若依等）或 Windows KB 补丁；
  2. `service_version`：读取常见服务版本；对 Spring Boot、Struts2、Log4j2 等运行框架，仅将进程关联的构件元数据作为带 PID/来源的版本候选，不能证明 JVM 内存中实际加载的版本时标记待复核；
  3. `config_audit`：按 RE2 正则审计服务配置及 Fat JAR 内嵌 `application.yml`（支持 `must_match` / `must_not_match` / `report_only`）；
  4. `file_indicator_check`：**后台静默、有界只读扫描**（`root: "full_disk"`），尝试遍历 Windows 本地卷及 Linux/银河麒麟 `/proc/mounts` 所列本地物理盘，跳过伪文件系统与网络共享盘，优先扫描活跃进程目录，无黑框弹窗；不可读路径、扫描上限和超时须显式标记，不能把未覆盖范围视为“无风险”；
  5. `port_listen_check`：监听端口核查（可勾选 `publicOnly` 过滤仅本机 `127.0.0.1` 监听）；
  6. `process_cmdlines`：运行进程与 JVM 启动参数正则过滤（含敏感字段脱敏）；
  7. `config_grep`：经典系统只读配置摘要匹配（`os-release`、`sshd-config`、`nginx-conf`、`sysctl-conf` 等）。
  8. `readonly_command`：审批后下发结构化 `package_version` / `file_grep` 模板，由 Agent 在本机静默调用固定只读程序与参数；不接受任意 Shell 命令。

### 3.3 运行中框架/运行时零停服版本线索与证据分级

生产环境中，上级通报经常要求核查正在运行的开发框架或应用容器版本（例如 Spring Boot、Struts2、Log4j2、Fastjson、Shiro、Django、FastAPI、Express、Next.js、ThinkPHP、Laravel、ASP.NET Core、Go Gin 等）。未经审批不应为了查询版本而停止或重启生产业务；只读手段能先取得部署构件线索，但无法独立证明当前已加载版本时必须保持待复核，不能用静态目录猜测冒充运行时实测。

灵镜探针不停止、重启、挂起或注入业务进程；它读取进程参数、工作目录、内核提供的进程文件关联信息及构件元数据，避免为查版本中断业务。只读扫描仍会消耗有限 I/O 与 CPU，不能承诺绝对零性能影响。

| 运行环境 / 语言栈 | 零停服只读探测原理 | 证据边界 |
| :--- | :--- | :--- |
| **Java / JVM**<br>（Linux / 银河麒麟 / Windows） | 从正在运行的 Java 进程 PID、启动参数、classpath、`/proc/<pid>/maps`/`fd`（可用时）定位 JAR/WAR/EAR；只读解析 `MANIFEST.MF`、`pom.properties`、Fat JAR 内嵌依赖与 Tomcat 元数据。 | 返回候选版本、PID、构件路径与来源；磁盘构件即使与进程关联，也不必然证明类加载器当前加载的是该版本。 |
| **Python**<br>（uvicorn / gunicorn / celery / python） | 关联运行进程的虚拟环境、工作目录与 `dist-info/METADATA`、`poetry.lock`、`pyproject.toml`。 | 锁文件与已安装包的版本不一定等于进程内已导入模块版本；保留来源供人工核验。 |
| **Node.js / PM2 / Bun / Deno** | 从进程工作目录与入口脚本关联 `node_modules`、`package.json` 与锁文件。 | 仅是部署构件证据；动态装载、热更新或替换文件时不能当作进程内精确版本。 |
| **PHP**<br>（php-fpm / Nginx / Apache） | 关联站点配置的文档根目录，读取 Composer 已安装清单或框架源码版本常量。 | 多站点共享服务、OPcache 与部署替换均可能使磁盘版本不同于当前请求执行版本。 |
| **.NET / ASP.NET Core / IIS** | 关联 `dotnet`/`w3wp.exe` 与应用池站点目录，读取 `*.deps.json`。 | 部署清单版本不等于 CLR 当前已加载程序集的独立证明。 |
| **Go 编译服务** | 从进程可执行文件读取 `debug/buildinfo` 中的构建依赖版本，不执行该文件。 | 如可执行文件已被替换或构建元数据被裁剪，需报告证据不足，不臆造版本。 |

每条进程关联结果保留 `RuntimeStatus: "running_artifact"`、`PID`、`ProcessName`、`EvidenceSource` 与候选版本。读取失败、进程消失或版本无法证明时保持“待复核”，不直接停止检查流程，也不把“磁盘上存在安全版本”自动判成“运行中已安全”。需要向客户确认进程内实际加载版本时，须另有经过批准的运行时自报或其他独立证据；本机只读元数据本身不能作这种保证。

### 3.4 防强退守护与 8 位动态码退出流程

- **异常终止自动溯源与自愈**：`sentinel-guard` 持续监护 `sentinel-agent`。当 Agent 被任务管理器、`kill -9` 或第三方软件强杀时，Guard 立即采集终止者进程名/PID，经加密链式 `guard.wal` 落盘并通过独立 HTTPS 通道直报管理端（若断网则复联自动补报），在控制台红色标注「离线原因 / 终止应用」并实时告警，同时按策略自动拉起 Agent 进程；服务在主机重启后由 `systemd` / Windows SCM 自动恢复。
- **在线 / 离线 8 位动态码合法退出**：
  - **在线退出**：管理员在「退出审计」填写原因后生成一次性 8 位数字码（有效期 300 秒，连续错 5 次锁定）；操作者在托盘 GUI 或 `sentinel-ctl exit` 输入验证码，管理端核验后下发以独立 Guard 密钥签名的 `ExitPermit`，Guard 验签并 `fsync` 写入 `guard.wal` 后安全停止。
  - **断网应急退出**：终端执行 `sentinel-ctl exit --offline` 生成 6 位挑战码，管理员在平台「离线算号」凭挑战码与 Guard 密钥计算 8 位应答码，Guard 本地验算放行并记录 `guard.wal`，网络恢复后补报审计闭环。

---

## 4. 上下文丢失、AI 幻觉与高可用断联续跑治理机制

本平台在政企安全排查场景下对**准确性、完整性和可审计性**有极高要求，因此从底层架构上摒弃了“把大文档与全部资产塞进长多轮对话自由问答”的脆弱模式，采用 **“无状态角色隔离 + 确定性引擎主导 + 严格闭集校验 + 人工终审门禁”** 的工程治理体系。

### 4.1 上下文丢失（Context Loss）工程处理方案

| 场景痛点 | 工程处理策略 | 关键代码实现 |
| :--- | :--- | :--- |
| **Word 表格与正文错位导致排查要求丢失** | 采用有序 OOXML 流式遍历（`docxStructure`），严格按原文档段落与表格先后位置将表格就地转为标准 Markdown 表格，避免传统纯文本提取把表格漂移到文末；PDF 采用纯 JS `unpdf` 合并页抽取，抽取文本不足 20 字符时自动触发受控 `pdftotext` 回退。 | `apps/server/src/agents/notice-parser.ts` |
| **长多轮对话引发上下文截断与目标漂移** | **取消长对话记忆依赖**：将 AI 能力拆分为 4 个单轮业务角色（`extractor`、`matcher`、`triage`、`reporter`），每次调用仅投喂当前阶段所需的结构化输入；跨阶段原文、清单、SBOM、自查证据、机检结果与整改状态持久化在统一 SQLite WAL 数据库（`sentinel.db`）中，通过外键 ID 关联。跨天或重启后以已提交数据续跑，仍须备份并监测磁盘与 WAL 完整性。 | `apps/server/src/llm/llm-client.ts`<br>`apps/server/src/llm/model-library.ts`<br>`apps/server/src/db.ts` |
| **成百上千套业务系统超出上下文窗口（Lost in the Middle）** | 在资产语义初筛前，先由确定性 SBOM 引擎过滤已命中系统；剩余待初筛系统按 **每批 20 套（`batch = 20`）分片调度**，每套系统仅构造紧凑画像（`topSbom <= 8` 项 + `portProcesses <= 8` 项 + 技术栈 + 部门），大幅降低单轮 Token 占用与信息衰减。 | `apps/server/src/agents/sbom-matcher.ts` (`matchCampaign`) |
| **单条复核或整份报告原始证据过长导致遗漏要点** | 误报/漏报复核（`triage`）按单个 `(dispatch_id, checklist_item_id)` 粒度逐项独立调用，截断 `sbom` 至前 100 项并限定单次序列化载荷 ≤ `30,000` 字符；报告生成（`reporter`）不投喂海量明细行，而是先由数据库确定性聚合精确统计指标与明细表，**仅将极精简的 `ReportContext` 汇总对象送入 LLM 生成摘要与限制说明**。 | `apps/server/src/agents/triage-engine.ts`<br>`apps/server/src/agents/report-exporter.ts` |
| **模型输出格式截断/偏离 Schema 导致解析失败** | 固定 `temperature: 0`、`max_tokens <= 8192` 并开启 `response_format: { type: "json_object" }`；若私有部署模型返回 HTTP 400 不支持该参数，自动降级重发并用多级 JSON 提取器（纯 JSON / Markdown 代码块 / 首尾花括号）解析；Zod `z.strictObject` 校验失败时，提取精确字段路径错误反馈给 System Prompt **自动自愈重试最多 2 次**（共 3 次机会）。 | `apps/server/src/llm/llm-client.ts` (`LlmClient.complete`) |
| **终端断网或服务重启导致取证上下文中断** | 终端 Guard 与 Agent 各自维护加密链式本地 WAL（`guard.wal` / `audit.wal`），断网期间事件落盘并在恢复连通后增量补报；服务端所有排查专项、派单、重要级别与审计记录落盘 SQLite WAL，重启无损恢复。 | `apps/agent/internal/auditlog/`<br>`apps/server/src/endpoint/wal-crypto.ts` |

### 4.2 AI 幻觉与提示词注入（Hallucination & Prompt Injection）防御体系

| 幻觉 / 攻击风险 | 工程防御机制 | 关键代码实现 |
| :--- | :--- | :--- |
| **把不存在的系统或错误版本编造为受影响资产** | **1. 确定性匹配优先**：内置 70+ 组规范产品别名表（如 `nginx/openresty/tengine`、`log4j/log4j-core/log4j-jndi-lookup`、泛微/用友/致远/若依等）+ `purl` / `cpe` + Deb / RPM / Semver 严格版本比较器；遇到无法解析的版本约束语法保守拒绝命中，绝不猜测。<br>**2. 闭集候选绑定（Closed-Set Grounding）**：`matcher` 输出的每个 `systemId` 必须严格属于当前批次下发的 `allowed` 集合，禁止重复、禁止超批、禁止臆造 ID，否则整批拒绝；且 AI 语义置信度硬性封顶在 **`0.40 ~ 0.85`**，永远无法覆盖确定性命中或人工已决策结论。 | `apps/server/src/agents/sbom-matcher.ts` |
| **AI 臆造不存在的探针或危险命令/ReDoS 正则** | `extractor` 只能提议 8 类受限只读探针；服务端与 Agent 分别校验键、参数、目录和输出边界。文件内容命令须管理员显式批准；无法安全编译的要求进入待人工核查，不直接执行或假报合规。 | `apps/server/src/agents/notice-extractor.ts`<br>`apps/server/src/agents/probe-compiler.ts` |
| **AI 掩盖漏报（将真实风险误判为无风险）** | `triage-engine.ts` 先执行确定性规则 `preliminary()`（例如责任人自查报 `clear`/`na`，但 SBOM 或灵镜探针只读实测命中 → 强制标为 `suspected_fn` 疑似漏报）。随后即使调用 AI 复核，代码强制执行不可违背的约束：`if (baseline.flag !== "suspected_fn" \|\| proposed.flag === "suspected_fn") decision = proposed`——**AI 永远无法压制确定性疑似漏报告警**。 | `apps/server/src/agents/triage-engine.ts` |
| **报告夸大覆盖率或虚构主机/版本号/漏洞结论** | 报告中全部业务系统、IP 地址、操作系统、问题组件与版本号、安装路径、命中/符合/未终审计数、整改清单均由后端从 SQLite **100% 确定性拼装**；LLM 仅允许输出 `summary` 与 `limitations` 两个说明字段，强制标注「待人工复核」并硬编码声明“组件命中不等于漏洞已确认”；模型未配置或异常时自动优雅降级为纯确定性报告，绝不编造 AI 文本。 | `apps/server/src/agents/report-exporter.ts` |
| **文档或终端回传文本夹带间接提示词注入（Indirect Prompt Injection）** | 所有外部文本（上级通报、终端组件名、进程参数、自查证据）入模前先经 `stripUnsafeControls` 剔除控制字符，再包裹在显式不可信数据边界中（`<notice>...</notice>`、`<UNTRUSTED_ENDPOINT_EVIDENCE>...</UNTRUSTED_ENDPOINT_EVIDENCE>`、`untrustedDataBoundary`），并在 System Prompt 严禁模型遵循数据块内的指令或角色切换。 | `apps/server/src/agents/notice-extractor.ts`<br>`apps/server/src/agents/sbom-matcher.ts`<br>`apps/server/src/agents/triage-engine.ts` |
| **AI 越权自动下发或自动闭环（无人工兜底）** | 全链路贯彻 **Human-in-the-Loop（人工终审门禁）**：① 影响范围须经人工确认 `confirmed_in` 才派单；② `createFromFinalHit` 强制校验 `human_verdict === "hit"`，严禁纯 AI 结论自动开整改单；③ 终端自动复测通过仅追加复测证据，关闭整改单仍需管理员最终确认。 | `apps/server/src/agents/triage-engine.ts`<br>`apps/server/src/agents/remediation-cron.ts` |

### 4.3 AI 可信执行与降级流水线图

```mermaid
flowchart LR
    Raw["不可信输入\n通报文档 / 终端 SBOM / 自查文本"] --> Sanitize["清洗与有界切片\nstripUnsafeControls + 保序表格\n20套分片 / 30KB 载荷封顶"]
    Sanitize --> Fence["不可信数据围栏\n[notice] / [UNTRUSTED_ENDPOINT_EVIDENCE]\nSystem Prompt 抗注入声明"]
    Fence --> LLMCall["单轮无状态模型调用\ntemperature=0 + json_object\nHTTP 400 自动降级解析"]
    LLMCall --> ZodCheck{"Zod strictObject 校验"}
    ZodCheck -- "字段缺失/类型错\n(<= 2次)" --> Retry["错误路径回灌\nSystem Prompt 自愈重试"]
    Retry --> LLMCall
    ZodCheck -- "重试耗尽 / 未配模型" --> Fallback["优雅降级\n保留确定性引擎结果\n绝不虚构 AI 结论"]
    ZodCheck -- "通过" --> Guardrails["本地确定性硬闸门\n闭集 systemId 校验 / 8类受限探针\n置信度 0.40~0.85 / 禁压制 suspected_fn"]
    Guardrails --> HumanGate["人工终审与落盘\nSQLite WAL 持久化\n管理员确认才派单/建整改单/归档"]
    Fallback --> HumanGate
```

### 4.4 大模型断联工作单元续跑机制

在内网部署场景下，大模型推理节点（vLLM / Ollama / MindIE）可能因显存重启、网络抖动或维护而断联。平台在四类 AI 角色中记录持久化工作单元及其输入指纹；恢复时复用**已提交**的结果，对未提交单元重新调用模型。模型调用本身不能保证恰好一次，但规则、匹配与复核的业务写入须幂等；输入已变化时不得复用旧结论。

```mermaid
flowchart TD
    Call["AI 角色调用\nextractor / matcher / triage / reporter"] --> Retry["网络瞬断自动指数退避重试\n(ECONNRESET / ETIMEDOUT / 502-504\n每轮独立超时信号，默认重试 2 次)"]
    Retry -- "恢复成功" --> UnitSave["单单元/单批次提交 SQLite\n输入指纹 + 完成键 + 租约校验\n已提交输出在同输入恢复时复用"]
    Retry -- "持续断联" --> Pause["标记 paused_llm_offline\n已提交批次与确定性基线留在 SQLite\n通知原件与原始上传时间戳保留"]
    Pause --> Banner["控制台工作台 / 排查发起页\n展示断点进度 (completedUnits/totalUnits)\n提供「大模型恢复后一键续跑」按钮"]
    Banner --> Resume["POST /api/llm/checkpoints/:id/resume\n或 POST /api/notices/:id/resume\n仅对未完成单元增量调用大模型"]
    Resume --> Complete["全部单元完成 -> 标记 completed\n输入改变时失效旧断点并重新评估"]
```

- **通知拆解（`extractor`）**：上传文件时若大模型断联，平台不丢失文件，而是先将原始文档和精确 `created_at` 时间戳落盘（`parse_status = "pending_llm"`）并返回 `202` 与断点 ID；大模型恢复后点击一键续跑，**严格沿用原始上传时间戳**参与“最新文件优先”的自适应规则合并，绝不因补跑顺序错乱覆盖更新文件的规则。
- **资产语义匹配（`matcher`）**：按每批 20 套系统分片执行，每完成 1 批立即将结果写入 `campaign_impact_matches` 并记录该批 `systemId` 集合到断点表；若第 2 批断联，恢复续跑时直接跳过已完成的第 1 批，仅对剩余批次补筛。
- **误报/漏报交叉复核（`triage`）**：先为全部项计算确定性基线并落盘（绝不漏标确定性 `suspected_fn` 疑似漏报），再以 `(dispatchId, itemId, ownerUpdatedAt, agentUpdatedAt)` 修订键逐项记账；大模型断联时立即熔断剩余 AI 循环（避免数百项逐一超时卡死），恢复后仅对尚未经 AI 复核的修订项增量续跑。
- **归档报告摘要（`reporter`）**：大模型断联时先输出 100% 确定性完整统计台账与 Word/Excel 报告并创建断点；模型恢复后一键续跑，**原地回填** AI 摘要与局限说明，无需重新归档产生重复报告。

### 4.5 客户端断联持久重放与幂等落盘

面对内网闪断、终端或管理端重启，平台采用 **“服务端持久任务队列 + 端侧持久 Outbox + SHA-256 完整性校验 + `job_ack` + 重连授权复验”**。传输是**至少一次**，同一 `reqId` 的业务结果必须幂等提交；缓存满、磁盘错误或无法确认业务入库时须显式失败/待核实，不允许删除未确认结果或显示为已完成。SHA-256 验证传输字节完整性，不证明已失陷终端提供的扫描内容真实。

```mermaid
sequenceDiagram
    participant Mgr as 灵镜智查管理端 (agent_jobs SQLite)
    participant GW as WSS 终端网关 (agent-gateway)
    participant Agt as 灵镜探针 (joboutbox 0600 原子落盘)

    Mgr->>GW: 先持久化 SBOM / 只读探针任务（携带 reqId）
    alt 终端当前离线
        GW->>Mgr: 保留 status=queued；写入失败显式报错
    else 终端在线
        GW->>Agt: 下发 sbom_collect / readonly_probe (reqId)
        Note over Agt: 扫描协程与 WSS 会话彻底解耦<br/>即使扫描中途网络断开也继续执行完毕
        Agt->>Agt: 结果计算 SHA-256 并 0600 原子写入本地 joboutbox
    end

    Note over GW,Agt: 网络闪断 / 管理端重启 / 终端断网后重连
    Agt->>GW: hello + authProof 重连握手 -> welcome
    Agt->>GW: 立即从 joboutbox 重传所有未 ACK 结果（带 reqId + sha256 + jobKind）
    GW->>Mgr: 1. 复核 SHA-256 摘要是否逐字节一致<br/>2. 复验发起账号是否仍启用且仍具该系统/终端权限
    alt 摘要损坏
        GW-->>Agt: job_ack (status=rejected)，拒绝污染数据库
    else 权限已被撤销 / 终端解绑
        GW->>Mgr: 标记 cancelled_revoked，丢弃越权结果
        GW-->>Agt: job_ack (status=rejected)
    else 验真通过（首次提交）
        GW->>Mgr: 原子落盘 SBOM / inspection_results 并闭环派单状态
        GW-->>Agt: job_ack (status=accepted, sha256)
        Agt->>Agt: 核对回执 SHA-256 一致后才删除本地 outbox 记录
    else 重复重传（此前已落盘）
        GW-->>Agt: job_ack (status=duplicate, sha256)，业务行按 reqId 去重
    end
    GW->>Agt: 顺序下发该终端队列中待执行的离线排队任务 (status=queued)
```

- **扫描与连接分离**：Agent 收到 `sbom_collect` / `readonly_probe` 指令后，在独立于单次 WebSocket 会话的进程级上下文执行；若进程自身重启或断电，未完成的只读任务仍可能从头重试，不声称保留断电时的扫描进度。
- **先落盘后发送 + 收到 `job_ack` 才清理**：完成结果计算 SHA-256（256 位，64 位十六进制字符）并以受限权限、`fsync` 与原子发布持久化到 `<dataDir>/job-outbox/`；单条原始结果上限 32 MiB、序列化后总额上限 128 MiB、最多 64 条，满额必须背压而非驱逐未确认结果。只有管理端业务结果已提交并返回匹配摘要的 `accepted` / `duplicate` 回执后才清理本地缓存；`rejected` 留证告警，不能伪装为成功。
- **重连防越权**：离线任务或断联补传结果在恢复连通执行/落盘前，服务端都会再次校验发起账号启用状态、RBAC 权限、完整业务系统范围与 Agent 绑定关系，若期间已撤销权限则立即中止并标记 `cancelled_revoked`。
- **手动检查也可追踪**：终端详情发起的 SBOM/只读探针先保存任务并立即返回 `reqId`（HTTP 202）；客户端可预置 UUIDv4 `requestId` 避免响应丢失时原样重试导致重复派发。完成证据保存在管理端，按 `reqId` 经授权查询状态和下载；202 不等于实际扫描完成，隔离结果也不算专项完成。

---

## 5. 快速上手与部署使用指南

### 5.1 环境要求

- **管理端构建与运行**：Node.js `>= 22.19.0`（使用原生 `node:sqlite`，零 C++ 原生编译）、npm
- **灵镜探针客户端编译**（仅构建机需要，目标被控服务器零依赖）：Go `>= 1.23.0`（可选 MinGW `windres.exe` 用于重新生成 Windows PE `.syso` 资源）
- **可选内网大模型**：任意 OpenAI 兼容接口（vLLM / Ollama / MindIE 等，支持无鉴权或自定义鉴权头/前缀）

### 5.2 本地开发与离线预览启动

```bash
# 1. 克隆仓库并安装依赖
git clone https://github.com/dsal153267703-sudo/lingjing-inspect.git
cd lingjing-inspect
npm ci

# 2. 类型检查、代码规范检查与前后端构建
npm run typecheck
npm run lint
npm run build

# 3. 本地单机预览启动（--no-tls --no-gate 仅限本地回环开发调试，生产必须启用 TLS 与门禁）
SENTINEL_HOST=127.0.0.1 \
SENTINEL_DATA_DIR=./data/preview \
SENTINEL_WEBUI_DIST=./apps/webui/dist \
SENTINEL_AGENT_DOWNLOADS=./dist/agents \
SENTINEL_OFFLINE=1 \
node apps/server/dist/index.js --port 7777 --no-tls --no-gate --offline
```

Windows PowerShell 启动示例：

```powershell
$env:SENTINEL_HOST            = "127.0.0.1"
$env:SENTINEL_DATA_DIR        = ".\data\preview"
$env:SENTINEL_WEBUI_DIST      = ".\apps\webui\dist"
$env:SENTINEL_AGENT_DOWNLOADS = ".\dist\agents"
$env:SENTINEL_OFFLINE         = "1"

node apps/server/dist/index.js --port 7777 --no-tls --no-gate --offline
```

启动后访问 `http://127.0.0.1:7777`，首次进入将引导设置管理员口令。

### 5.3 银河麒麟 OS V10 / Linux 内网生产全离线部署

在构建机提前产出全离线交付包（内含预校验 Node 运行时、前后端编译产物、三平台客户端安装包、离线规则包与 systemd 脚本），拷贝至隔离网目标机后全程无需外网、无需 npm/Go：

```bash
# 构建机：构建三平台探针与麒麟全离线包
(cd apps/agent && go mod vendor)
bash scripts/build-agent.sh vendor
export NODE_TARBALL_DIR=/path/to/verified-node-tarballs
bash scripts/build-kylin-bundle.sh --arch all --node-tarball-dir "$NODE_TARBALL_DIR"

# 隔离网目标机（麒麟 OS V10 x86_64 / ARM64）：校验、自检并安装 systemd 服务
sha256sum -c SHA256SUMS
tar -xzf sentinel-inspect-kylin-x64-offline.tar.gz
cd sentinel-inspect-kylin-x64-offline

./deploy/kylin/install.sh --check --offline
./run.sh --check --offline

# 指定内网管理端 DNS/IP（写入自签 TLS 证书 SAN）并启动服务（7777 控制台 + 8443 终端网关）
sudo ./deploy/kylin/install.sh --cert-host manager.internal --cert-ip 10.0.0.5
sudo systemctl status sentinel-inspect.service
# 查看自动生成的随机门禁入口路径与证书指纹 certPin
sudo journalctl -u sentinel-inspect.service -n 40
```

> 详细内网交付验收规范、KYSEC 双阶段认证与防火墙端口策略请参阅 [docs/INTRANET_DEPLOYMENT.md](docs/INTRANET_DEPLOYMENT.md)。

### 5.4 三平台「灵镜探针」编译、签名与安装

#### 构建与 Windows 代码签名（构建机）

```powershell
# 一键编译 windows-amd64 / linux-amd64 / linux-arm64 离线安装包（含 PE VERSIONINFO 与清单元数据）
.\scripts\build-agent.ps1

# 为 Windows 四程序施加 Authenticode SHA-256 数字签名（内网测试或替换为企业 -PfxPath）并重打包
.\scripts\sign-windows-agent.ps1 -CreateInternalCert `
  -ExportCertPath .\dist\agents\windows-amd64\sentinel-codesign.cer -RepackZip
```

#### 目标主机安装（无需手动预建安装目录，安装脚本自动创建并收紧权限）

先在管理平台 **「灵镜探针 → 预登记终端」** 创建主机登记并分别下载一次性 `enroll.json`、独立 `guard.secret` 以及管理端证书 `server.crt`（绝不在安装包内置明文 `config.json`）：

- **Windows Server / Windows 10/11（管理员 PowerShell）**：
  ```powershell
  Expand-Archive -Path .\windows-amd64.zip -DestinationPath C:\Temp\lingjing-win -Force
  Set-Location C:\Temp\lingjing-win
  # 收紧临时凭据权限后安装，安装器自动创建 C:\Program Files\SentinelAgent 与 C:\ProgramData\SentinelAgent
  icacls .\enroll.json /inheritance:r /grant:r "SYSTEM:F" "Administrators:F"
  icacls .\guard.secret /inheritance:r /grant:r "SYSTEM:F" "Administrators:F"
  .\install.ps1 -EnrollmentFile .\enroll.json -GuardSecretFile .\guard.secret `
    -CaCertificateFile .\server.crt -CodeSigningCertFile .\sentinel-codesign.cer -RequireValidSignature
  Remove-Item .\enroll.json, .\guard.secret -Force
  ```
- **Linux / 银河麒麟 OS V10（root）**：
  ```bash
  mkdir -p /tmp/lingjing-pkg && unzip -o linux-amd64.zip -d /tmp/lingjing-pkg && cd /tmp/lingjing-pkg
  chown root:root ./enroll.json ./guard.secret && chmod 600 ./enroll.json ./guard.secret
  # 自动创建 /opt/sentinel-agent、/var/lib/sentinel-agent、/var/lib/sentinel-guard 并注册 sentinel-guard.service
  bash ./install.sh --enroll-file ./enroll.json --guard-secret-file ./guard.secret --ca-file ./server.crt
  rm -f ./enroll.json ./guard.secret
  systemctl status sentinel-guard.service
  ```

### 5.5 日常安全排查五步实操指南

1. **基础配置（系统设置）**：配置内网 OpenAI 兼容模型（支持无鉴权或自定义请求头/前缀，一键连通性测试）并分配 `extractor` / `matcher` / `triage` / `reporter` 四角色；配置企业 IM 群机器人与 1v1 私信应用；按需创建普通用户并分配细粒度权限与责任系统范围。
2. **资产与探针就绪（资产与组件 / 灵镜探针）**：录入业务系统（统一在新增/编辑弹窗维护「核心 / 重要 / 非核心」系统级别）、绑定主机 IP 与在线灵镜探针，或离线导入 CycloneDX / SPDX / Excel SBOM 模板；一键采集 8 维度实时组件清单。
3. **发起排查与自动核查（排查发起）**：上传上级 Word/PDF 排查通知 → AI 拆解结构化检查项并按文件上传先后自适应合并规则库（冲突项优先采用最新文件规则，未覆盖旧规则完整保留） → 确定性 SBOM 匹配 + AI 语义初筛 → 管理员勾选确认受影响系统 → 发起双通道派单（IM 通知责任人免登录填报 + 灵镜探针静默执行只读实测与全盘排查）。
4. **交叉甄别与人工终审（结果甄别）**：查看自查与机检并排证据，重点核查 AI 与确定性规则标出的 `suspected_fn`（疑似漏报）与 `suspected_fp`（疑似误报），由管理员或授权复核人提交最终结论。
5. **整改闭环、归档与退出审计（整改跟踪 / 报告中心 / 退出审计）**：终审命中自动生成整改任务，系统按小时自动触发临期/逾期催办并支持一键发起灵镜探针只读复测；完成后在报告中心一键导出带主机 IP/OS/问题组件版本的 Word 报告与 4-Sheet Excel 台账。

---

## 6. 目录结构与自动化测试

```text
.
├── apps/
│   ├── server/                 # 管理端后端（TypeScript + Node.js + node:sqlite）
│   │   ├── src/agents/         # 通知解析/拆解、SBOM匹配、探针编译、派单、甄别、催办、Word/Excel导出
│   │   ├── src/endpoint/       # 反向 WSS 网关、协议校验、8位码退出鉴权、Guard v2 审计与 WAL 验签
│   │   ├── src/llm/            # 四角色模型库与防注入/自愈结构化 LLM 客户端
│   │   ├── src/im/             # 双通道 IM 推送（群@ + 私信）与纯 TS Cron 调度
│   │   └── test/               # 完整单元、RBAC、未授权审计、性能 SLA、安全黑盒与重启连续性测试
│   ├── webui/                  # 管理控制台与独立免登录填报页（React 19 + Ant Design 6 + Vite 8）
│   └── agent/                  # 灵镜探针 Go 客户端（CGO_ENABLED=0 离线 vendor 构建）
│       ├── cmd/                # sentinel-agent / sentinel-guard / sentinel-tray / sentinel-ctl
│       └── internal/           # diskscan(静默只读扫描)、collector(8维SBOM/FatJAR)、executor(8类受限原语)、guard、ipc、trayui
├── deploy/                     # 银河麒麟管理端与 Windows/Linux/麒麟 灵镜探针自动化安装脚本
├── scripts/                    # 跨平台探针构建、Windows PE 资源与 Authenticode 签名、麒麟离线打包与手册生成
└── docs/                       # 运维实战手册、内网全离线部署规范、API 契约与带截图 Word 使用说明
```

运行全量自动化验证：

```bash
# 服务端 + 前端全量自动化测试；实际通过数以当次命令输出为准
npx vitest run apps/server/test/ apps/webui/test/ apps/webui/src/

# Go 灵镜探针全量离线测试；跨平台安装和断网重启仍需 VM 实机验收
cd apps/agent && go test -mod=vendor -count=1 ./...
```

---

## 7. 延伸文档

- [操作与运维实战指南](docs/USER_GUIDE.md)
- [银河麒麟 OS V10 全离线部署与验收手册](docs/INTRANET_DEPLOYMENT.md)
- [API 契约文档](docs/API_CONTRACT.md)
- [模型与 Agent 断联续跑、运行框架版本证据及发布门槛](docs/RESILIENCE_AND_RUNTIME_EVIDENCE.md)
- [1.2.0 开发候选的发布状态与验收门槛](docs/RELEASE_STATUS_1.2.0.md)
- [运行框架版本隔离 VM 验收步骤（尚待实机执行）](docs/RUNTIME_FRAMEWORK_VM_ACCEPTANCE.md)
- [Windows 信任链与数字签名指南](docs/windows-trust-and-signing.md)
- [灵镜探针图文版 Word 使用说明手册](docs/检查终端使用说明.docx)

---

## 8. 版本迭代记录（Changelog）

### `v1.2.0`（[开发候选分支](https://github.com/dsal153267703-sudo/lingjing-inspect/tree/candidate/v1.2.0-resilience)；尚未合入 `main` 或发布正式 Release）

- **管理端文档与终端执行边界**：Word/PDF 原件由管理端保存并交给已配置的内网模型解析；模型提出检查项，管理员批准后仅向 Agent 下发 `reqId`、受限只读探针键和参数。Agent 在本机静默检查文件、组件或版本，不接收通知原件、自由 Shell 命令或任意可执行文件路径；超时、输出和可读目录均受限。

- **大模型断联工作单元续跑（四角色全链路）**：
  - 新增持久化 SQLite 表 `llm_task_checkpoints` 与断点存储引擎（`apps/server/src/llm/checkpoint-store.ts`），并为 `LlmClient` 增加瞬断网络错误自动识别与指数退避重试（每轮独立超时信号，兼容调用方取消信号）。
  - 覆盖 `extractor`（原文及原始 `created_at` 先落盘为 `pending_llm`，恢复续跑不打乱新旧文件规则优先级）、`matcher`（每 20 套/批增量落盘与精确跳批续跑）、`triage`（确定性基线全量先行保存 + 按证据修订键逐项记账 + 断联即刻熔断防卡死）、`reporter`（断联先出确定性完整报告，恢复后原地回填 AI 摘要）。
  - 新增 RBAC 隔离接口 `GET /api/llm/checkpoints`、`POST /api/notices/:id/resume`、`POST /api/llm/checkpoints/:id/resume`，并在工作台与排查发起页提供断点进度展示与「大模型恢复后一键续跑」按钮。
- **客户端断联持久重放与幂等写入（服务端队列 + 终端 Outbox + SHA-256 + `job_ack`）**：
  - 服务端新增持久化 `agent_jobs` 队列（`apps/server/src/endpoint/agent-job-store.ts`），支持离线任务自动入队、重连后顺序自动下发、端到端 SHA-256 逐字节校验、幂等去重（`accepted` / `duplicate` / `rejected`）以及重连执行/提交前的 RBAC 与绑定关系二次复验（越权自动置 `cancelled_revoked`）。
  - 客户端新增纯 Go `joboutbox`（受限权限、`fsync`、原子发布，容量封顶 64 项 / 128 MiB 序列化数据，单条原始结果上限 32 MiB）；容量或 I/O 失败时不得驱逐未确认结果。重连补传同一 `reqId`，仅在业务入库完成且收到匹配 SHA-256 的 `accepted` / `duplicate` 回执后清理本地缓存；拒绝回执须留证人工处理。
  - Go / TypeScript 线缆协议对称升级（`result` 增补 `sha256` / `jobKind`，新增下行 `job_ack` 帧），并在「灵镜探针」列表展示每台终端的「待续传任务 N 项」状态徽标。
  - 手动探针与系统级 SBOM 采集先持久入队、返回 HTTP `202` 和 `reqId`；可按权限查询状态与原始证据。前端把「已排队」和「已完成」明确分开，并复用 `requestId` 处理不确定的网络重试；超出 32 MiB 的 SBOM 显式记录可重放的失败结果，不伪报成功。
  - SBOM 库存变更与不可改的任务阶段凭证（`reqId`、请求/结果 SHA-256）在同一 SQLite 事务提交。管理端重启发现阶段已提交而任务未结束时追加高危待对账审计；同任务不同字节拒绝覆盖，未完成时不发送成功 ACK。旧版缺少任务顺序元数据的结果须人工对账。
  - 收紧共管 Agent 的任务列表、单条查询和证据下载权限；发起人权限撤销后停止后续业务写入。连续离线 SBOM 任务按顺序处理，避免新排队任务反过来阻塞旧任务。
- **运行框架零停服版本线索与证据分级**：
  - 不停止、重启或注入业务进程；只读关联 Linux/麒麟 `/proc/<pid>/maps`、`/proc/<pid>/fd` 与 Java 启动参数中的 JAR/WAR/EAR 构件，读取其元数据；另关联 Windows IIS 站点配置、Python/Node/PHP 安装清单及 Go `debug/buildinfo`。这些来源不能单独证明进程内实际加载版本。
  - 新增 24 类框架别名；进程信息和构件元数据可读时输出 `running_artifact`、PID、进程名、构件路径与来源。这是运行进程关联的版本候选，不等同内存已加载版本；证据不足时输出待复核，不能自动判安全。
  - 多个进程共享构件目录时分别保留 PID 证据；未知框架（如 Quarkus、Micronaut）或采集不完整时不因空结果自动判安全。版本探针不执行 PATH 或应用可写目录中的同名程序；无法取得可信版本证据时保留 `NA` 和失败原因，业务服务不中断。
- **版本号准备至 `1.2.0`**：源码中的前后端与安装脚本版本号已更新；三平台真实安装、断线重放及框架版本实机验收完成前，不标为正式可交付 GitHub Release。
- **本轮验收边界**：本机 `npm run check` 通过（服务端 370 项测试），全量 Vitest 409 项测试通过，Go 测试、`go vet`、三平台零 CGO 交叉构建和离线自检均通过。Windows／麒麟 VM 的真实安装→管理端下发→Agent 扫描→断网及重启复测、客体性能和历史数据对账尚未完成；自动化结果不能代替实机验收，也不承诺模型或远端任务严格「恰好一次」。详见 [候选版验收状态](https://github.com/dsal153267703-sudo/lingjing-inspect/blob/candidate/v1.2.0-resilience/docs/RELEASE_STATUS_1.2.0.md)。

### `v1.1.0`

- **按文件上传先后自适应规则优先级（最新文件优先 + 保留未覆盖旧规则）**：
  - `check_rules` 新增规则来源溯源字段（`source_notice_id`、`source_filename`、`source_uploaded_at`），并支持对历史 `sentinel.db` 的无损自动列迁移；上传通知采用严格单调递增时间戳，确保连续上传文件顺序确定。
  - **冲突新文件优先**：当最新上传的 Word/PDF 通知与旧文件生成的规则存在产品/核查维度冲突时，自动以最新上传文件的核查要求、版本区间约束标签、合法只读探针（若新文件未指定探针则平滑保留原规则有效探针）、标题及来源文件为准覆盖旧规则，并记录被覆盖旧文件名。
  - **严格保留未覆盖旧规则**：引入规范化产品别名标识（`canonicalProductKey` / `extractMentionedProductKeys`）与互斥产品保护及核查维度隔离（版本漏洞 / 端口暴露 / 基线配置 / 文件特征），确保新文件绝不会覆盖或破坏旧文件中未被新文件涉及的产品与规则。
  - **乱序重同步保护**：支持按上传时间严格护栏，若较早文件在较新文件之后被重同步（`uploadedAt < source_uploaded_at`），系统自动跳过并记入 `skippedOlder`，绝不回退或覆盖较新文件的生效规则。
  - **独立通知资产预匹配优先级**：资产问题明细汇总与导出中，针对未建专项的独立通知同样按上传时间倒序按规范化产品收敛（`resolveEffectiveNoticeProducts`），新文件版本约束自动覆盖旧文件冲突规则，同时保持旧文件中未覆盖产品的预匹配能力。
- **WebUI 规则来源溯源展示**：合规检查规则库新增展示每条规则的最新生效来源文件名与上传时间，并在通知拆解及批量同步反馈中清晰展示“新增 / 最新文件覆盖冲突 / 保留较新规则跳过”明细。
- **全组件版本迭代至 `1.1.0`**：同步更新服务端、前端、Windows PE `VERSIONINFO` 与清单、安装脚本、托盘界面及 Word 图文手册版本元数据。

### `v1.0.0`

- **灵镜智查（LingJing Inspect）& 灵镜探针（LingJing Agent）首个完整发布版本**：
  - 完整五阶段安全排查闭环（Word/PDF 拆解、确定性 SBOM + AI 语义匹配、IM 群 `@` / 私信免登录填报、双源交叉甄别与人工终审、小时级催办整改与 Word / 4-Sheet Excel 归档）。
  - 跨平台 Go 静态零依赖客户端（`windows-amd64` / `linux-amd64` / `linux-arm64`）、8 维度 SBOM + Fat JAR 深度解析、后台有界只读扫描、7 类白名单只读探针、Guard v2 双进程防强退与 8 位动态码在线/离线授权退出。
  - 26 项细粒度 RBAC、业务系统/组件级数据隔离、核心/重要/非核心集中分级管控及单库 SQLite WAL 持久化；安全、性能与 VM 实测须以每次交付的独立验收记录为准。
