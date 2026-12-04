# 独立研发技术方案：AI 驱动安全排查与跨平台受控检查 Agent 平台（Codex 完整开发指南）

> **设计来源**：深度学习并剥离提炼 `zgsfsec/Full-Chain-Sentinel-System`（v2.3.7）的工程架构、语言选型、反连传输、AI 结构化调度、定时与 IM 机制，**完全剔除所有渗透测试、漏洞利用、MITM/Fuzz、红队隧道、公网测绘与 Kali Docker 依赖**，从零独立设计、构建专用于需求图的 **“AI 安全排查全流程闭环 + 跨平台受控检查端”** 平台。

![需求原文参考](C:/Users/ASUS/.gemini/antigravity/brain/8f102501-b634-456b-b53f-6e346a3d93cd/.user_uploaded/media_1796348822658_a7694762.jpg)

---

## 0. 从原仓库提炼的架构基因与独立研发设计原则

### 0.1 对 `Full-Chain-Sentinel-System` 架构与语言机制的“取与舍”

| 维度 | 原仓库 `Full-Chain-Sentinel-System` 实现特征 | 独立研发系统（`SentinelInspect`）的汲取与优化演进 |
| --- | --- | --- |
| **管理端语言与运行时** | TypeScript (ESM) + Node.js (`>= 22.19.0`) + 内置 `node:sqlite`（`DatabaseSync`，`sqlite.ts` 动态兼容 Node/Bun），零 C++ `better-sqlite3` 编译，单进程自带 HTTPS/WSS 与静态前端托管 | **全面继承并简化**：统一使用 `TypeScript 5.9.3` + `Node.js >= 22.19.0` + 原生 `node:sqlite`（WAL 模式）。不绑定实验性 TS 7 或第三方重型数据库中间件，在麒麟 OS V10（`glibc 2.28` `x86_64`/`arm64`）开箱即跑 |
| **前端控制台架构** | React 19 + Ant Design 6 + `@ant-design/pro-components` + Vite 8，构建为无外部 CDN 依赖的静态文件由后端同源服务 | **全面继承**：保留这套高完成度政企级表格/表单技术栈与纯本地资源打包纪律，页面重塑为纯排查工作台 + 终端退出审计 + `/fill/:token` 独立轻量填报页 |
| **检查端（客户端）语言** | 仓库内 Go 模块与移动端 Bridge 展示了 **“Go `CGO_ENABLED=0` 静态单二进制 + 独立 Watchdog 守护进程 + 反向 `WSS` + `certPin`”** 架构 | **全面继承并跨平台重构**：新建纯 Go（`go 1.23.0`，`CGO_ENABLED=0`）检查端工程，一份代码静态产出 `windows/amd64`、`linux/amd64`、`linux/arm64` 4 个组件，内置桌面托盘 8 位密码框与三层防强退审计 |
| **反向 WebSocket 与传输** | `device-transport.ts` 实现 `PendingRequests`、`StreamAssembler`、`8 MiB` 单帧 / `256 MiB` 流上限；`droid-gateway.ts` 实现心跳与 `stale` 僵尸进程扫活 | **全面汲取其设计模式**：自主实现精简版 `AgentGateway`（`10s` 心跳、`35s` stale 扫活、分片校验与半开检测），客户端主动外联管理端穿透内网防火墙/NAT |
| **AI 引擎调用方式** | `model-library.ts` + `auxiliary-model.ts` 实现多 OpenAI 兼容模型库管理、按业务角色分配模型、`response_format: json_object` 结构化校验 | **重构为排查专用多智能体编排**：剥离渗透角色，定义四大业务角色：`extractor`（通知拆解）、`matcher`（SBOM 语义匹配）、`triage`（误报/漏报交叉甄别）、`reporter`（报告初稿生成），原生支持内网 vLLM/Ollama/MindIE |
| **定时任务与 IM 通知** | `cron.ts`（纯 TS 5 字段 Cron，无 Redis 依赖）+ `notify.ts`（飞书/钉钉/企微推送）+ `gate.ts`/`auth.ts`（入口隐藏/scrypt 无状态认证） | **直接吸收并在设计期增强**：保留轻量无状态鉴权与纯 TS Cron 催办；IM 升级为群 `@责任人` + 企业应用 1v1 私信双通道并支持内网私有化 `apiBaseUrl` |
| **安全测试与容器沙箱** | 强绑定 Kali Docker、POC、MITM、WebFuzz、Sing-box/WireGuard、FOFA 测绘、手机越狱 Bridge | **100% 剥离不建设**：新系统严禁任何攻击面扫描、漏洞利用、代理隧道或容器沙箱代码；SQLite 从原仓分散多库升级为**单库事务一致 Schema + 数据库级防篡改触发器** |

### 0.2 已固化的核心工程决策边界

| 编号 | 决策项 | 工程定案 |
| --- | --- | --- |
| **L1** | **业务纯洁性（无安全测试）** | 系统聚焦“接通知 → 拆要求 → 配资产/SBOM → 派单填报 → 汇总/AI 甄别误报漏报 → 报告/台账 → 整改跟踪”。检查端仅执行**只读合规核查**（版本、进程、端口、白名单配置只读读取）与 **主机 SBOM 采集** |
| **L2** | **检查端桌面 UI 8 位密码窗（零 CGO）** | 桌面环境（Windows / Linux / 麒麟 OS）提供系统托盘 + 弹出式 8 位动态密码输入模态框；无图形界面的纯字符服务器保留 `sentinel-ctl exit` 掩码命令行交互 |
| **L3** | **断网应急 8 位动态密码** | 支持断网状态下的“6 位随机挑战码 → 麒麟 OS 管理端离线算号器 → 8 位动态码校验退出”，带防重放与本地防篡改 `audit.wal` 补报 |
| **L4** | **双模式企业 IM 派单** | 同时支持 **群机器人 `@责任人` + `/fill/:token` 链接** 与 **企业内部应用 1v1 私信卡片**，且支持配置内网私有化 IM `apiBaseUrl` |
| **L5** | **完全断网内网交付（Air-Gap）** | 管理端默认以麒麟 OS V10（`x86_64` / `arm64`，`glibc 2.28`）完全断网环境为基准：零外网 CDN、零在线规则同步、内置 Node 22 运行时、接入内网大模型 |

---

## 1. 独立项目目录结构与精确锁死依赖版本

新建独立 Git 仓库 **`sentinel-inspect`**（不依赖任何原仓私有包）：

```text
sentinel-inspect/
├── package.json                      # 根工作区配置与统一 check/build 脚本
├── package-lock.json
├── biome.json                        # 代码风格与 lint 规则
├── tsconfig.base.json                # 严格 TS 编译与 Node strip-only 可擦除语法规范
├── apps/
│   ├── server/                       # 【管理端后端】TypeScript (Node >= 22.19.0, node:sqlite)
│   │   ├── package.json
│   │   ├── tsconfig.json
│   │   ├── src/
│   │   │   ├── index.ts              # CLI 入口（--port, --gateway-port, --offline, --check, --no-tls）
│   │   │   ├── config.ts             # TLS 自签生成、certPin 计算、数据目录与安全配置
│   │   │   ├── server.ts             # HTTP/REST API + 静态 WebUI 托管 + /fill/:token 免登录路由
│   │   │   ├── auth.ts               # 管理端登录（scrypt + HMAC 无状态 Cookie）与 gate 入口防护
│   │   │   ├── db.ts                 # node:sqlite 单库连接、WAL、迁移与防篡改审计触发器
│   │   │   ├── llm/
│   │   │   │   ├── model-library.ts  # 多 OpenAI 兼容模型库（vLLM/Ollama/MindIE）与角色分配
│   │   │   │   └── llm-client.ts     # 统一结构化 JSON 调用器 + Zod 校验与重试机制
│   │   │   ├── agents/               # AI 业务智能体编排引擎（对应需求五大环节）
│   │   │   │   ├── notice-parser.ts      # .docx/.pdf/.txt 离线解析（mammoth + unpdf + pdftotext）
│   │   │   │   ├── notice-extractor.ts   # 【Agent 1】排查通知 AI 拆解与排查表生成
│   │   │   │   ├── sbom-matcher.ts       # 【Agent 2】SBOM 确定性版本匹配 + AI 资产语义匹配
│   │   │   │   ├── dispatch-service.ts   # 【Agent 3】自动派单、/fill/:token 隔离填报与机检触发
│   │   │   │   ├── triage-engine.ts      # 【Agent 4】结果汇总与 AI 误报/漏报交叉甄别
│   │   │   │   ├── report-exporter.ts    # 【Agent 4】4-Sheet .xlsx 台账导出与排查报告初稿生成
│   │   │   │   └── remediation-cron.ts   # 【Agent 5】纯 TS Cron SLA 统计、催办、复测与人工介入队列
│   │   │   ├── im/
│   │   │   │   ├── cron.ts               # 5 字段纯 TS Cron 解析与调度器
│   │   │   │   ├── notify-webhook.ts     # 飞书/钉钉/企微群机器人定向 @ 通知 + 内网 apiBaseUrl
│   │   │   │   └── notify-app.ts         # 企业自建应用 1v1 私信卡片通知 + 内网 apiBaseUrl
│   │   │   └── endpoint/
│   │   │       ├── agent-protocol.ts     # 与 Go 端对齐的 WS 帧定义、8 MiB 帧上限与分片校验
│   │   │       ├── agent-gateway.ts      # 反向 WSS 网关（certPin/Token 校验、10s 心跳、35s 扫活）
│   │   │       ├── exit-auth.ts          # 在线 CSPRNG 8 位动态码 + 离线 6 位挑战码算号器 + ExitPermit
│   │   │       └── audit-service.ts      # 强杀直报、断线补报、异常离线判定与实时 IM/WS 告警
│   │   └── test/                     # Vitest 单元测试与闭环集成测试
│   ├── webui/                        # 【管理端前端 & 轻量填报端】React 19 + Ant Design 6 + Vite 8
│   │   ├── package.json
│   │   ├── tsconfig.json
│   │   ├── vite.config.ts
│   │   ├── index.html                # 严格零外网 CDN 引用
│   │   └── src/
│   │       ├── App.tsx
│   │       ├── shell/navigation.tsx  # 四大业务域 + 独立 /fill/:token 路由隔离
│   │       └── pages/                # Dashboard / Campaigns / Inventory / Triage / Remediation / Rules / Reports / Agents / ExitAudit / Settings / FillPage
│   └── agent/                        # 【检查端（客户端）】Go 1.23.0（严格 CGO_ENABLED=0）
│       ├── go.mod
│       ├── cmd/
│       │   ├── sentinel-agent/       # 主检查服务进程（Windows Service / Linux systemd）
│       │   ├── sentinel-guard/       # 独立看门狗进程（1s IPC 互锁 + 强杀取证上报 + 断网 WAL）
│       │   ├── sentinel-tray/        # 零 CGO 桌面托盘 + 8 位密码输入模态框（Win32 / DBus+本地框）
│       │   └── sentinel-ctl/         # 纯字符服务器 CLI 掩码输入回退控制端
│       └── internal/
│           ├── config/               # 加密本地配置（Manager WSS 地址、certPin、agentId、token、deviceSecret）
│           ├── protocol/             # 与 server/src/endpoint/agent-protocol.ts 严格对齐的 WS JSON 帧
│           ├── ipc/                  # Windows 受限 SDDL Named Pipe / Linux 0600 UDS + SO_PEERCRED
│           ├── trayui/               # Win32 Shell_NotifyIconW + ES_PASSWORD 弹窗 / Linux StatusNotifierItem
│           ├── transport/            # 反向 WSS + certPin 校验 + 10s 心跳 + 指数退避 + 分片流上传
│           ├── collector/            # 主机实时 SBOM 采集（rpm/dpkg/jar/pip/npm/Win注册表/监听端口）
│           ├── executor/             # 只读合规检查执行器（硬编码命令白名单 + 只读路径 + 超时截断）
│           ├── exitauth/             # 在线 8 位码提交 + 离线 6 位挑战码防重放校验 + ExitPermit 验签
│           ├── protection/           # guard_linux.go / guard_kylin.go (KYSEC/boot_id) / guard_windows.go (SCM/SDDL)
│           └── auditlog/             # 断网 HMAC-SHA256 链式防篡改本地日志队列 audit.wal
├── deploy/
│   ├── kylin/                        # 麒麟 OS systemd 服务文件与一键离线安装脚本
│   └── agent/                        # linux-kylin/install.sh 与 windows/install.ps1
├── scripts/
│   ├── build-agent.sh                # CGO_ENABLED=0 交叉编译 windows/amd64, linux/amd64, linux/arm64 + SHA256SUMS
│   ├── build-kylin-bundle.sh         # 构建 100% 断网麒麟 OS 一体化交付压缩包（含 Node 22 + 产物 + 规则 + 检查端）
│   └── check-pinned-deps.mjs         # 强制检查禁止 ^ / ~ 浮动版本与禁用原生插件规则
└── docs/
    ├── SPEC.md                       # 本文档
    ├── API_CONTRACT.md               # HTTP REST + WebSocket 接口契约
    └── INTRANET_DEPLOYMENT.md        # 内网离线部署、三端接入与强退审计演练手册
```

### 1.1 精确锁死版本清单（全部已在工程验证无原生 `.node` / CGO 风险）

#### A. 根目录 `package.json`（开发期公共工具）

```json
{
  "name": "sentinel-inspect",
  "private": true,
  "type": "module",
  "workspaces": ["apps/server", "apps/webui"],
  "engines": { "node": ">=22.19.0" },
  "devDependencies": {
    "@biomejs/biome": "2.3.5",
    "@types/node": "22.19.19",
    "shx": "0.3.4",
    "typescript": "5.9.3",
    "vitest": "5.1.2"
  }
}
```

> **架构优化点**：相比原仓混合 TS 7 与额外 TS 5 的复杂双版本契约脚本，独立新仓库直接采用 **`typescript: "5.9.3"`** + **`vitest: "5.1.2"`**（原生兼容 `vite: "8.3.4"` 与 `@types/node: "22.19.19"`），同时遵守 Node 可擦除 TS 语法规范，可用 `node --experimental-strip-types` 或 `tsc` 直接运行。

#### B. 管理端后端 `apps/server/package.json`（运行期零 C/C++ 编译依赖）

```json
{
  "name": "@sentinel-inspect/server",
  "private": true,
  "type": "module",
  "main": "./dist/index.js",
  "dependencies": {
    "exceljs": "4.4.0",
    "mammoth": "1.13.0",
    "unpdf": "2.2.3",
    "ws": "8.22.0",
    "zod": "4.6.7"
  },
  "devDependencies": {
    "@types/ws": "8.18.2"
  }
}
```

| 依赖包 | 锁定版本 | 类型支持 | 选型与麒麟 OS 离线安全性说明 |
| --- | --- | --- | --- |
| **`unpdf`** | `2.2.3` | 自带 `./dist/index.d.mts` | **零强制原生依赖**：将 `@napi-rs/canvas` 列为 `optional` peer，内置无 DOM 依赖的 serverless `pdfjs` 引擎。离线打包使用 `npm ci --omit=optional`，彻底避开 `pdf-parse@2.4.5` 强依赖 `@napi-rs/canvas: 0.1.80` 导致的 glibc/ARM64 原生二进制崩溃风险 |
| **`mammoth`** | `1.13.0` | 自带 `./lib/index.d.ts` | 纯 JS 解析 `.docx` 文档结构，配合纯 `node:zlib` 编写的 `zip-utils.ts` 读取 `word/document.xml` 保留 `<w:tbl>` 复杂表格 |
| **`exceljs`** | `4.4.0` | 自带 `./index.d.ts` | 纯 JS 生成带样式、冻结表头、多 Sheet 的标准 `.xlsx` 排查汇总台账 |
| **`ws`** | `8.22.0` | `@types/ws: 8.18.2` | 高并发反向 WSS 网关与控制台实时推送（与原仓一致） |
| **`zod`** | `4.6.7` | 原生 TS | 强制校验 LLM 输出 JSON、REST 入参、WS 帧及 `/fill/:token` 表单边界 |

#### C. 管理端前端 `apps/webui/package.json`（严格零外部 CDN）

```json
{
  "name": "@sentinel-inspect/webui",
  "private": true,
  "type": "module",
  "dependencies": {
    "@ant-design/cssinjs": "2.1.2",
    "@ant-design/icons": "6.3.4",
    "@ant-design/pro-components": "3.1.15-8",
    "antd": "6.6.8",
    "dayjs": "1.11.23",
    "react": "19.3.0",
    "react-dom": "19.3.0"
  },
  "devDependencies": {
    "@types/react": "19.3.0",
    "@types/react-dom": "19.3.0",
    "@vitejs/plugin-react": "6.1.2",
    "vite": "8.3.4"
  }
}
```

#### D. 检查端 `apps/agent/go.mod`（纯 Go，零 CGO，兼容 Go `1.23.0` ~ `1.26.x`）

```go
module sentinel-inspect/agent

go 1.23.0

require (
	github.com/godbus/dbus/v5 v5.2.4
	github.com/google/uuid v1.6.0
	github.com/gorilla/websocket v1.5.3
	golang.org/x/sys v0.31.0
	golang.org/x/term v0.30.0
)
```

> **版本红线**：`golang.org/x/sys` 锁定 `v0.31.0`、`golang.org/x/term` 锁定 `v0.30.0`（不可误升级到要求 `go 1.26.0` 的 `v0.50.0` / `v0.48.0`），全工程严禁引入任何 `import "C"` 依赖，打包前通过 `go mod vendor` 支持断网编译。

---

## 2. 总体架构与 AI 排查全流程 Agent 系统设计

### 2.1 系统总体架构图

```mermaid
flowchart TB
    subgraph Manager["管理端（麒麟 OS V10 x86_64 / arm64，全离线部署）"]
        WebUI["Web 控制台 & 免登录轻量填报端 /fill/:token"]
        RestWS["HTTP / WS 服务（Node >= 22.19.0）"]
        subgraph Agents["AI 排查多智能体与业务引擎（完全去除了安全攻击/渗透模块）"]
            A1["Agent 1: NoticeDecomposer<br/>Word/PDF 拆解 & 检查表生成"]
            A2["Agent 2: AssetSbomMatcher<br/>资产清单 + SBOM 自动影响匹配"]
            A3["Agent 3: DispatchOrchestrator<br/>自动派单 + 双通道 IM + 机检下发"]
            A4["Agent 4: TriageAndReporter<br/>结果汇总 + AI 误报/漏报甄别 + 台账/报告"]
            A5["Engine 5: RemediationCron<br/>进度统计 + 滞后催办 + 复测 + 例外人工队列"]
        end
        GW["AgentGateway (/ws/agent)<br/>反向 WSS + certPin + 10s 心跳 + 35s 扫活"]
        ExitAuth["8位动态密码签发器 / 离线算号器 & 异常退出审计中心"]
        DB[("SQLite WAL 单库 sentinel.db<br/>含 append-only 审计触发器")]
    end

    LLM["内网私有大模型<br/>（vLLM / Ollama / MindIE OpenAI兼容）"]
    IM["企业 IM（群 @ 机器人 + 企业应用 1v1 私信<br/>支持内网私有化 apiBaseUrl）"]

    subgraph Endpoint["跨平台受控检查端（Linux / 麒麟 OS / Windows，Go 静态编译）"]
        Core["sentinel-agent<br/>只读探针 & 实时 SBOM 采集"]
        Guard["sentinel-guard<br/>1s IPC 互锁 & 强杀取证直报"]
        Tray["sentinel-tray / sentinel-ctl<br/>桌面托盘 8位密码模态框 / CLI"]
    end

    WebUI <--> RestWS
    RestWS <--> Agents
    RestWS <--> GW
    RestWS <--> ExitAuth
    Agents <-->|"结构化 JSON + Zod 校验"| LLM
    Agents <--> DB
    GW <--> DB
    ExitAuth <--> DB
    A3 -->|"派单 / 填报指引 / 链接"| IM
    A5 -->|"临期/逾期催办"| IM
    ExitAuth -->|"强退 / 异常离线秒级告警"| IM
    Core <-->|"WSS 反向连接 + certPin"| GW
    Core --- Tray
    Guard <-->|"受保护 NamedPipe/UDS + ExitPermit"| Core
    Guard -->|"捕获 kill -9 / TerminateProcess 上报"| RestWS
```

### 2.2 贴合需求图的五大业务智能体与闭环引擎设计

严格对应图片中的五点目标，做到“**安全管理人员精力转向复核结果和处理异常，不再消耗在流程性事务上**”：

1. **环节一：排查发起（`notice-parser.ts` + `notice-extractor.ts` —— NoticeDecomposer Agent）**
   - **输入**：管理员上传 `.docx`、`.pdf`、`.txt` 或 `.md` 格式的监管/内部安全排查通知文件（SHA-256 去重落盘至 `data/notices/<id>/`）。
   - **离线文档解析**：
     - `.docx`：调用 `mammoth@1.13.0` 提取文档层级正文，同时利用纯 `node:zlib` 实现的 `zip-utils.ts` 直接解析 `word/document.xml` 中的 `<w:tbl>` 表格并转为保留表头的 Markdown 表格，确保排查附件表格不丢失列对应关系；
     - `.pdf`：调用 `unpdf@2.2.3`（纯 JS serverless `pdfjs`）分页抽取文本；在麒麟 OS 上如遇扫描版 PDF 或复杂多栏排版，支持配置系统 `pdftotext`（`poppler-utils`）或内网私有 OCR 接口作为兜底通道；
     - 若后续需兼容老式 `.doc`，可配置可选系统 `libreoffice --headless --convert-to docx` 预转换。
   - **AI 结构化抽取与规则映射**：
     - 通过 `llm-client.ts` 调用角色 `extractor`（携带 `response_format: { type: "json_object" }`），由 Zod Schema 强校验抽取以下结构（失败自动带错误信息重试最多 2 次）：
       ```json
       {
         "title": "关于开展 Fastjson / Apache Tomcat 组件风险专项排查的通知",
         "riskTypes": ["组件版本风险", "中间件配置隐患"],
         "scopeDescription": "全单位生产环境与准生产环境使用 Java 中间件的业务系统",
         "affectedProducts": [
           { "name": "tomcat", "ecosystem": "maven", "versionConstraint": "<9.0.85 || >=10.1.0 <10.1.18", "keywords": ["org.apache.tomcat", "catalina"] }
         ],
         "deadlineAt": "2027-04-30T18:00:00+08:00",
         "checklistItems": [
           {
             "title": "核查运行期 Tomcat 版本及 AJP Connector 状态",
             "category": "中间件合规",
             "requirement": "确认 Tomcat 不在受影响版本区间，且 server.xml 已关闭 AJP 或启用 secretRequired",
             "fillGuide": "附上 catalina version 输出与 server.xml 脱敏配置截段",
             "suggestedProbeKey": "tomcat_version_and_ajp",
             "requiredEvidence": "command_output"
           }
         ]
       }
       ```
     - 系统自动计算提取清单与本地基线检查规则库 `check_rules` 的关键词/标签相似度，预设对应 `auto_probe_key`（只读探测模板），管理员审阅微调后一键立项 `InspectionCampaign`。

2. **环节二：资产匹配（`sbom-matcher.ts` —— AssetSbomMatcher Agent）**
   - **内部资产与实时 SBOM 底座**：管理端维护 `business_systems`（系统编号、名称、部门、重要级、环境、技术栈标签、多责任人及 IM ID），同时支持两类 SBOM 数据接入：
     - **静态导入**：解析标准 CycloneDX（JSON）与 SPDX（JSON）物料清单；
     - **检查端实时采集**：各业务主机上部署的 Go 检查端定期或在立项前主动采集主机真实 `rpm`、`dpkg`、`jar/war` 嵌套包、`pip`、`npm`、Windows 卸载注册表及监听端口进程树，回传写入 `sbom_components`。
   - **双阶段自动比对（替代人工逐系统排查）**：
     - **阶段 2A 确定性版本匹配**：标准化组件名称与 PURL，实现 SemVer / RPM EVR / Debian 版本区间解析器，命中者以 `match_mode = "deterministic_sbom"`、`confidence = 0.90 ~ 1.0` 写入 `impact_matches`，并保留精确证据（组件名、版本号、安装路径、来源终端）；
     - **阶段 2B AI 语义研判匹配**：对于通知中无明确版本号的要求（如“排查涉及弱口令或对外暴露管理接口的门户类系统”），或缺少完整 SBOM 的老旧系统，将系统画像摘要（名称、部门、技术栈、端口进程摘要、Top SBOM）分批喂给 `matcher` 模型，输出疑似受影响清单及命中依据（`confidence = 0.40 ~ 0.85`）；
     - **确认闸口**：在前端「影响清单确认」面板按置信度排序展示证据，管理员一键确认纳入或剔除。

3. **环节三：任务分发（`dispatch-service.ts` + `im/` —— DispatchOrchestrator Agent）**
   - **双模式企业 IM 定向派单（L4 & L5）**：
     - **模式 A — 群机器人 `@责任人`（`notify-webhook.ts`）**：支持飞书、钉钉、企业微信群 Webhook 加签推送，自动拼装 `@责任人`（钉钉 `atMobiles`/`atUserIds`、飞书 `<at id=open_id>`、企微 `mentioned_mobile_list`）；
     - **模式 B — 企业内部应用 1v1 私信卡片（`notify-app.ts`）**：支持飞书自建应用（`tenant_access_token` + 互动卡片）、钉钉企业内部应用工作通知、企业微信应用消息，将排查要点、命中的本系统 SBOM 证据、填报指引、截止倒计时及 **专属填报链接（`/fill/:token`）** 直发责任人本人；
     - **断网私有化适配**：所有 IM 通道必须暴露可配置 **`apiBaseUrl`**（如指向政企内网私有化飞书/钉钉/企微网关或内网代理转发服务）及可选自签 CA；无 IM 网关的完全物理隔离场景下，自动降级为生成“待导出派单清单/内网邮件模板”，绝不阻断派单状态流转。
   - **免登录隔离轻量填报页（`/fill/:token`）**：
     - URL 携带高熵一次性随机 `fill_token`（服务端只存 SHA-256 哈希映射至唯一 `campaign_dispatches` 记录），免除管理后台登录 Cookie，仅开放该负责人所属这一个业务系统的排查条目填报、证据截图/日志上传与“误报争议申诉”入口，严防越权横向查看其他系统。
   - **检查端联动机检**：若影响系统已绑定在线 `check_agents`，派单同时经 `AgentGateway` 向目标终端下发对应排查项的只读核查探针（例如读取指定版本输出或配置片段）。

4. **环节四：结果汇总（`triage-engine.ts` + `report-exporter.ts` —— TriageAndReporter Agent）**
   - **自动化汇聚入库**：同时汇集检查端回传的 `agent_auto` 实测证据与系统责任人提交的 `owner_manual` 填报结果进入 `inspection_results`。
   - **AI 辅助误报 / 漏报双向甄别**：
     - 将 `{ 排查要求, 负责人填报结论与证明说明, 检查端采集的真实 SBOM/进程/配置输出 }` 打包提交给 `triage` 模型交叉比对：
       - **疑似误报（`suspected_fp`）**：如检查端探测失败/版本已修复但正则误命中注释行或未启用配置片段，标记为 `suspected_fp` 并给出核验原因，减少人工无效排查；
       - **疑似漏报（`suspected_fn`）**：如负责人自查填报“不存在该组件 / 已无风险”，但检查端实时采集的 `sbom_components` 或进程端口明确显示受影响版本仍在监听运行，**高亮标红强制推送安全管理员人工复核**。
     - 安全管理员审阅清单时，仅需聚焦高亮标记的 `suspected_fn` / `suspected_fp` 项并给出终审裁定 `human_verdict`。
   - **一键汇总台账与排查报告初稿**：
     - 基于 `exceljs@4.4.0` 自动导出 4-Sheet 标准 `.xlsx` 汇总台账（Sheet1 专项统计概览；Sheet2 受影响系统与整改明细；Sheet3 AI 疑似误报/漏报复核清单；Sheet4 终端异常退出与强杀审计附录）；
     - 自动渲染生成排版完整的 Markdown / HTML（支持导出 Word/打印 PDF）排查报告初稿归档至报告中心。

5. **环节五：整改跟踪（`remediation-cron.ts` —— RemediationTracker Engine）**
   - 所有终审为 `hit`（确认存在风险/不符合）的结果自动转化为 `remediation_tasks`。
   - 基于纯 TS 5 字段 `cron.ts` 每小时定时执行：
     - 实时计算总体及各部门 **按期整改率、滞后率**；
     - **临期预警（距 `due_at <= 24h`）**：向责任人发送 IM 临期提示；
     - **逾期梯度催办（`now > due_at`）**：自动流转状态为 `overdue`，发送红色逾期催办卡片至负责人，并按预设升级策略抄送部门安全接口人；
     - **人工仅介入争议与复杂问题**：当责任人提交“误报争议申诉（`disputed`）”或管理员标注“架构复杂无法直接升级（`escalated`）”时，自动暂停机器催办，转入 **「争议与复杂问题人工介入队列」** 由安全专家线下研判或走风险豁免审批（`accepted_risk`）；
     - **检查端自动复测验证闭环**：当责任人提交“已整改”进入 `pending_verify` 后，若系统关联的检查端在线，管理端自动下发复测探针或重采 SBOM，验证组件已升级/配置已合规后自动置为 `verified_closed`。

---

## 3. 统一 SQLite 数据库设计（WAL + 数据库级不可篡改触发器）

摒弃原仓多库分散无法做跨库外键事务的缺点，独立系统采用**单一高内聚 SQLite 库 `data/sentinel.db`**（开启 `PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;`），全部由 `node:sqlite` (`DatabaseSync`) 驱动：

```sql
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

-- ==================== 一、内部资产与 SBOM 领域 ====================
CREATE TABLE IF NOT EXISTS business_systems (
  id TEXT PRIMARY KEY,
  code TEXT UNIQUE NOT NULL,                  -- 唯一系统编码，如 SYS-CORE-01
  name TEXT NOT NULL,
  department TEXT NOT NULL DEFAULT '',
  criticality TEXT NOT NULL DEFAULT 'normal', -- core | important | normal
  env TEXT NOT NULL DEFAULT 'prod',           -- prod | staging | test
  tech_stack TEXT NOT NULL DEFAULT '[]',      -- JSON 字符串数组
  remark TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS system_owners (
  id TEXT PRIMARY KEY,
  system_id TEXT NOT NULL REFERENCES business_systems(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'owner',         -- primary | backup | sec_liaison
  im_channel TEXT NOT NULL,                   -- feishu | dingtalk | wecom | email
  im_user_id TEXT NOT NULL,                   -- open_id / userId / 手机号
  email TEXT NOT NULL DEFAULT '',
  phone TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_owners_sys ON system_owners(system_id);

-- ==================== 二、跨平台检查端与受控退出审计领域 ====================
CREATE TABLE IF NOT EXISTS agent_tokens (
  id TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,            -- 仅存 SHA-256，不存明文
  default_system_id TEXT REFERENCES business_systems(id) ON DELETE SET NULL,
  revoked INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);

CREATE TABLE IF NOT EXISTS check_agents (
  id TEXT PRIMARY KEY,                        -- 客户端持久化 UUID
  hostname TEXT NOT NULL,
  display_name TEXT NOT NULL,
  os_type TEXT NOT NULL,                      -- windows | linux | kylinos
  os_distro TEXT NOT NULL,
  os_arch TEXT NOT NULL,                      -- amd64 | arm64
  ip_addrs TEXT NOT NULL DEFAULT '[]',
  agent_version TEXT NOT NULL,
  guard_enabled INTEGER NOT NULL DEFAULT 1,
  protection_state TEXT NOT NULL DEFAULT 'protected', -- protected | exit_authorized | abnormal_offline | maintenance
  online INTEGER NOT NULL DEFAULT 0,
  stale INTEGER NOT NULL DEFAULT 0,
  token_id TEXT NOT NULL REFERENCES agent_tokens(id),
  device_secret_enc TEXT NOT NULL,            -- AES-256-GCM 加密存储的单端对称密钥（用于离线挑战验签与 audit.wal）
  last_heartbeat_at INTEGER NOT NULL,
  last_boot_id TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS system_assets (
  id TEXT PRIMARY KEY,
  system_id TEXT NOT NULL REFERENCES business_systems(id) ON DELETE CASCADE,
  agent_id TEXT REFERENCES check_agents(id) ON DELETE SET NULL,
  host_ip TEXT NOT NULL DEFAULT '',
  hostname TEXT NOT NULL DEFAULT '',
  os_type TEXT NOT NULL DEFAULT '',
  os_arch TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sys_assets_sys ON system_assets(system_id);
CREATE INDEX IF NOT EXISTS idx_sys_assets_agent ON system_assets(agent_id);

CREATE TABLE IF NOT EXISTS sbom_components (
  id TEXT PRIMARY KEY,
  system_id TEXT NOT NULL REFERENCES business_systems(id) ON DELETE CASCADE,
  agent_id TEXT REFERENCES check_agents(id) ON DELETE SET NULL,
  source TEXT NOT NULL,                       -- import_cdx | import_spdx | agent_rpm | agent_dpkg | agent_win_reg | agent_jar | manual
  ecosystem TEXT NOT NULL,                    -- rpm | deb | maven | npm | pypi | go | windows_app | middleware | other
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  purl TEXT NOT NULL DEFAULT '',
  cpe TEXT NOT NULL DEFAULT '',
  install_path TEXT NOT NULL DEFAULT '',
  collected_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sbom_sys_name ON sbom_components(system_id, name);
CREATE INDEX IF NOT EXISTS idx_sbom_purl ON sbom_components(purl);

-- 管理端动态 8 位退出授权记录
CREATE TABLE IF NOT EXISTS exit_authorizations (
  id TEXT PRIMARY KEY,                        -- authId
  agent_id TEXT NOT NULL REFERENCES check_agents(id) ON DELETE CASCADE,
  approved_by TEXT NOT NULL,
  reason TEXT NOT NULL,
  mode TEXT NOT NULL DEFAULT 'online',        -- online | offline_challenge
  challenge_code TEXT NOT NULL DEFAULT '',    -- 离线模式 6 位挑战码 C（防重放查重）
  code_hash TEXT NOT NULL,                    -- HMAC-SHA256 哈希
  attempts INTEGER NOT NULL DEFAULT 0,        -- 连续错 5 次立即置 locked
  status TEXT NOT NULL,                       -- pending | used | expired | locked | revoked
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_exit_auth_agent ON exit_authorizations(agent_id, status, expires_at);

-- 检查端非常规退出与安全审计日志（数据库级只增不改约束）
CREATE TABLE IF NOT EXISTS agent_audit_events (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  hostname TEXT NOT NULL,
  event_type TEXT NOT NULL,                   -- abnormal_exit_attempt | guard_detected_kill | abnormal_offline | exit_code_wrong | exit_authorized | offline_exit_reported | host_shutdown | tamper_detected
  severity TEXT NOT NULL,                     -- critical | high | medium | info
  detail_json TEXT NOT NULL,
  notified INTEGER NOT NULL DEFAULT 0,
  occurred_at INTEGER NOT NULL,
  recorded_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_agent_time ON agent_audit_events(agent_id, occurred_at DESC);

CREATE TRIGGER IF NOT EXISTS trg_audit_no_update BEFORE UPDATE ON agent_audit_events
BEGIN
  SELECT RAISE(ABORT, 'agent_audit_events is append-only');
END;
CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete BEFORE DELETE ON agent_audit_events
BEGIN
  SELECT RAISE(ABORT, 'agent_audit_events is append-only');
END;

-- ==================== 三、AI 安全排查全流程闭环领域 ====================
CREATE TABLE IF NOT EXISTS check_rules (
  id TEXT PRIMARY KEY,
  category TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  probe_key TEXT,                             -- 映射到 Go 端只读探测白名单键名
  tags TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS inspection_notices (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  source_filename TEXT NOT NULL,
  file_type TEXT NOT NULL,                    -- docx | pdf | txt | md
  file_sha256 TEXT NOT NULL,
  storage_path TEXT NOT NULL,
  raw_text TEXT NOT NULL,
  extracted_json TEXT NOT NULL,
  parse_status TEXT NOT NULL,                 -- parsing | parsed | failed | confirmed
  parse_error TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS inspection_campaigns (
  id TEXT PRIMARY KEY,
  notice_id TEXT REFERENCES inspection_notices(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  risk_type TEXT NOT NULL,
  scope_summary TEXT NOT NULL,
  deadline_at INTEGER,
  status TEXT NOT NULL,                       -- draft | matching | dispatched | collecting | summarizing | rectifying | closed
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS checklist_items (
  id TEXT PRIMARY KEY,
  campaign_id TEXT NOT NULL REFERENCES inspection_campaigns(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  category TEXT NOT NULL,
  title TEXT NOT NULL,
  requirement TEXT NOT NULL,
  fill_guide TEXT NOT NULL,
  mapped_rule_id TEXT REFERENCES check_rules(id) ON DELETE SET NULL,
  probe_key TEXT,
  probe_params_json TEXT NOT NULL DEFAULT '{}',
  required_evidence TEXT NOT NULL DEFAULT 'text' -- text | screenshot | command_output | file
);
CREATE INDEX IF NOT EXISTS idx_checklist_cmp ON checklist_items(campaign_id, seq);

CREATE TABLE IF NOT EXISTS impact_matches (
  id TEXT PRIMARY KEY,
  campaign_id TEXT NOT NULL REFERENCES inspection_campaigns(id) ON DELETE CASCADE,
  system_id TEXT NOT NULL REFERENCES business_systems(id) ON DELETE CASCADE,
  match_mode TEXT NOT NULL,                   -- deterministic_sbom | ai_semantic | manual
  confidence REAL NOT NULL,
  matched_components TEXT NOT NULL DEFAULT '[]',
  reason TEXT NOT NULL,
  operator_decision TEXT NOT NULL DEFAULT 'pending', -- pending | confirmed_in | excluded
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_impact_cmp ON impact_matches(campaign_id, operator_decision);

CREATE TABLE IF NOT EXISTS campaign_dispatches (
  id TEXT PRIMARY KEY,
  campaign_id TEXT NOT NULL REFERENCES inspection_campaigns(id) ON DELETE CASCADE,
  system_id TEXT NOT NULL REFERENCES business_systems(id) ON DELETE CASCADE,
  owner_id TEXT REFERENCES system_owners(id) ON DELETE SET NULL,
  agent_id TEXT REFERENCES check_agents(id) ON DELETE SET NULL,
  fill_token_hash TEXT UNIQUE NOT NULL,
  dispatch_channel TEXT NOT NULL,             -- im_and_agent | im_only | agent_only
  im_status TEXT NOT NULL DEFAULT 'pending',  -- pending | sent | failed | skipped_offline
  im_error TEXT,
  agent_job_status TEXT NOT NULL DEFAULT 'none', -- none | queued | running | done | failed
  fill_status TEXT NOT NULL DEFAULT 'pending',   -- pending | submitted | returned
  sent_at INTEGER,
  submitted_at INTEGER,
  deadline_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_dispatch_cmp ON campaign_dispatches(campaign_id);

CREATE TABLE IF NOT EXISTS inspection_results (
  id TEXT PRIMARY KEY,
  campaign_id TEXT NOT NULL REFERENCES inspection_campaigns(id) ON DELETE CASCADE,
  dispatch_id TEXT NOT NULL REFERENCES campaign_dispatches(id) ON DELETE CASCADE,
  system_id TEXT NOT NULL REFERENCES business_systems(id) ON DELETE CASCADE,
  checklist_item_id TEXT NOT NULL REFERENCES checklist_items(id) ON DELETE CASCADE,
  source_type TEXT NOT NULL,                  -- agent_auto | owner_manual | merged
  verdict TEXT NOT NULL,                      -- hit | clear | na | error
  evidence_text TEXT NOT NULL DEFAULT '',
  evidence_files TEXT NOT NULL DEFAULT '[]',
  ai_triage_flag TEXT NOT NULL DEFAULT 'pending', -- pending | verified | suspected_fp | suspected_fn | error
  ai_triage_reason TEXT NOT NULL DEFAULT '',
  ai_triage_confidence REAL NOT NULL DEFAULT 0,
  human_verdict TEXT,                         -- 人工复核终审结论
  human_reviewer TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_results_triage ON inspection_results(campaign_id, ai_triage_flag);

CREATE TABLE IF NOT EXISTS remediation_tasks (
  id TEXT PRIMARY KEY,
  campaign_id TEXT NOT NULL REFERENCES inspection_campaigns(id) ON DELETE CASCADE,
  result_id TEXT NOT NULL REFERENCES inspection_results(id) ON DELETE CASCADE,
  system_id TEXT NOT NULL REFERENCES business_systems(id) ON DELETE CASCADE,
  owner_id TEXT REFERENCES system_owners(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,                     -- critical | high | medium | low
  status TEXT NOT NULL,                       -- open | in_progress | pending_verify | verified_closed | overdue | disputed | escalated | accepted_risk
  dispute_reason TEXT,
  remediation_note TEXT,
  due_at INTEGER NOT NULL,
  remind_count INTEGER NOT NULL DEFAULT 0,
  last_reminded_at INTEGER,
  verified_by TEXT,
  closed_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rem_due ON remediation_tasks(status, due_at);

CREATE TABLE IF NOT EXISTS remediation_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT NOT NULL REFERENCES remediation_tasks(id) ON DELETE CASCADE,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS inspection_reports (
  id TEXT PRIMARY KEY,
  campaign_id TEXT NOT NULL REFERENCES inspection_campaigns(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  markdown_content TEXT NOT NULL,
  html_content TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
```

---

## 4. 跨平台检查端（Linux / 麒麟 OS / Windows）与动态 8 位密码防擅退详设

### 4.1 严格只读检查能力边界（绝无渗透功能）

`apps/agent/internal/executor` 仅允许执行与**安全排查和基线核查**相关的只读操作，采用“硬编码白名单键名 + 固定只读路径约束”，拒绝任何修改系统、写文件或反弹 Shell 请求：
- `sbom_collect`：读取 `rpm -qa --qf` / `dpkg-query` / `pip list --format=json` / 扫描 `.jar` `pom.properties` & `MANIFEST.MF` / 读取 Windows 注册表 `Uninstall` 键 / `ss -tulnp` 或 `Get-NetTCPConnection`。
- `readonly_probe`：白名单探针键，例如 `process_cmdlines`（只读 `/proc/*/cmdline` 或 `Win32_Process`）、`service_version`（预定义服务只读 `--version`）、`config_grep`（限定目录内只读正则匹配，带脱敏过滤密码字段）与 `port_listen_check`。

### 4.2 零 CGO“服务主进程 + 桌面托盘 UI + 看门狗”四态架构

1. **`sentinel-agent`（系统服务主进程）**：以 `LocalSystem`（Windows）或 `root`（Linux/麒麟 OS `systemd`）运行。屏蔽界面/信号常规退出，通过加密本地配置连向管理端 `wss://<manager>:8443/ws/agent?token=...`（校验证书指纹 `certPin`）。
2. **`sentinel-tray`（用户桌面托盘与 8 位密码弹窗进程，严格零 CGO）**：
   - 解决 Windows Session 0 系统服务无法弹窗及 Go CGO 跨平台桌面库交叉编译失败痛点；
   - **Windows（`//go:build windows`）**：用纯 `golang.org/x/sys/windows` 调用 `Shell_NotifyIconW` 常驻托盘，拦截 `WM_CLOSE`/`WM_ENDSESSION`；菜单仅提供 **「申请授权退出（输入 8 位动态密码）」** 与 **「离线应急退出」**，点击后通过 `CreateWindowExW` 弹出含 **`ES_PASSWORD` 掩码输入的原生模态窗**；
   - **Linux & 麒麟 OS（`//go:build linux`）**：用 `github.com/godbus/dbus/v5` 注册 `org.kde.StatusNotifierItem`（原生适配麒麟 UKUI 面板与 GNOME），点击后拉起内嵌 `127.0.0.1:0` + 一次性 CSRF token 的本地 HTML 密码框（调起浏览器或降级至 `zenity --password` / `kdialog --passwordbox`）。无桌面环境服务器检测 `$DISPLAY`/`$WAYLAND_DISPLAY` 均为空时自动静默退出。
   - 托盘通过受限 ACL 的本地 IPC（Windows 受限 SDDL Named Pipe / Linux `0600` UDS + `SO_PEERCRED`）将输入密码提交至 `sentinel-agent`。
3. **`sentinel-ctl`（无桌面服务器 CLI 回退）**：使用 `golang.org/x/term` (`term.ReadPassword`) 在终端无回显安全输入 8 位码（`sentinel-ctl exit` / `sentinel-ctl exit --offline`）。
4. **`sentinel-guard`（独立双进程互锁看门狗）**：持有主进程句柄（`Wait4`/`OpenProcess`）并与主进程维持 `1s` IPC 脉冲；未收到 `ExitPermit` 时主进程无论因何结束都在 `100ms` 内抓证上报并拉起恢复。

### 4.3 动态 8 位密码审批退出 & 三层防强退审计机制

```mermaid
sequenceDiagram
    participant Admin as 管理员（麒麟 OS 控制台）
    participant Server as 管理端（AgentGateway + ExitAuth）
    participant Tray as 检查端 UI（sentinel-tray / ctl）
    participant Agent as 主进程（sentinel-agent）
    participant Guard as 看门狗（sentinel-guard）

    Note over Agent,Guard: 默认受控态：屏蔽 SIGINT/SIGTERM/SCM_STOP，无 ExitPermit 拒绝退出
    Admin->>Server: 1. 在「终端退出审计」点击同意退出 + 原因
    Server->>Server: 2. CSPRNG 生成 8 位数字码 + authId (TTL 300s), 存 HMAC 哈希
    Server-->>Admin: 3. 控制台弹窗展示一次性 8 位动态码（仅管理员可见）
    Server->>Agent: 4. 下发 exit_grant_notice { authId, expiresAt }（严禁发密码明文）
    Tray->>Agent: 5. 操作员在桌面密码模态框输入 8 位动态码，经 ACL IPC 递交
    Agent->>Server: 6. 发送 WS 帧 exit_verify { authId, code }
    Server->>Server: 7. timingSafeEqual 校验（连续错5次立即 locked + critical 告警）
    Server->>Server: 8. 写入 append-only 审计 event_type="exit_authorized"
    Server->>Agent: 9. 签发带 HMAC-SHA256 签名的短期一次性 ExitPermit
    Agent->>Guard: 10. 移交 ExitPermit，双方核销撤防
    Guard-->>Agent: 11. 解除守护拉起策略
    Agent->>Agent: 12. 正常退出 (exit code 0) 并通知托盘关闭
```

**三层非常规退出检测与必记录保障**：
1. **Layer 1（服务权限与信号拦截）**：
   - Windows 使用 `sc sdset` 收紧 SDDL，移除 `BUILTIN\Users` 与普通交互用户的 `SERVICE_STOP`、`SERVICE_PAUSE_CONTINUE`、`DELETE` 权限；未持 `ExitPermit` 时 `svc.Handler` 拒绝 `Stop` 并实时上报 `abnormal_exit_attempt`。
   - Linux/麒麟安装为 `systemd` 服务，配置 `Restart=always`（与 `RestartPreventExitStatus=0` + `ExitPermit` 标志配合），捕获 `SIGINT`/`SIGTERM`/`SIGHUP`/`SIGQUIT`/`SIGTSTP` 上报 `abnormal_exit_attempt`；通过 Windows `svc.PreShutdown` 与 Linux `systemd-logind PrepareForShutdown` DBus 信号区分正常关机重启（记为 `host_shutdown`，不产生误告警）。
2. **Layer 2（看门狗毫秒级取证 —— 捕获 `kill -9` / 任务管理器强杀）**：
   - 未收到 `ExitPermit` 时主进程突然消失，看门狗 `100ms` 内读取 `wait4` 信号（`SIGKILL`/`SIGABRT`）或 `GetExitCodeProcess` 退出码，立刻通过独立 HTTPS 接口 `POST /api/agents/v1/abnormal-exit` 上报 `guard_detected_kill`；
   - 若此时主机处于断网状态，通过 `deviceSecret` 计算 `HMAC-SHA256` 链式防篡改哈希追加写入 `audit.wal`，待恢复连接后由 `hello.pendingAudits[]` 自动补报入库，并在 `3s` 后拉起主进程（双端同时借助 OS 服务自动重启策略互保）。
3. **Layer 3（管理端心跳双盲监控兜底 —— 捕获拔网线 / 双进程同杀 / 直接卸载）**：
   - 主进程每 `10s` 上报 `hb`；若 WebSocket 非授权断开或超过 `35s` 未收到心跳，管理端立即将节点置 `abnormal_offline`，向受数据库触发器保护的 `agent_audit_events` 写入 `critical` 记录，在控制台弹出实时告警横幅并通过 IM 秒级通知管理员。
4. **D2 断网离线应急退出（挑战-响应）**：
   - 客户端断网时点击 UI「离线应急退出」，CSPRNG 生成 6 位大写字母数字挑战码 `C` 并显示 `agentId + C`；
   - 管理员在麒麟管理端「离线应急算号器」输入 `agentId + C`，服务端用解密后的 `deviceSecret` 按 `W = floor(unixSeconds / 300)` 计算 `HMAC-SHA256(deviceSecret, "OFFLINE_EXIT|" + agentId + "|" + C + "|" + W)`，按 RFC-4226 动态截断取模 `10^8` 生成 8 位动态码；
   - 客户端覆盖 `[W-1, W, W+1]` 校验并检查防重放与 5 次锁定，通过后签发本地 `ExitPermit` 撤防看门狗退出，将 `offline_exit_reported` 写入 `audit.wal` 供下次上线/开机补报。

---

## 5. Web 控制台与麒麟 OS 离线打包方案

### 5.1 精简清晰的 4 大业务域（全无渗透菜单）
1. **排查工作台**：
   - `dashboard`：排查总览看板（待拆解通知、受影响系统数、部门按期整改率、异常退出告警卡）
   - `campaigns`：排查发起向导（上传通知 → AI 拆解微调排查表 → SBOM 影响清单确认 → 双模式一键派单）
   - `inventory`：资产与 SBOM 台账（业务系统、多责任人 IM 绑定、主机关联、CycloneDX/SPDX 导入与实时采集 SBOM）
   - `triage`：结果汇总与 AI 甄别（自动收集列表、AI 疑似误报/漏报标红复核、4-Sheet `.xlsx` 导出与报告初稿生成）
   - `remediation`：整改跟踪（滞后提醒台账、**争议与复杂问题人工介入队列**、在线终端自动复测）
2. **规则与报告**：
   - `rules`：合规检查规则库与离线规则包导入（`POST /api/rules/import-bundle`）
   - `reports`：排查报告初稿预览、人工微调与导出归档
3. **检查终端与退出审计**：
   - `agents`：Linux / 麒麟 OS / Windows 检查端在线状态、触发 SBOM 采集、只读探针测试、三端安装脚本生成与客户端下载
   - `exit-audit`：授权退出（弹窗显示 8 位动态密码 + 300s 倒计时）、离线 6 位挑战码算号器、非常规强退/失联审计时间线与导出
4. **系统设置**：
   - `settings.model`（内网私有 vLLM / Ollama / MindIE 模型配置与 4 角色分配）
   - `settings.notify`（IM 群机器人 `@`、企业应用 1v1 私信及私有化 `apiBaseUrl`）
   - `settings.security`（管理员口令、`gate` 开关、内网离线态与自签 CA 管理）
5. **独立外部路径 `/fill/:token`**：免管理员 Cookie 登录，PC/手机自适应填报页。

### 5.2 麒麟 OS V10 全离线一体化打包（`scripts/build-kylin-bundle.sh`）
- 打包产出 `sentinel-inspect-kylin-{x64,arm64}-offline.tar.gz`：
  - `runtime/node/`（`glibc 2.28` 兼容 Node.js >= 22.19.0）
  - `app/server/dist/`、`app/webui/dist/`、`node_modules/`（通过 `npm ci --omit=optional` 组装，确保零 `@napi-rs/canvas` 等原生依赖）
  - `agent-downloads/`（`CGO_ENABLED=0` 静态编出的 `windows-amd64`、`linux-amd64`、`linux-arm64` 安装包及 `install.sh`/`install.ps1`）
  - `offline-assets/default-rules.zip`
  - `deploy/kylin/sentinel-inspect.service` 与 `install.sh`（默认 `SENTINEL_OFFLINE=1`，自动生成自签 TLS 与 `certPin`，支持 `--check --offline` 自检）

---

## 6. 从零立项交给 Codex 的分阶段开发方案与执行 Prompt（Phase 1 → Phase 6）

> **投喂说明**：将本文档保存至新建空仓库根目录 `docs/SPEC.md`，按 **Phase 1 → Phase 6** 依次把下面 Prompt 直接发给 Codex（全部自包含，无需任何额外口头解释），每阶段全部验收通过并 `git commit` 后再发下一段。

### Phase 1：仓库脚手架、锁死依赖、统一 SQLite Schema 与协议契约

```text
请先阅读仓库根目录 docs/SPEC.md 的第 0、1、3 节。本项目为从零独立开发，严禁引入任何渗透测试、漏洞利用、MITM、Fuzz、代理隧道或 Docker 容器强依赖模块。
现在执行 Phase 1（初始化工程骨架、数据库层与通信契约）：
1. 按 docs/SPEC.md 第 1 节目录结构与第 1.1 节精确锁死版本号初始化 monorepo：
   - 根目录 package.json（workspaces: apps/server, apps/webui; 定义统一 build/typecheck/test/lint 脚本；devDependencies 精确锁定 @biomejs/biome: 2.3.5, @types/node: 22.19.19, shx: 0.3.4, typescript: 5.9.3, vitest: 5.1.2）；
   - apps/server/package.json（定义 build: "tsc -p tsconfig.json"；dependencies 精确锁定 exceljs: 4.4.0, mammoth: 1.13.0, unpdf: 2.2.3, ws: 8.22.0, zod: 4.6.7；devDependencies 锁定 @types/ws: 8.18.2，禁止 ^ 或 ~）；
   - apps/webui/package.json（第 1.1 节 C 全部精确版本，定义 build/typecheck 脚本）；
   - 新增 scripts/check-pinned-deps.mjs，校验所有 package.json 无 ^/~ 浮动版本且禁止引入 pdf-parse/@napi-rs/canvas/better-sqlite3；配置 biome.json 与 tsconfig.base.json（NodeNext 模块解析 + 严格 TS，禁止 any 与不可擦除语法如 enum/namespace）。
2. 实现 apps/server/src/db.ts：使用 Node 原生 node:sqlite (DatabaseSync) 初始化统一数据库 data/sentinel.db（WAL + foreign_keys=ON），完整建表第 3 节全部 18 张表、索引与 trg_audit_no_update / trg_audit_no_delete 数据库防篡改触发器，并实现对应的强类型 Store CRUD 模块（inventoryStore, agentStore, inspectionStore, reportStore）。
3. 实现 apps/server/src/endpoint/agent-protocol.ts：定义检查端与管理端 WS 全部上行/下行帧（hello, hb, sbom_report, data, result, exit_verify, abnormal_exit_attempt, guard_alert, welcome, sbom_collect, readonly_probe, exit_grant_notice, exit_approved, exit_denied），配套 Zod 校验与类似 device-transport.ts 的 EncodeFrame / 8MiB 单帧限制 / StreamAssembler（256MiB 上限、seq 严格递增校验） / PendingRequests 超时管理。
4. 在 apps/server/test/ 编写完整 Vitest 单元测试，验证：Schema 外键级联、agent_audit_events 的 UPDATE/DELETE 必被数据库触发器拦截抛错、StreamAssembler 乱序拒收与分片重组。
完成验收命令：
- node scripts/check-pinned-deps.mjs
- npx tsc --noEmit -p apps/server/tsconfig.json
- npx biome check .
- npx vitest run apps/server/test/
全部退出码为 0 后提交 git commit（feat: bootstrap greenfield monorepo, sqlite schema triggers and agent protocol）并汇报结果，等待下一阶段指令。
```

### Phase 2：Go 跨平台受控检查端 + 零 CGO 桌面 UI 8 位密码窗 + 看门狗

```text
Phase 1 验收无误。请先阅读 docs/SPEC.md 第 0、1.1 节 D 及第 4 节，并保持与 apps/server/src/endpoint/agent-protocol.ts 完全对齐。
现在实现 apps/agent/ 完整 Go 1.23.0 跨平台受控检查端工程（严格 CGO_ENABLED=0 零 C 依赖）：
1. 精确创建 apps/agent/go.mod（严格使用第 1.1 节 D 的 5 个依赖精确版本：godbus/dbus/v5 v5.2.4、google/uuid v1.6.0、gorilla/websocket v1.5.3、golang.org/x/sys v0.31.0、golang.org/x/term v0.30.0）。
2. 实现 4 个二进制入口：
   - cmd/sentinel-agent：系统驻留服务主进程（Windows LocalSystem Service / Linux & 麒麟 OS systemd）：
     a) 反向 WSS 客户端（internal/transport）：TLS 证书指纹 certPin 固定、10s 心跳 hb、指数退避重连、重连 hello 自动携带 pendingAudits[]；
     b) 只读采集器（internal/collector）：跨平台实时采集 SBOM（rpm/dpkg/jar/pip/npm/Win注册表/监听端口进程）；
     c) 只读合规执行器（internal/executor）：硬编码只读探针白名单键与受限只读路径，禁止任何写入/改配置/执行任意命令；
     d) 信号与停服拦截（internal/protection）：未持合法签名 ExitPermit 忽略 SIGINT/SIGTERM/SIGHUP/SIGQUIT/SIGTSTP 与 SCM Stop，实时上报 abnormal_exit_attempt；通过 Windows PreShutdown / Linux systemd-logind PrepareForShutdown 区分正常关机重启（host_shutdown）。
   - cmd/sentinel-guard：独立看门狗进程，通过受保护 ACL IPC（Windows Restricted SDDL Named Pipe / Linux 0600 UDS + SO_PEERCRED）每 1s 脉冲互锁并持有主进程句柄（Wait4/OpenProcess）；主进程未提交 ExitPermit 即退出时 100ms 内捕获信号/退出码，调用备用 HTTPS POST /api/agents/v1/abnormal-exit 上报 guard_detected_kill（断网写 HMAC-SHA256 链式 audit.wal），3s 后按策略拉起。
   - cmd/sentinel-tray：零 CGO 用户桌面托盘与 8 位动态密码模态框：
     a) Windows（//go:build windows）：纯 golang.org/x/sys/windows Win32 API（Shell_NotifyIconW 托盘 + 拦截 WM_CLOSE + CreateWindowExW 弹出含 ES_PASSWORD 掩码的 8 位数字输入框）；
     b) Linux/麒麟（//go:build linux）：github.com/godbus/dbus/v5 注册 org.kde.StatusNotifierItem，点击弹出内嵌 127.0.0.1:0 一次性 CSRF token 本地网页密码框（自动调起系统浏览器或 zenity/kdialog 降级）；无 DISPLAY/WAYLAND_DISPLAY 时静默不驻留。
   - cmd/sentinel-ctl：纯字符终端交互式密码输入（golang.org/x/term ReadPassword，支持 exit 与 exit --offline）。
3. 实现 L3 断网离线应急挑战-响应退出：本地生成 6 位大写字母数字挑战码 C 并展示 agentId + C；本地校验 HMAC-SHA256 RFC-4226 截断 8 位动态码（覆盖 [W-1, W, W+1] 个 300s 窗口），防重放 + 5 次错码锁定，放行写 offline_exit_reported 到 audit.wal。
4. 编写完整 Go 单元测试（协议、只读白名单拦截、ExitPermit 签名、离线挑战防重放、audit.wal HMAC 链校验）。
完成验收命令：
- cd apps/agent && go mod tidy && go vet ./... && go test -v ./...
- GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./... && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build ./... && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./...
全部退出码为 0 后提交 git commit（feat: add cross-platform go check-agent, watchdog and zero-cgo tray password ui）并汇报结果。
```

### Phase 3：管理端服务底座、AgentGateway 网关、8 位动态码与审计 API

```text
Phase 2 验收无误。请先阅读 docs/SPEC.md 第 1、3、4.3 节。
现在开发管理端核心服务与终端受控中心（apps/server/src/）：
1. 实现基础服务底座：
   - config.ts & index.ts：支持 --port（默认 7777）、--gateway-port（可选独立 WSS 端口 8443）、--offline（SENTINEL_OFFLINE 默认 1）、--no-tls、--gate-token / --no-gate、--check；内置自签 TLS 证书生成与 certPin SHA-256 指纹打印；
   - auth.ts：管理端 scrypt 口令校验与 HMAC 无状态 Session Cookie + gate 隐藏入口与白名单豁免（豁免 /ws/agent、/api/agents/v1/*、/fill/:token、/api/fill/:token）；
   - server.ts：HTTP 路由器 + 静态 WebUI 同源托管（不含任何安全测试/容器控制路由）。
2. 实现 AgentGateway 与 8 位密码受控审计中心（apps/server/src/endpoint/）：
   - agent-gateway.ts：复用 agent-protocol.ts 挂载 /ws/agent，验证 agent_tokens（SHA-256），首次注册或按需在 welcome 帧下发每终端独立 deviceSecret（服务端 AES-256-GCM 加密存为 device_secret_enc），自动处理 hello.pendingAudits[] 断网补报、10s 心跳与 35s stale 双盲定时巡检（未授权断连或超时立即标为 abnormal_offline、写 critical 审计记录并向 IM/控制台实时推送告警）；
   - exit-auth.ts：在线授权生成 CSPRNG 8 位数字码（TTL 300s、单次失效、只发 authId/expiresAt 绝不向客户端发密码明文、timingSafeEqual 比对、错 5 次立即锁定并记审计、通过签发 ExitPermit）；离线算号器接收 agentId + 6位挑战码 C 返回 8 位动态码并预记录审计；
   - audit-service.ts：暴露 Agent Token 鉴权的备选接口 POST /api/agents/v1/abnormal-exit 与 GET /api/agents/v1/downloads/:platform，以及管理员接口（终端列表、SBOM 采集、只读探针测试、Token 管理、退出审批、离线算号器、审计导出）。
3. 实现 apps/server/src/im/cron.ts、notify-webhook.ts（群机器人 @ + 内网 apiBaseUrl）、notify-app.ts（企业应用 1v1 私信卡片 + 内网 apiBaseUrl）。
4. 编写 Vitest 集成测试验证真实 WS 握手、35s stale 超时告警、5 次错码锁定、在线/离线 8 位密码退出放行、强杀 HTTP 补报与触发器防篡改。
完成验收命令：
- npx tsc --noEmit -p apps/server/tsconfig.json
- npx biome check .
- npx vitest run apps/server/test/
- node apps/server/dist/index.js --check --offline（先编译 build 再自检）
全部退出码为 0 后提交 git commit（feat: implement manager server, agent gateway, dynamic 8-digit exit auth and audit）并汇报。
```

### Phase 4：AI 排查四大业务 Agent 与整改闭环引擎

```text
Phase 3 验收无误。请先阅读 docs/SPEC.md 第 2.2 节与第 3 节。
现在在 apps/server/src/llm/ 与 apps/server/src/agents/ 实现完整 AI 安全排查闭环引擎：
1. 实现 llm/model-library.ts 与 llm/llm-client.ts：支持配置多内网 OpenAI 兼容大模型（vLLM / Ollama / MindIE），按角色路由（extractor / matcher / triage / reporter），支持 response_format json_object 与 Zod 校验重试机制。
2. 实现 环节一 notice-parser.ts + notice-extractor.ts：
   - 离线解析 .docx（mammoth@1.13.0 + 纯 node:zlib zip-utils.ts 解析 <w:tbl> 表格）与 .pdf（unpdf@2.2.3 + 可选系统 pdftotext 兜底）；
   - AI 拆解排查范围、风险类型、受影响产品约束、时限与结构化排查清单+填报指引，自动匹配 check_rules 并支持 POST /api/rules/import-bundle 离线导入规则包。
3. 实现 环节二 sbom-matcher.ts：支持 CycloneDX / SPDX JSON 导入与在线 check_agents 实时 SBOM 采集入库；先执行组件名/PURL/SemVer/RPM/Deb 确定性版本区间匹配（confidence 0.90-1.0），再分批调用 AI 进行模糊范围语义研判（confidence 0.40-0.85），落库 impact_matches。
4. 实现 环节三 dispatch-service.ts：管理员确认影响清单后自动按系统派单，双通道调用 IM 群机器人 `@责任人` 与企业应用 1v1 私信推送专属填报链接 `/fill/:token`（内网无网关时优雅降级不阻断派单）；挂载免管理员 Cookie 的 `GET/POST /api/fill/:token`（SHA-256 严格隔离单一系统、校验截止时间与附件上传）；同步下发绑定在线 check_agents 的只读探测任务。
5. 实现 环节四 triage-engine.ts + report-exporter.ts：自动汇总机检与人工填报，AI 交叉比对真实 SBOM/探针输出精准标注 `suspected_fp`（疑似误报）与 `suspected_fn`（疑似漏报）；基于 exceljs@4.4.0 导出 4-Sheet `.xlsx` 汇总台账并自动生成排查报告初稿存入 `inspection_reports`。
6. 实现 环节五 remediation-cron.ts：挂载 cron.ts 每小时统计整改进度、自动发送临期/逾期 IM 催办；支持 `disputed`/`escalated` 暂停催办进入人工介入队列；责任人提交已整改自动触发在线终端复测验证闭环；挂载全部 REST API 至 server.ts 并更新 docs/API_CONTRACT.md。
7. 编写 Mock LLM fixture 与样例 .docx/.pdf/CycloneDX JSON 全流程端到端 Vitest 集成测试（覆盖五个阶段与 /fill/:token 越权隔离）。
完成验收命令：
- node scripts/check-pinned-deps.mjs
- npx tsc --noEmit -p apps/server/tsconfig.json
- npx biome check .
- npx vitest run apps/server/test/
全部退出码为 0 后提交 git commit（feat: implement 5-stage ai inspection agents, triage, xlsx ledger and remediation cron）并汇报。
```

### Phase 5：Web 控制台 UI 与免登录 `/fill/:token` 填报前端

```text
Phase 4 验收无误。请先阅读 docs/SPEC.md 第 5.1 节。
现在在 apps/webui/ 实现管理端与外部轻量填报端全部界面（React 19 + Ant Design 6 + ProComponents）：
1. 严格检查 apps/webui/index.html 与全部样式组件：严禁任何外网 CDN URL、外网 Google/第三方字体或外部请求。
2. 构建 4 大业务域导航（排查工作台 / 规则与报告 / 检查终端与退出审计 / 系统设置）以及独立公共路由 `/fill/:token`（无后台侧边栏与登录拦截）。
3. 逐个实现并完整联调后端 API/WS：
   - DashboardPage：总览看板（各专项整改进度、滞后告警、异常强退横幅弹窗）；
   - CampaignsPage：上传通知 -> 审阅/调整 AI 拆解排查表 -> 查看 SBOM 匹配依据并勾选影响系统 -> 群@与私信双模式一键派单；
   - InventoryPage：业务系统台账、多责任人 IM 绑定、主机关联、CycloneDX/SPDX 导入与实时 SBOM 列表；
   - TriagePage：自动收集汇总列表、AI 疑似误报/漏报高亮卡片与人工复核覆写、一键下载 `.xlsx` 台账与生成排查报告；
   - RemediationPage：部门整改统计、催办日志、「争议与复杂问题人工介入队列」、自动复测触发；
   - RulesPage & ReportsPage：基线规则管理（含离线 .zip 规则包导入）与排查报告预览修订导出；
   - AgentsPage：三端在线终端列表、手动触发 SBOM 采集/只读探针、一键下载对应平台客户端安装包；
   - ExitAuditPage：一键同意退出弹窗展示 8 位动态密码及 300s 倒计时、离线 6 位挑战码算号器、非常规退出审计日志查询导出；
   - SettingsPage：内网私有模型与 4 角色配置、IM 双通道与私有化 apiBaseUrl 配置、离线状态与自签 CA 管理；
   - FillPage（/fill/:token）：PC/内网移动端自适应，逐项填报、上传证据或发起争议申诉。
4. 编写核心路由/状态逻辑及 `react-dom/server` 静态渲染 Vitest 单元测试与 Vite 编译验证（不依赖 jsdom 或浏览器驱动）。
完成验收命令：
- npm --prefix apps/webui run build
- npx tsc --noEmit -p apps/webui/tsconfig.json
- npx biome check .
- npx vitest run
全部退出码为 0 后提交 git commit（feat: implement 4-domain antd console, exit audit center and standalone fill page）并汇报。
```

### Phase 6：麒麟 OS V10 全离线一体化打包与三端防强退安装脚本

```text
Phase 5 验收无误。请先阅读 docs/SPEC.md 第 1.1、5.2 节。
现在执行最后阶段 Phase 6（全离线构建、三端客户端安装脚本与验收手册）：
1. 完善 scripts/build-agent.sh：CGO_ENABLED=0 静态交叉编译 windows/amd64、linux/amd64、linux/arm64 三个平台的 4 个检查端二进制，生成 SHA256SUMS 并打入 dist/agents/{platform}/（支持 -mod=vendor 断网构建）。
2. 实现三端受控安装与防强退脚本（deploy/agent/）：
   - linux-kylin/install.sh：部署至 /opt/sentinel-agent/（root:root 0755，密钥配置 0600），注册 sentinel-agent.service 与 sentinel-guard.service 为 systemd 服务（Restart=always 联动防重拉策略），写入 /etc/xdg/autostart/sentinel-tray.desktop 自启托盘密码框（适配麒麟 UKUI/GNOME），附 KYSEC 白名单参考策略与可选 chattr +i；
   - windows/install.ps1：部署至 C:\Program Files\SentinelAgent\，注册 Windows 服务并用 sc sdset 收紧 SDDL 剥夺普通用户 SERVICE_STOP / SERVICE_PAUSE_CONTINUE / DELETE 权限，配置 sc failure restart/3000 策略，写入开机自启拉起 sentinel-tray.exe（保证托盘与 8 位密码框生效）。
3. 实现 scripts/build-kylin-bundle.sh：面向麒麟 OS V10 x86_64 与 arm64，产出断网可直接部署包 sentinel-inspect-kylin-{arch}-offline.tar.gz，包含：Node.js >= 22.19.0 运行时占位/合入脚本、apps/server/dist、apps/webui/dist、npm ci --omit=optional 生产态 node_modules（校验无 @napi-rs/canvas）、默认 SENTINEL_OFFLINE=1 启动脚本与 rules-bundle.zip、三端客户端安装压缩包、deploy/kylin/sentinel-inspect.service 与 deploy/kylin/install.sh（生成自签 TLS 与 certPin，放行 7777/8443 端口，支持 --check --offline）。
4. 编写完整的 docs/INTRANET_DEPLOYMENT.md 运维验收手册（涵盖断网安装、内网大模型对接、Windows/Linux/麒麟检查端部署、8 位动态码在线/离线退出、kill -9 / 任务管理器强杀审计验证）。
完成验收命令：
- bash -n scripts/*.sh deploy/agent/linux-kylin/*.sh deploy/kylin/*.sh
- bash scripts/build-agent.sh && bash scripts/build-kylin-bundle.sh
- npm run build && node apps/server/dist/index.js --check --offline
- cd apps/agent && go test -v ./... && cd ../.. && npx vitest run && npx biome check . && node scripts/check-pinned-deps.mjs
全部退出码为 0 后提交 git commit（feat: add kylin offline bundle, cross-platform agent installers and deployment guide）并输出最终交付清单与测试结果。
```