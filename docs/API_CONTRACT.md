# SentinelInspect 管理端接口契约（Step 3）

管理端默认监听 `https://0.0.0.0:7777`，`--gateway-port 8443` 可将检查端 WSS 及备用 HTTP 审计接口放到独立 TLS 端口。默认 `SENTINEL_OFFLINE=1`；不开外网服务，不依赖 Docker。`--check --offline` 只校验 SQLite、密钥与 TLS，不监听端口。`--no-tls` 仅供受控本机开发，不可用于正式检查端（Go 端要求 `wss:` 与 `certPin`）。

## 身份与入口

控制台启用 gate 时，启动日志打印 `/<gate-token>`；首次访问设置 `sentinel-gate` HMAC Cookie。管理员 `POST /api/auth/setup`（仅首次；关闭 gate 时限回环来源）创建 scrypt 口令，`POST /api/auth/login` 设置 `sentinel-auth` HMAC 无状态 Cookie；`POST /api/auth/logout` 轮换签名密钥。`GET /api/auth/session` 查询登录状态。所有 `/api/agents` 管理接口均要求有效管理员 Cookie；非同源 `Origin` 被拒绝。控制台 WS `/ws/console` 同时要求 gate 与管理员 Cookie。

`/ws/agent`、`/api/agents/v1/*`、`/fill/:token`、`/api/fill/:token` **不使用** gate/管理员 Cookie；前两者必须有检查端 `Authorization: Bearer <token>`。`/api/fill/:token` 的已实现接口见下文 Step 4；独立填报页面由 Step 5 构建。

## 检查端登记与 WS

- `POST /api/agents/tokens` `{ "label": "...", "defaultSystemId": null }`：仅一次返回明文 `token`；数据库只保存 SHA-256。
- `GET /api/agents/tokens`、`POST /api/agents/tokens/:id/revoke`：管理员列出、吊销 Token；吊销会断开关联 WSS。
- `POST /api/agents/enroll`：管理员预登记 Go 端，提交 `{agentId,hostname,osType,osDistro,osArch,agentVersion,label}`，一次性返回 `{agent,token,deviceSecret,certPin}`。服务端将 32 字节独立 `deviceSecret` 以 AES-256-GCM 存入单库，密钥明文只在这次管理员响应提供，用于本地 `sentinel-agent --enroll-stdin` 与 guard 配置。不得记录响应、不得将密钥透传给一般终端列表。客户端须先信任本管理端自签证书/内网 CA；仅配置 `certPin` 不足以替代 Go 的 X.509 信任链校验。
- `GET /api/agents`、`GET /api/agents/:id`：返回状态、授权与审计视图，无 Token、`code_hash`、`device_secret_enc`。
- `GET /ws/agent`：Bearer Token 校验后首帧必须是 `hello`。Token-only 新终端可从 `welcome.deviceSecret` 获取初始密钥；现有 Go 检查端为确保 WAL/guard 在首次联网前共用密钥，走上述管理员预登记路径，对不一致的 welcome 密钥拒绝接纳，不静默轮换。重连携 `hello.pendingAudits[]`；服务端校验 HMAC 链并幂等追加。`hb` 10 秒上报；受保护终端断连或 35 秒 stale 标记 `abnormal_offline`、追加 `critical` 审计、推送 `/ws/console` 的 `{t:"agent_alert",event}` 并触发 IM 通知。
- `POST /api/agents/:id/sbom` `{scopes:["os_pkg",...],timeoutMs?}` 与 `POST /api/agents/:id/readonly-probe` `{probeKey,params,timeoutMs?}`：仅下发协议内固定只读采集/探针，响应 `{ok,data?|error?}`；`data` 为 JSON 序列化的 Buffer，前端应按字节结果处理。

帧名与字段的可执行定义见 `apps/server/src/endpoint/agent-protocol.ts`；单帧上限 8 MiB，分片流上限 256 MiB，`reqId` 隔离且 `seq` 必须严格递增。下行执行帧名称为 **`readonly_probe`**，不接受旧帧名。

## 受控退出与审计

- `POST /api/agents/:id/exit-approve` `{reason}`：生成 300 秒有效的 CSPRNG 8 位数字码；仅在管理员 HTTPS 响应中一次性返回 `code`，检查端仅收 `exit_grant_notice {authId,expiresAt}`。`exit_verify` 使用恒时 HMAC 比对；5 次错码锁定并写 `exit_code_wrong`，通过后下发一次性签名 `ExitPermit`。
- `POST /api/agents/:id/offline-code` `{reason,challenge}`：管理员输入 6 位大写数字字母挑战码，响应 8 位离线应急码；签发预审计写入不可修改表。算法与 Go 端一致，300 秒窗口及相邻窗口容忍由端侧验证。
- `GET /api/agents/audits?agentId=&limit=&offset=`、`GET /api/agents/audits/export?agentId=`：管理员查询或 NDJSON 导出；`agent_audit_events` 的 SQLite UPDATE/DELETE 触发器始终拒绝修改。
- `POST /api/agents/v1/abnormal-exit`：检查端看门狗以 Bearer Token 直报 `{agentId,eventId,eventType:"guard_detected_kill",occurredAt,detail,signature,walSequence,walPrevious}`。服务端校验 Token 与登记终端绑定，使用该终端密钥复算 Go WAL 的域分离 HMAC-SHA256；验签通过才幂等写入 `critical` 审计并实时推送。后续完整 `pendingAudits[]` 补报还会验证从首条开始的整条链及服务器锚点，防止单独直报缺乏完整上下文。
- `GET /api/agents/v1/downloads/:platform`：`platform` 仅限 `linux-amd64`、`linux-arm64`、`windows-amd64`；检查端 Token 或管理员 Cookie 鉴权，从受限本地安装包目录读取。

## IM

`GET/PUT /api/settings/im` 仅管理员可调用；配置保存在 `data/im-config.json`（0600），支持飞书/钉钉/企业微信群机器人定向 `@` 与应用 1v1、内网 `apiBaseUrl` 和自签 CA。发送失败或未配置网关时写 `data/im-pending.jsonl`（0600）待处理；消息与收件人字段经 `data/master.key` 的 AES-256-GCM 加密，填报 URL 不以明文落盘。不回滚已落盘的审计。

## Step 4：排查业务接口

本节补充 Step 4 已实现的排查业务 API。除 `/api/fill/:token` 系列外，以下 `/api/*` 均要求有效管理员 `sentinel-auth` Cookie，且请求 `Origin` 如存在须与管理端同源；gate 开启时还须满足隐藏入口条件。填报令牌**不等同管理员登录**，只能访问本派单所关联的系统、专项与证据。独立 `--gateway-port` 仅服务 Step 3 检查端备用接口，不服务这些业务 API。

### 通用编码与返回

- JSON 请求使用 `Content-Type: application/json`；除特别注明外，正文上限 1 MiB，查询分页 `limit=1..200`（默认 50）、`offset>=0`（默认 0），列表返回 `{systems|owners|...: [...]}`。标识符路径只接受首位字母或数字、其余为字母数字及 `_.:-`，总长不超过 160。
- 业务日期是 Unix **毫秒**时间戳；下载或上传二进制的 Content-Type 见各路由。JSON 响应 `Cache-Control: no-store`。数据库行沿用 `snake_case` 字段（如 `campaign_id`、`deadline_at`、`matched_components`）；其中 `techStack` 等资产对象使用 Store 的 `camelCase` 字段。`matched_components`、`extracted_json`、`evidence_files` 为 JSON 编码字符串，不是已展开的对象。
- 通用失败响应 `{ "error": "..." }`。认证失败为 401、跨源为 403、资源不存在为 404、Zod 入参错误为 400、请求体过大为 413、媒体类型错误为 415；填报令牌过期为 410、重复提交为 409。服务内部错误不会返回详细栈或密钥。

### 内网大模型路由

| 方法与路径 | 请求／响应 | 约束 |
| --- | --- | --- |
| `GET /api/models` | 返回 `{version:1,models:[...],roles:{extractor,matcher,triage,reporter}}` | 模型记录不返回 `apiKey`、`caCertPem` 明文，仅返回 `hasApiKey`、`hasCustomCa` 布尔值。 |
| `PUT /api/models` | 提交完整版本 1 配置；返回同上脱敏视图 | 原子覆盖 `data/models.json`，文件权限 0600；每个角色值为模型 `id` 或 `null`。 |

配置示例（仅内网示意，密钥在实际提交时替换，**不要将 PUT 请求或响应写入普通日志**）：

```json
{
  "version": 1,
  "models": [{ "id": "local-llm", "name": "内网模型", "baseUrl": "https://llm.internal/v1", "modelId": "inspection-model", "apiKey": "<private-key>", "caCertPem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----", "timeoutMs": 30000 }],
  "roles": { "extractor": "local-llm", "matcher": "local-llm", "triage": "local-llm", "reporter": "local-llm" }
}
```

支持 vLLM、Ollama、MindIE 的 OpenAI 兼容 `/chat/completions` 端点（`baseUrl` 可填服务根、`/v1` 或完整 `/chat/completions` 路径）。`baseUrl` 不允许 URL 凭据、查询或片段；仅允许内网主机名／私有地址，DNS 解析结果必须全部是私网地址，请求固定使用解析后的 IP 并保留 TLS 主机名校验。特殊内网域名可用 `SENTINEL_PRIVATE_MODEL_HOSTS` 逗号分隔显式允许，但不能绕过私网 IP 约束。私有 CA 使用 PEM `caCertPem`，不关闭 TLS 校验。调用使用 `response_format:{type:"json_object"}` 与结构化校验，失败时最多重试两次；无对应角色模型时不虚构 AI 结论。

### 资产、责任人与 SBOM

| 方法与路径 | 请求 | 成功响应 |
| --- | --- | --- |
| `GET /api/inventory/systems` | `?limit=&offset=` | `{systems:[BusinessSystem]}` |
| `POST /api/inventory/systems` | `{code,name,department?,criticality?:"core"|"important"|"normal",env?:"prod"|"staging"|"test",techStack?:string[],remark?}` | 201，创建后的 `BusinessSystem` |
| `GET/PATCH/DELETE /api/inventory/systems/:id` | PATCH 为上述字段子集 | GET/PATCH 为对象；DELETE `{deleted:boolean}`，关联 owner/asset/SBOM 等由单库外键级联处理 |
| `GET/POST /api/inventory/systems/:id/owners` | POST `{name,role?,imChannel:"feishu"|"dingtalk"|"wecom"|"email",imUserId,email?,phone?}` | GET `{owners:[SystemOwner]}`；POST 201 对象 |
| `GET/PATCH/DELETE /api/inventory/owners/:id` | PATCH 为 owner 字段子集 | GET/PATCH 对象；DELETE `{deleted:boolean}` |
| `GET/POST /api/inventory/systems/:id/assets` | POST `{agentId?,hostIp?,hostname?,osType?,osArch?}` | GET `{assets:[SystemAsset]}`；POST 201 对象。`agentId` 必须是已登记检查端或 `null` |
| `GET/PATCH/DELETE /api/inventory/assets/:id` | PATCH 为 asset 字段子集 | GET/PATCH 对象；DELETE `{deleted:boolean}` |
| `GET /api/inventory/components/:id`、`DELETE /api/inventory/components/:id` | — | GET 为组件；DELETE `{deleted:boolean}` |
| `GET /api/inventory/systems/:id/sbom` | `?limit=&offset=` | `{components:[SbomComponent]}` |
| `POST /api/inventory/systems/:id/sbom` | 原始 CycloneDX 或 SPDX **JSON 文档**，非 multipart；上限 32 MiB | 201 `{components:[SbomComponent]}`；重复坐标导入幂等 |
| `POST /api/inventory/systems/:id/sbom/collect` | `{agentId,scopes?}`；scope 为 `os_pkg`、`java_jar`、`python_pip`、`node_npm`、`ports_procs` | 201 `{components:[SbomComponent]}`；检查端必须在线且通过 `system_assets.agent_id` 绑定该系统。指定 scope 的旧实时快照在成功采集后替换，不覆盖手工／静态组件 |

SBOM 匹配先基于名称、PURL/CPE 与 SemVer/RPM EVR/Debian 区间保守判定（不认识的区间**不视为命中**），确定性 `confidence` 为 0.90–1.0；无明确坐标的系统画像按最多 20 个系统一批送 `matcher` 模型，AI `confidence` 仅 0.40–0.85。`impact_matches.matched_components` 记录组件 ID、名称、版本、PURL、来源、安装路径与来源终端 ID；AI 输出只能引用该批候选系统 ID，不能自动替代管理员确认。

### 只读规则库与离线 ZIP

| 方法与路径 | 请求／响应 |
| --- | --- |
| `GET /api/rules`、`GET /api/rules/:id` | 分页列表 `{rules:[CheckRule]}` 或单条规则。 |
| `POST /api/rules` | JSON `{id?,category,title,description,probeKey,tags}`；`probeKey` 必须是 `process_cmdlines`、`service_version`、`config_grep`、`port_listen_check` 或 `null`；201 返回规则行。 |
| `DELETE /api/rules/:id` | `{deleted:boolean}`。 |
| `POST /api/rules/import-bundle` | `Content-Type: application/zip`，请求体为原始 ZIP 字节（≤16 MiB），201 返回 `{sha256,count,duplicate}`。 |

规则 ZIP **只能有根目录单个 `rules.json`**，不得有额外文件、跳过项或重复条目；`rules.json` 解压后 ≤4 MiB，UTF-8，格式为：

```json
{
  "version": 1,
  "rules": [{ "id": "rule-001", "category": "主机", "title": "只读版本核验", "description": "读取版本信息", "probeKey": "service_version", "tags": ["version"] }]
}
```

规则数 1–1000，ID 只允许字母数字与 `_.:-` 且长度 ≤160，包内 ID 不可重复。相同 ID/相同内容重导返回 `duplicate:true`；同 ID 不同内容拒绝，导入通过单库事务原子完成。ZIP 不携带脚本或任意命令执行能力。

### 通知、专项、影响确认与派单

| 方法与路径 | 请求 | 成功响应 |
| --- | --- | --- |
| `GET /api/notices`、`GET /api/notices/:id` | 列表分页 | `{notices:[InspectionNotice]}` 或单条 |
| `POST /api/notices` | 原始 `.docx` 或 `.pdf` 字节，`X-Filename: notice.docx`（或 `.pdf`），≤16 MiB；非 multipart（本地文本夹具亦可用 `.txt`/`.md`） | 201 `{record:InspectionNotice,extracted:ExtractedNotice}`；服务端提取正文/表格、由 `extractor` 模型抽取结构化清单并保存 `extracted_json` |
| `GET /api/campaigns`、`GET /api/campaigns/:id` | 列表分页 | `{campaigns:[InspectionCampaign]}` 或 `{campaign,checklistItems,impactMatches}` |
| `POST /api/campaigns` | `{noticeId?,title,riskType,scopeSummary,deadlineAt,checklistItems?}` | 201 `{campaign,checklistItems}`。`deadlineAt` 必须是未来毫秒；未给 `checklistItems` 时取已拆解通知的检查项 |
| `POST /api/campaigns/:id/match`、`GET /api/campaigns/:id/matches` | POST 无需正文；GET 可分页 | `{matches:[ImpactMatch]}`；POST 先确定性再可选 AI 语义匹配 |
| `POST /api/campaigns/:id/matches/:matchId/decision` | `{decision:"pending"|"confirmed_in"|"confirmed_out"}` | 更新后的影响行；必须属于路径中的专项 |
| `POST /api/campaigns/:id/dispatch`、`GET /api/campaigns/:id/dispatches` | POST `{systemId,ownerId?,agentId?}`；GET 分页 | POST 201 `{dispatch,fillToken,queued,fillUrl}`；GET `{dispatches:[CampaignDispatch]}` |

`checklistItems` 每项包含 `title`、`category`、`requirement`、`fillGuide`、`requiredEvidence`（`text|screenshot|command_output|file`），可选 `mappedRuleId`、固定白名单 `probeKey` 与 `probeParams`。专项必须至少一项（最多 200 项）；创建专项与检查项同一 SQLite 事务。派单仅允许管理员已将该系统标为 `confirmed_in`、尚未派过同一专项、存在本系统责任人且截止未到；传入 `agentId` 必须已绑定本系统且在线，避免无消费端的伪排队状态。IM 失败或断网时将消息加密排队并返回 `queued:true`，不撤销派单；绑定在线检查端则下发白名单只读探针，原始输出以 `UNASSESSED_COLLECTED:` 前缀另存为 `agent_auto`，不自动判定无风险。`fillToken` 是一次性显示给管理员的高敏感值，数据库只保存其 SHA-256；`fillUrl` 使用受控私网 `SENTINEL_PUBLIC_BASE_URL`，不要转发到公网或记录到普通日志。

复杂 PDF 若纯 JS 提取文字不足，可由运维在管理端进程环境显式设置 `SENTINEL_PDFTOTEXT=1`，可选 `SENTINEL_PDFTOTEXT_PATH=/usr/bin/pdftotext`，启用本机命令兜底；不默认安装或下载该工具。解析器限制命令基名为 `pdftotext`、不用 Shell、限制超时和输出大小。

### 无管理员 Cookie 的责任人填报

浏览器填报页 `GET /fill/:token` 由同源 `webui/dist/fill.html` 的独立轻量入口承载（不加载管理员导航与登录代码）；服务器仅对该入口直接引用的构建后 `/assets/*` 文件放行 gate，管理端脚本仍受 gate 保护。令牌为 32 字节 CSPRNG 随机值的 43 字符 base64url 表示，只查 SHA-256 映射的**单条派单**；不存在、跨系统猜测或截止后访问均失败，不得用 URL 参数指定别的系统 ID。

| 方法与路径 | 请求 | 成功响应 |
| --- | --- | --- |
| `GET /api/fill/:token` | 无正文 | `{campaign:{id,title,scopeSummary,deadlineAt},system:{id,name},dispatch:{id,fillStatus,deadlineAt},items:[{id,seq,category,title,requirement,fill_guide,required_evidence}]}` |
| `POST /api/fill/:token/evidence` | 原始文件字节，`Content-Type` 仅 `image/png`、`image/jpeg`、`text/plain`、`application/pdf`，单文件 ≤8 MiB | 201 `{id,mediaType,bytes,sha256}`；校验文件魔数/文本无 NUL，存储于当前派单的私有目录；每派单最多 32 件、累计 ≤64 MiB |
| `GET /api/fill/:token/evidence/:evidenceId` | 无正文 | 返回当前派单已上传证据的二进制内容，按实际媒体类型响应并验证 SHA-256；其他派单的证据不可读 |
| `POST /api/fill/:token` | `{answers:[{checklistItemId,verdict:"hit"|"clear"|"na",evidenceText,evidenceFiles?:[evidenceId]}]}` | 201 `{dispatch,resultIds}`；必须对**当前专项全部检查项各答一次**且不得重复、不得引用其他派单证据，重复提交 409 |
| `POST /api/fill/:token/dispute` | `{reason}`（1–2048 字） | `{dispatch}`；标记人工争议，不执行普通填报 |

读写均受专项/派单截止时间约束；只有 `fill_status=pending` 可提交、上传或争议。`required_evidence=screenshot` 必须至少有一个图片证据，`file` 必须至少有一个文件，`text` 必须填非空文本，`command_output` 必须有文本或附件。此处的 `verdict` 是责任人自查结论，**不是管理员终审**。

管理员复核归档证据使用 `GET /api/dispatches/:dispatchId/evidence/:evidenceId`，须通过 gate/管理员 Cookie/同源校验；即使填报链接过期也可读取该派单附件，服务端仍检查文件类型和 SHA-256。该接口绝不开放给仅持填报令牌的用户。

### 汇总甄别、报告及整改

| 方法与路径 | 请求 | 成功响应 |
| --- | --- | --- |
| `GET /api/campaigns/:id/results` | 分页 | `{results:[InspectionResult]}`，包括 `agent_auto`、`owner_manual` 和 `merged` 来源 |
| `POST /api/campaigns/:id/triage` | 无正文 | `{results:[InspectionResult]}`；聚合机检/自查，启用 `triage` 模型时标出 `suspected_fp` / `suspected_fn` 供人工复核 |
| `POST /api/results/:id/finalize` | `{verdict:"hit"|"clear"|"na"|"error"}` | 更新后的 `merged` 行；只有管理员终审可覆盖，`hit` 才能建立整改工单 |
| `GET /api/campaigns/:id/ledger` | 无正文 | 4 Sheet `.xlsx` 附件：概览统计、系统及整改明细、误报漏报复核、终端异常退出审计 |
| `POST /api/campaigns/:id/report` | 无正文 | 201 `InspectionReport`；可用 `reporter` 模型生成 `builtin-inspection-summary` 初稿，归档于同一库 |
| `GET /api/reports`、`GET /api/reports/:id` | 列表分页 | `{reports:[InspectionReport]}` 或单条（包含 Markdown/HTML 正文） |
| `PATCH /api/reports/:id` | `{title?,markdown_content?}`，至少一项 | 更新归档初稿；服务端重新转义并生成 `html_content`，不接受客户端 HTML |

报告、台账不会把 AI 疑似标注当终审。只读复测输出仅作取证；**自动复测不会自动判定整改闭环**，仍须管理员完成最终复核。

| 方法与路径 | 请求 | 成功响应与权限边界 |
| --- | --- | --- |
| `GET /api/remediation?campaignId=&limit=&offset=` | 可按专项筛选并分页 | `{tasks:[RemediationTask]}` |
| `GET /api/remediation/progress?campaignId=` | 可按专项筛选 | `{total,closed,onTime,overdue,onTimeRate,overdueRate,byDepartment}`，按部门分组统计 |
| `GET /api/remediation/queue?campaignId=` | 可按专项筛选 | `{tasks:[RemediationTask]}`，仅 `disputed`/`escalated` 人工介入队列 |
| `POST /api/remediation/scan` | 无正文 | `{dueSoon,overdue,queued}`，手动触发一次 SLA 扫描；常规扫描每小时自动运行 |
| `GET /api/remediation/:taskId` | 无正文 | `{task,logs}`，查询该工单与催办/复测日志 |
| `POST /api/remediation/:taskId/submit` | `{ownerId,note}` | 更新后的工单；`ownerId` 必须等于工单绑定责任人，提交后进入 `pending_verify` 并尝试在线只读复测 |
| `POST /api/remediation/:taskId/dispute` | `{ownerId,reason}` | 更新后的 `disputed` 工单；责任人须绑定该工单 |
| `POST /api/remediation/:taskId/escalate` | `{reason}` | 管理员将争议或复杂工单置 `escalated`，停止机器催办并进入人工队列 |
| `POST /api/remediation/:taskId/retest` | 无正文 | 对 `pending_verify` 工单触发只读复测，返回工单；离线或无批准探针时保留待人工核验状态 |
| `POST /api/remediation/:taskId/finalize` | `{verdict:"verified_closed"|"reopen",reason}` | 管理员依据复测证据或其他核验材料关闭/重开工单，写入处理日志 |
| `POST /api/remediation/:taskId/resolve` | `{verdict:"open"|"accepted_risk",reason}` | 管理员将 `disputed`/`escalated` 工单重新开启或接受风险，写入处理日志 |

整改与争议接口当前由管理员路由承载，`ownerId` 是**绑定关系校验字段**，不是独立的责任人登录认证；不可仅凭任意填写 `ownerId` 将该接口对未认证用户开放。`disputed`/`escalated` 暂停机器催办；`pending_verify` 的探针只从检查项固定白名单中选用。工单的系统、专项与终审结果由数据库关系约束，不接受客户端自行指定。
