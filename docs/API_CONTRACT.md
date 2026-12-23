# SentinelInspect 管理端接口契约（Step 3）

管理端默认监听 `https://0.0.0.0:7777`，`--gateway-port 8443` 可将检查端 WSS 及备用 HTTP 审计接口放到独立 TLS 端口。默认 `SENTINEL_OFFLINE=1`；不开外网服务，不依赖 Docker。`--check --offline` 只校验 SQLite、密钥与 TLS，不监听端口。`--no-tls` 仅供受控本机开发，且必须显式设置 `SENTINEL_HOST=127.0.0.1`、`::1` 或 `localhost`；未指定或指定非回环地址会拒绝启动。正式检查端要求 `wss:` 与 `certPin`。

## 身份与入口

控制台启用 gate 时，启动日志打印 `/<gate-token>`；首次访问设置 `sentinel-gate` HMAC Cookie。管理员 `POST /api/auth/setup`（仅首次；关闭 gate 时限回环来源）创建 scrypt 口令，`POST /api/auth/login` 设置 `sentinel-auth` HMAC 无状态 Cookie；`POST /api/auth/logout` 轮换签名密钥。`GET /api/auth/session` 查询登录状态。`/api/agents` 管理接口要求有效控制台登录 Cookie，并逐路由校验功能权限与资产范围；退出审批、离线算号和异常标记核销另要求管理员角色。非同源 `Origin` 被拒绝。控制台 WS `/ws/console` 同时要求 gate 与控制台登录 Cookie。

`/ws/agent`、`/api/agents/v1/*`、`/fill/:token`、`/api/fill/:token` **不使用** gate/管理员 Cookie。`/ws/agent` 与安装包下载可使用 Agent Token；Guard v2 的异常审计直报及独立心跳使用从 Guard 专属密钥派生的 Bearer，Agent Token 不得代替。`/api/fill/:token` 的已实现接口见下文 Step 4；独立填报页面由 Step 5 构建。

## 检查端登记与 WS

- `POST /api/agents/tokens` `{ "label": "...", "defaultSystemId": null }`：签发共享 Token；仅一次返回明文 `token`，数据库只保存 SHA-256。共享 Token 只可供已预登记且绑定该 Token 的历史终端继续鉴权，不允许凭 Token 在 WS 中自动创建新终端；新终端须逐台走 `POST /api/agents/enroll`。现有关联终端仍受每 Token 连接配额限制。
- `GET /api/agents/tokens`、`POST /api/agents/tokens/:id/revoke`：管理员列出、吊销 Token；吊销会断开关联 WSS。
- `POST /api/agents/enroll`：持 `agents:manage` 且获完整系统授权的账号可预登记 Go 端，提交 `{agentId,hostname,osType,osDistro,osArch,agentVersion,label,systemId?}`，一次性返回 `{agent,token,deviceSecret,certPin}`；**仅管理员角色**另外一次性取得独立 `guardSecret`。普通用户响应绝不含 Guard 密钥，须由管理员后续初始化。每台新终端分别预登记并获得持久绑定该 `agentId` 的专属 Token；不能再以另一 `agentId` 通过 `hello` 建立新终端。服务端分别以 AES-256-GCM 存储 32 字节 `deviceSecret` 与独立 `guardSecret`，后者使用绑定 `agentId` 的域分离 AAD；Agent 配置、普通列表、Agent WAL 与浏览器持久存储不得出现 Guard 密钥。Guard 密钥只能单独保存到 root/SYSTEM 专属文件，经安装器交给 Guard；不得合入 `enroll.json`。客户端须同时验证 X.509 信任链和 `certPin`。
- `POST /api/agents/enroll` 对绑定 Token、Agent 身份与可选系统资产执行同一 SQLite 事务；任一环节失败则三者全部回滚。**仅管理员**可调用 `POST /api/agents/:agentId/recover-initial-enrollment`，提交 `{expectedTokenId,reason}` 恢复“预登记响应丢失、尚未发生首次连接”的终端；成功 `201` 一次性返回 `{agent,tokenView,token,deviceSecret,guardSecret,certPin}`。服务端在事务内核实当前 Token 精确匹配、未吊销、未使用、仅绑定该 Agent，且 Agent 从未上线、没有 Agent/Guard WAL、SBOM、派单、退出授权或其他审计证据；然后吊销旧 Token、轮换独立设备及 Guard 密钥、保留原 Agent ID/资产与历史，并追加不含密钥的 `initial_enrollment_replaced` 审计。状态变化、重复旧请求、共享 Token 或已有 Guard 证据一律 `409`，普通用户即使有 `agents:manage` 也一律 `403`。管理员必须把新密钥仅保存在受保护的 Agent/Guard 配置中；此接口**不得用于已安装或已连接终端的在线密钥重置**。
- `POST /api/agents/:id/guard-key-provision`：仅管理员、仅离线终端可用；提交 `{guardSecret:<规范 Base64 的 32 字节密钥>,reason}`，首次置入采用单库 CAS 并写不可变预审计；相同密钥重试幂等，已置入不同密钥返回 409。本接口**不允许旋转**；轮换需要单独设计密钥世代与 WAL 游标迁移，不可直接覆盖。响应不回传密钥。
- `GET /api/agents`、`GET /api/agents/:id`：返回状态、授权与审计视图，以及由独立 Guard v2 心跳推导的 `guardProvisioned`、`guardVerified`、`guardHeartbeatAt`、`guardStale`；`hello.guardEnabled` 只是 Agent 声明，不作为 Guard 存活证明。无 Token、`code_hash`、`device_secret_enc`、`guard_secret_enc`。
- `GET /ws/agent`：Bearer Token 校验后首帧必须是 `hello`；`agentId` 必须已通过管理 HTTP 接口预登记、绑定当前 Token，且每次 `hello` 必须附有效 `deviceSecret` HMAC `authProof`。未知 `agentId`、仅持共享 Token、无证明或证明错误均在写入终端状态和下发 `welcome` 前拒绝。`welcome` **不包含** `deviceSecret`；终端密钥只在预登记的一次性响应中交付。Guard 单独读取独立专属密钥，绝不共用 Agent 的 deviceSecret。重连携 `hello.pendingAudits[]`；服务端校验 HMAC 链并幂等追加。`hb` 10 秒上报；受保护终端断连或 35 秒 stale 标记 `abnormal_offline`、追加 `critical` 审计、推送 `/ws/console` 的 `{t:"agent_alert",event}` 并触发 IM 通知。

  WAL 补报协议 v2：首次联网也必须使用预登记取得的 `deviceSecret` 签署 `hello.authProof`；已登记终端在 WAL 超过 v1 的 1024 条或 7 MiB 预算时，`hello` 发送 `pendingAudits:[]`、`syncVersion:2`、`walTip:{sequence,signature}`，并以 `deviceSecret` 对 `agentId/bootId/authProof.ts/authProof.nonce/walTip` 共同签名。服务端先返回持久连续游标 `audit_ack {sequence,signature}`，检查端逐批上送 `audit_batch {startSequence,previous,events}`（每批最多 256 条、1 MiB），每批经过链式 HMAC 与历史冲突核验、SQLite 事务提交后返回新的 `audit_ack`；断连后以服务端游标重试，未收到 ACK 不删本地 WAL。完整追平 `walTip` 才下发 `welcome` 并进入正常心跳。看门狗经备用 HTTP 先到达的高序号审计不算连续 ACK；两条补报通道共用单终端持久预算（最多 2,000,000 序号及 256 MiB，按已确认回放与先到看门狗记录累计且保守计重），每次 v2 同步最多 10 分钟，超限拒绝但不前移游标或删除既有审计。签名 WAL 的 `detail` 只接受安全整数等无歧义标量，禁止 `walSequence/walSignature/walPrevious/reportSource` 保留键。补报的高危通知最多逐条发送 20 条，超出时另发一条不含原始详情的计数摘要；原始审计仍全部入库。旧 v1 `hello.pendingAudits[]`（不超过 1024 条）保持兼容。
  v1 兼容补报也完整保存所有验签通过的原始审计；单次 `hello` 仅对新增 `high`/`critical` 审计逐条推送前 20 条，高危通知超出时仅另推送一条不含原始详情的计数摘要；普通等级审计仍入库但不占高危通知额度。幂等重连不会重发已入库审计通知。
  升级前应在隔离副本检查历史 WAL；若旧自定义写入器曾写入保留元数据键或非安全整数，协议将拒绝补报并保留原 WAL（fail closed），不可裁剪、清空或跳过这些审计记录以强行恢复连接。
- `POST /api/agents/:id/sbom` `{scopes:["os_pkg",...],timeoutMs?,requestId?}` 与 `POST /api/agents/:id/readonly-probe` `{probeKey,params,timeoutMs?,requestId?}`：仅下发协议内固定只读采集/探针。可选 UUIDv4 `requestId` 是由发起人提供的幂等键，重试仅在同一发起人、终端、任务类型和规范化请求正文完全相同时返回原任务；同键不同内容返回 `409`，不再次执行。新请求先持久入队，再立即 HTTP `202` 返回 `{reqId,status,queued,ok,resultBytes?,resultSha256?,evidenceUrl?,error?}`，**不等待扫描完成**、不在 HTTP 正文嵌入原始 Buffer；离线或占用中仍为排队/执行中，不能视为扫描已完成。已完成结果通过下文同 `reqId` 的授权查询及证据下载接口取得。

上传通知的原始 DOCX/PDF **仅到管理端**：管理端解析文件并交给其配置的大模型提议结构化检查项，原件保存在管理端受控文件目录，提取正文与结构化结果保存在管理端数据库，不作为 Agent 协议帧发送。专项审批后，Agent 只接收与本机核查有关的固定探针键、受限参数及 `reqId`；规则参数可能包含从通知提取的包名、文件路径或匹配表达式，但不包含原始上传文件。上述 HTTP 接口和 `readonly_probe` WSS 帧只负责授权、排队、传输及回传证据；**实际检查在目标主机的 Agent 进程内完成**。Agent 按硬编码探针键在本机读取进程、文件、注册表和软件清单，必要时以白名单限定的本机可执行文件与固定参数启动只读系统命令，不接受上传文档或 AI 生成的任意 `cmd`、PowerShell、Shell 字符串。Windows 子进程使用 `CREATE_NO_WINDOW`/`HideWindow`，Linux/麒麟子进程脱离控制终端，避免在用户桌面弹出命令窗口；原生 Win32 查询无需启动命令。结果经同一 `reqId` 的 `data`/`result` 帧回传，并按超时、输出上限和敏感信息脱敏约束处理。**调用管理端 API 成功不等于已完成终端命令检查**；验收须核对终端执行证据、回传帧和 `agent_auto` 入库记录。

当前只读探针键共 8 个：

| 探针键 | 目标主机上的固定只读检查 | 主要受控参数 |
| --- | --- | --- |
| `process_cmdlines` | Linux/麒麟运行固定 `ps` 查询；Windows 使用原生进程查询 | 可选 `filter` |
| `service_version` | 固定服务别名对应的版本命令、注册表或本机清单查询 | `service` 白名单别名 |
| `config_grep` | 读取受限配置文件并匹配、脱敏 | `config` 白名单别名、`pattern` |
| `port_listen_check` | 本机监听端口只读查询 | 可选 `port`、`publicOnly` |
| `software_inventory_search` | 搜索 Agent 实时采集的本机软件、框架及可选补丁清单 | `query`、可选 `includeKb` |
| `config_audit` | 本机配置基线审计，检查结果保留证据 | `target`、`pattern`、`expect` |
| `file_indicator_check` | 在受控扫描根下查找文件指标并可选匹配内容 | `root`、`filename`、可选 `contentPattern`、`maxDepth` |
| `readonly_command` | Agent 在本机选择并执行固定只读命令模板，回传结构化命令证据 | `commandId`（仅 `package_version` 或 `file_grep`）、`subject`；`file_grep` 必须有 `pattern`，可选 `expect` |

只有通过管理端和 Agent 双侧参数白名单校验的探针才能执行；无法从文档要求安全映射到上述探针时应标记待人工核查，不得构造任意命令或把缺少证据自动判为合规。
上传文档经 AI 拆解后，AI **只能提议** `readonly_command` 的结构化模板 ID 和受控参数；服务端校验并按权限下发，Agent 再以本机白名单解析出固定可执行程序及参数。`package_version` 只接受 `commandId` 与包名 `subject`，用于核对已安装软件包版本；`file_grep.subject` 必须是目标主机受限允许根目录内的**本机绝对文件路径**，并须提供 `pattern`，可选 `expect` 为 `must_match`、`must_not_match` 或默认的 `report_only`，用于核对指定文件内容。两者均不得接受自由拼接的命令行、Shell 操作符、任意程序路径或未授权文件路径。AI 或上传文档提出的 `file_grep` **不等于执行批准**：新建专项时仅平台管理员可通过显式 `approveFileContentProbe:true` 批准；未批准不得持久化可执行检查项或向终端下发该命令。Agent 的证据 JSON 包含 `probe`、`commandId`、`subject`、`exitCode`、`stdout`、`complete`、`tool`，匹配时可包含 `matched`；超时、截断、目标缺失或读取失败不得当作“已符合”。

帧名与字段的可执行定义见 `apps/server/src/endpoint/agent-protocol.ts`；单帧上限 8 MiB，分片流上限 256 MiB，`reqId` 隔离且 `seq` 必须严格递增。下行执行帧名称为 **`readonly_probe`**，不接受旧帧名。

Agent WS 上行排队的原始帧另设每 socket 16 MiB、全网关 64 MiB 字节上限（同时保留每 socket 64 帧上限）；超过任一限额以 WebSocket 1009 关闭。此限额不包含接收器、分片组装及运行时对象的额外内存。

断联任务采用至少一次投递：管理端先保存 `agent_jobs` 再下发，终端将未获确认的结果持久化至 Outbox，同一 `reqId` 和 SHA-256 的回传可重试。只有业务结果和任务完成标记持久化成功后才发送 `job_ack accepted`；已提交的重复回传发送 `duplicate`，摘要冲突或撤权则拒绝。Outbox 满、损坏、写盘失败以及管理端业务入库失败不得被伪装为成功或清除未确认结果。摘要仅校验字节一致性，不证明终端证据绝对真实；具体故障注入与发布门槛见 [断联续跑与运行版本证据](RESILIENCE_AND_RUNTIME_EVIDENCE.md)。

`service_version`、软件清单与框架检索若从进程 PID、启动标识及 JAR／包元数据取得版本，默认输出 `running_artifact` **进程关联构件候选**，而非已证实的进程内加载版本。无独立可信运行时证明时，运行版本合规结论为待复核；不能仅凭磁盘安全版本自动判符合，也不能因包管理器未登记就判不存在。不停止、重启或注入客户业务进程。

## 受控退出与审计

- `POST /api/agents/:id/exit-approve` `{reason}`：**仅管理员角色**可签发，即使普通账号获授 `exit_audit:approve` 仍返回 403。生成 300 秒有效的 CSPRNG 8 位数字码；仅在管理员 HTTPS 响应中一次性返回 `code`，检查端仅收 `exit_grant_notice {authId,expiresAt}`。`exit_verify` 使用恒时 HMAC 比对；5 次错码锁定并写 `exit_code_wrong`，通过后下发一次性签名 `ExitPermit`。
- `POST /api/agents/:id/offline-code` `{reason,challenge}`：**仅管理员角色**可算号，即使普通账号获授 `exit_audit:approve` 仍返回 403。管理员输入 6 位大写数字字母挑战码，响应 8 位离线应急码；签发预审计写入不可修改表。算法与 Go 端一致，300 秒窗口及相邻窗口容忍由端侧验证。
- `POST /api/agents/:id/ack-abnormal`：**仅管理员角色**可核销已恢复在线的异常标记，即使普通账号获授 `agents:manage` 或 `exit_audit:approve` 仍返回 403；终端仍处未授权离线状态时返回 409，核销不会删除不可变审计事件。
- `GET /api/agents/audits?agentId=&limit=&offset=`、`GET /api/agents/audits/export?agentId=`：具备退出审计读取权限的账号可查询或 NDJSON 导出；普通用户仅能访问所授权系统的终端审计，服务端以 SQL 授权条件分页查询、每批 500 条流式导出，不先将全库审计加载到内存。`agent_audit_events` 的 SQLite UPDATE/DELETE 触发器始终拒绝修改。
- `POST /api/agents/v1/abnormal-exit`：Guard v2 直报单条签名事件或 `{agentId,events:[...]}` 连续批次。每条事件显式携 `guardKeyVersion:2`、`agentId,eventId,eventType,occurredAt,detail,signature,walSequence,walPrevious`；Bearer 为 `HMAC-SHA256(guardSecret, "GUARD_HTTP_BEARER_V2")` 的十六进制值，不是 Agent Token。签名使用独立 Guard 密钥、独立 `guard.wal` 和独立持久游标；服务端按事件 ID、序号、前驱、HMAC 与启动标识原子校验及落库。仅新验收的同启动周期 `host_shutdown` 尾事件可给当前会话有限关机宽限，重放不续期；`exit_authorized` 必须与管理员签发的在线 Permit 或离线预审计及 Guard 连续 WAL 精确匹配，不能由 Agent 自报或仅凭管理端发出 Permit 直接改状态。旧版 Agent Token/deviceSecret 签名的 Guard HTTP 报告标记 `legacy_untrusted`，只保存 info 审计，不改变在线/保护态、不触发 critical/高危通知、不授关机宽限。Guard v2 的 `guard_detected_kill` 告警配额独立于旧 Agent Token 请求与普通 Guard 事件。
- `POST /api/agents/v1/guard-heartbeat`：Guard 每约 10 秒独立发 `{agentId,bootId,nonce:<32位小写十六进制>,occurredAt,signature:<64位小写十六进制>}`，签名正文为 `GUARD_HEARTBEAT_V2|agentId|bootId|nonce|occurredAt`，用同一独立 Guard Bearer 鉴权。管理端验证签名、±15 秒时间偏差、当前启动标识及持久单调时间防重放，以服务端接收时间记录；成功的 202 响应仅向独立 Guard 返回 `guardSessionNonce`（32 位小写十六进制）。每次有效 Agent `hello` 都轮换并持久化这个会话值，绝不通过 `welcome`、Agent Token、列表/详情或控制台 WS 泄露。Guard 将其 HMAC 封存于 Guard-only 文件并签入后续 `host_shutdown`/`exit_authorized` WAL detail；仅匹配当前值的证据可授当前会话关机宽限或改退出态，旧值仅保留历史审计。可信强杀/篡改报告无论会话值是否旧仍写 critical，不允许 Agent 反复 `hello` 压制真告警。Guard 独立心跳超过 35 秒仍无新证明时写 critical 审计并通知，Agent 的 `hb`/`hello.guardEnabled` 不能覆盖。

控制台的 `guardVerified` 仅在服务端于**最近一次有效 Agent `hello` 之后**收到同一启动周期的独立 Guard 心跳时为 `true`；即使 `bootId` 未变化，同启动周期重连也会将旧心跳视为上一会话证据，直到新的 Guard 心跳到达才恢复为 `true`。Guard v2 签名审计在 SQLite 中保留原始 `guardSessionNonce` 以验证不可变证据链，但管理端详情、列表、总览、NDJSON 导出、控制台 WS 与通知回调只输出脱敏视图；唯一会返回当前值的 HTTP 接口是通过独立 Guard 凭证鉴权的心跳 202 响应。

断网新启动周期尚未取得会话值时，Guard 仍可在本机验证管理员签发的离线挑战码并先 fsync 独立 WAL；复网后完整签名链及管理员预审计只能生成 `offline_exit_historical_verified` 历史核验记录，**不得**追授当前活跃会话退出权限或关机宽限，需人工复核。上一个会话的正常关机报告迟到，只能追加 `host_shutdown_late_report` 纠正注记，不删除原 critical 或改变新会话状态。旧版 `guard_http` 原始不可变审计保留，但页面须明确标作未独立验证，不得把其终止应用或“正常关机”文案当可信取证。

Guard v2 跨端升级必须先在隔离环境完成管理员初次置入独立 Guard 密钥、Guard-only 可信配置清单、Agent/Guard 权限拆分、密钥/WAL 拒读与实际三端安装扫描验证，再安排管理端和同机双进程的受控短窗口切换；**仅源码测试通过不能切换真实 7777**。Guard 上报目标、证书 pin 与 Agent ID 只取 root/SYSTEM 专有的 `guard-manifest.json`，不能从 Agent 可写配置自举；升级缺该清单须提供原始受保护的登记文件。升级失败须保留旧版与完整 WAL、可回滚，不能用旧 Guard 声明补做可信关机证明。Linux 使用内核 `/proc/sys/kernel/random/boot_id`；Windows 使用系统启动环境 BootIdentifier，查询失败不回退安装时固定值或时钟估计。终端具备本机管理员/root 权限的完全攻陷仍是剩余风险，分权重点是使受限 Agent 进程无法读取 Guard 密钥、伪造 Guard 报告或关闭 Guard。
- `GET /api/agents/v1/downloads/:platform`：`platform` 仅限 `linux-amd64`、`linux-arm64`、`windows-amd64`；检查端 Token 或管理员 Cookie 鉴权，从受限本地安装包目录读取。

## IM

`GET/PUT /api/settings/im` 仅管理员可调用；配置保存在 `data/im-config.json`（0600），支持飞书/钉钉/企业微信群机器人定向 `@` 与应用 1v1、内网 `apiBaseUrl` 和自签 CA。发送失败或未配置网关时写 `data/im-pending.jsonl`（0600）待处理；消息与收件人字段经 `data/master.key` 的 AES-256-GCM 加密，填报 URL 不以明文落盘。不回滚已落盘的审计。

检查端经 Agent WS 或看门狗 HTTP 自报的实时高危事件按终端统计最近 60 秒持久审计，每分钟最多发送 20 条 IM，且先前仅有高等级事件时保留首条 `critical` 的即时通知；重连或管理端重启不重置配额。管理端自行发现的异常断连、错码锁定不消耗也不受此配额压制，仍受各自安全限流；WAL 补报单独执行前述 20 条加摘要规则。所有原始审计仍按既有规则入库，控制台 WS 广播不受 IM 配额影响。

Guard v2 的可信高危事件单独计算 IM 限额，旧 Agent Token/v1 来源无法消耗此预算；可信 `guard_detected_kill` 不被普通 Guard 事件的限额抑制。`guard_heartbeat_stale` 与 `guard_exit_claim_rejected` 是管理端自行发现的风险事件，不应被端侧自报配额掩盖。

## Step 4：排查业务接口

本节补充 Step 4 已实现的排查业务 API。除 `/api/fill/:token` 系列外，以下 `/api/*` 均要求有效控制台 `sentinel-auth` Cookie，并按路由校验角色、细粒度权限与资产范围；请求 `Origin` 如存在须与管理端同源，gate 开启时还须满足隐藏入口条件。填报令牌**不等同控制台登录**，只能访问本派单所关联的系统、专项与证据。独立 `--gateway-port` 仅服务 Step 3 检查端备用接口，不服务这些业务 API。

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

模型断联后的恢复接口：

| 方法与路径 | 响应与语义 |
| --- | --- |
| `GET /api/llm/checkpoints?status=` | `{checkpoints:[...]}`；可按 `running`、`paused_llm_offline`、`completed`、`failed` 过滤，普通账号只看本人且当前仍有权访问的任务；不回传租约密钥。 |
| `POST /api/notices/:id/resume` | 续跑通知拆解；同一通知原件与原上传时间戳，断联仍返回 503 并保留断点；并发续跑或租约丢失返回 409。 |
| `POST /api/llm/checkpoints/:id/resume` | 对 `notice_extract`、`campaign_match`、`campaign_triage`、`campaign_report` 的未完成单元续跑；每次写入前重新核对当前会话、功能和资产权限，输入变更后旧结论不可复用。持续断联按业务类型返回保留断点状态或 503；并发/租约冲突返回 409。 |

断点按输入指纹和完成单元键管理，数据库 CAS 租约避免两个管理端同时提交同一单元；模型已处理但响应丢失时，远端推理可能重复，**本地已提交的业务副作用应幂等**。不能将“调用模型恰好一次”或“零重复 Token 消耗”作为接口保证。Agent 任务进度可用 `GET /api/agent-jobs?agentId=&campaignId=&status=` 查阅，任务状态和业务结果须分别核验。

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
| `POST /api/inventory/systems/:id/sbom/collect` | `{agentId,scopes?,requestId?}`；`requestId` 为客户端可重试的 UUIDv4，scope 必须属于协议 `ALL_SBOM_SCOPES` | 202 `{reqId,status,queued,jobUrl}`；先持久入队，终端离线也可排队，不表示已完成。相同请求人、系统、终端、范围与 `requestId` 重试仅返回原任务；参数冲突返回 409。终端须通过 `system_assets.agent_id` 绑定且请求人当前有完整范围及 `inventory:write`。成功时只替换本次 scope 的终端实时快照，不覆盖手工／静态组件 |
| `GET /api/agent-jobs/:reqId` | 系统 SBOM 采集 POST 返回的 `jobUrl`；管理员或仍具完整终端／系统范围且为原请求人的账号可读 | 200 `{job,businessCommitted,inventoryUrl?}`；`job.status=completed` 且 `businessCommitted=true` 才代表库存已提交；`inventoryUrl` 读取当前库存而非该任务原始响应快照。撤权或资产解绑后普通用户返回 403，读取留审计 |

**组件级普通账号视图**：若账号仅获某系统的指定 SBOM 组件，`GET /api/inventory/systems` 与 `GET /api/inventory/systems/:id` 保留系统标识、名称等基础元数据，但该系统的 `techStack=[]`、`remark=""`；`GET /api/inventory/systems/:id/sbom` 仅返回已分配组件。该账号访问该系统的责任人或主机集合与单条详情（`owners` / `assets`）均返回 403，也不能读取该系统整机 Agent 的列表项、详情或退出审计；资产问题 JSON／Excel 与总览统计的受影响系统主机详情中也不包含整机技术栈、备注、责任人联系方式或主机信息。组件级账号可生成仅含获授权组件的排查报告初稿响应，但不能下载整机 4-Sheet 排查台账（403）；归档报告尚无持久化组件范围字段，因此后续列表、读取、修订与导出只对管理员或完整系统授权账号开放，包含本人先前创建的整机报告。管理员和完整系统授权账号保持原行为。

SBOM 匹配先基于名称、PURL/CPE 与 SemVer/RPM EVR/Debian 区间保守判定（不认识的区间**不视为命中**），确定性 `confidence` 为 0.90–1.0；无明确坐标的系统画像按最多 20 个系统一批送 `matcher` 模型，AI `confidence` 仅 0.40–0.85。`impact_matches.matched_components` 记录组件 ID、名称、版本、PURL、来源、安装路径与来源终端 ID；AI 输出只能引用该批候选系统 ID，不能自动替代管理员确认。

### 只读规则库与离线 ZIP

| 方法与路径 | 请求／响应 |
| --- | --- |
| `GET /api/rules`、`GET /api/rules/:id` | 分页列表 `{rules:[CheckRule]}` 或单条规则。 |
| `POST /api/rules` | JSON `{id?,category,title,description,probeKey,tags}`；`probeKey` 必须是上表 8 个只读探针键之一或 `null`；201 返回规则行。 |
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
| `POST /api/campaigns` | `{noticeId?,title,riskType,scopeSummary,deadlineAt,checklistItems?,autoInspect?,approveFileContentProbe?}` | 201 `{campaign,checklistItems}`；`autoInspect:true` 时响应另含自动核查报告。`deadlineAt` 必须是未来毫秒；未给 `checklistItems` 时取已拆解通知的检查项。若检查项含 `readonly_command.file_grep`，仅管理员且请求中显式设置 `approveFileContentProbe:true` 才可创建；普通用户 403、管理员缺少确认 400，均不落盘该专项或可执行探针。 |
| `POST /api/campaigns/:id/auto-inspect` | `{systemIds?,refreshInventory?}` | 200 自动核查报告；对授权范围内绑定的在线 Agent 下发本机 SBOM 与只读探针，离线 Agent 可持久排队。返回值区分符合、不符合、待人工确认和执行错误。 |
| `POST /api/campaigns/:id/match`、`GET /api/campaigns/:id/matches` | POST 无需正文；GET 可分页 | `{matches:[ImpactMatch]}`；POST 先确定性再可选 AI 语义匹配 |
| `POST /api/campaigns/:id/matches/:matchId/decision` | `{decision:"pending"|"confirmed_in"|"confirmed_out"}` | 更新后的影响行；必须属于路径中的专项 |
| `POST /api/campaigns/:id/dispatch`、`GET /api/campaigns/:id/dispatches` | POST `{systemId,ownerId?,agentId?}`；GET 分页 | POST 201 `{dispatch,fillToken,queued,fillUrl}`；GET `{dispatches:[CampaignDispatch]}` |

`checklistItems` 每项包含 `title`、`category`、`requirement`、`fillGuide`、`requiredEvidence`（`text|screenshot|command_output|file`），可选 `mappedRuleId`、固定白名单 `probeKey` 与 `probeParams`。专项必须至少一项（最多 200 项）；创建专项与检查项同一 SQLite 事务。派单仅允许管理员已将该系统标为 `confirmed_in`、尚未派过同一专项、存在本系统责任人且截止未到；传入 `agentId` 必须已绑定本系统且在线，避免无消费端的伪排队状态。IM 失败或断网时将消息加密排队并返回 `queued:true`，不撤销派单。绑定在线检查端仅下发可安全映射的白名单只读探针：无获批探针时不下发终端命令，`agent_auto` 记录 `UNASSESSED_NO_APPROVED_PROBE:`；已采集但证据不足时记录 `UNASSESSED_COLLECTED:`，不得仅凭空结果自动判为合规；只有完整、可对应通知判定条件的实测证据才可判定符合或不符合。`fillToken` 是一次性显示给管理员的高敏感值，数据库只保存其 SHA-256；`fillUrl` 使用受控私网 `SENTINEL_PUBLIC_BASE_URL`，不要转发到公网或记录到普通日志。

派单通知如已进入异步 IM 网关调用，此时管理员撤销发起人权限，服务端不能撤回可能已发出的外部消息，但会把预建派单标为 `cancelled_revoked`、使其填报 Token 失效、拒绝继续下发检查端任务，并保留取消状态供管理员核查。自动核查在每个系统、每条只读探针下发及 SBOM 响应入库前再次核对会话与资产范围；持久 SBOM 回传在库存提交前、异步匹配返回后和每次匹配写入前也复核原请求人当前权限。若撤权发生在库存已提交之后，已提交事实不能回滚，后续匹配/任务 ACK 必须停下，写 `agent_job_partial_business_commit` 高危审计并由管理员对账，不能宣称跨库存与匹配的事务级恰好一次。

通知或专项的创建者即使资产分配被撤销，在仍具备相应功能权限时也保留本人旧通知、旧专项内容的 GET 读取权；这一创建者读取豁免**不授予写权**。旧专项的重新匹配、自动核查、派单、汇总甄别、报告生成及命中决策均重新核对当前系统／组件分配和具体操作边界：完全撤销资产分配时返回 403；仍有该专项关联系统的合法分配时仅按该分配执行，不能借旧创建者身份操作其他系统或组件。

控制台带请求体的写接口在完整接收请求体后重新确认会话及账号角色、功能权限和资产分配快照；若管理员在慢体请求期间禁用账号或撤权，该在途请求返回 403，不得沿用进入路由时的旧授权。终端只读探针、SBOM 采集及专项自动核查还在下发前重新核对目标终端/专项的最新对象范围。

通知拆解、影响语义匹配、AI 结果甄别和报告初稿生成在模型/文档解析的异步等待后、入库前再次校验发起人的会话、功能权限及相关系统/专项范围；撤权后不得落盘新结果。由控制台手动触发的整改复测在只读探针下发前及响应落盘前复核任务、整系统和共享终端的完整授权；手动 SLA 扫描在每个任务处理前及异步 IM 通知返回后复核授权，撤权后不继续写提醒状态或下发下一条复测。已发出的 IM 或探针不能由服务端撤回，因此撤权前已完成的外部动作应保留审计，而非声称已撤销。

影响命中若同时包含多个组件，组件级账号仅可查看自己获授权组件的过滤视图；整条 `operator_decision` 只有在其全部命中组件均获授权时才能修改。若专项中已有包含其他组件的同系统命中，组件级账号也不可通过重新执行匹配覆盖该整条记录。派单记录没有组件级归属字段，故组件级账号无法查看同系统派单列表，也不能通过管理端证据下载接口读取该系统其他派单附件；独立的 `/api/fill/:token` 责任人填报令牌功能不受此限制。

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

读写均受专项/派单截止时间约束；只有 `fill_status=pending` 可提交、上传或争议。`required_evidence=screenshot` 必须至少有一个图片证据，`file` 必须至少有一个文件，`text` 必须填非空文本，`command_output` 必须有文本或附件。此处的 `verdict` 是责任人自查结论，**不是已授权控制台账号的人工作业终审**。

管理员复核归档证据使用 `GET /api/dispatches/:dispatchId/evidence/:evidenceId`，须通过 gate/管理员 Cookie/同源校验；即使填报链接过期也可读取该派单附件，服务端仍检查文件类型和 SHA-256。该接口绝不开放给仅持填报令牌的用户。

### 汇总甄别、报告及整改

| 方法与路径 | 请求 | 成功响应 |
| --- | --- | --- |
| `GET /api/campaigns/:id/results` | 分页 | `{results:[InspectionResult]}`，包括 `agent_auto`、`owner_manual` 和 `merged` 来源 |
| `POST /api/campaigns/:id/triage` | 无正文 | `{results:[InspectionResult]}`；聚合机检/自查，启用 `triage` 模型时标出 `suspected_fp` / `suspected_fn` 供人工复核 |
| `POST /api/results/:id/finalize` | `{verdict:"hit"|"clear"|"na"|"error"}` | 更新后的 `merged` 行；管理员或获授 `triage:manage` 且拥有完整系统范围的普通账号可终审，`hit` 才能建立整改工单 |
| `GET /api/campaigns/:id/ledger` | 无正文 | 4 Sheet `.xlsx` 附件：概览统计、系统及整改明细、误报漏报复核、终端异常退出审计。第四表始终保留表头，但仅管理员或另获 `exit_audit:read` 的账号可看到审计行；普通账号只包含其获完整授权的终端，跨系统共用终端不进入审计附录。仅有 `reports:read` / `triage:manage` 不授予审计读取权。 |
| `POST /api/campaigns/:id/report` | 无正文 | 201 `InspectionReport`；可用 `reporter` 模型生成 `builtin-inspection-summary` 初稿，归档于同一库 |
| `GET /api/reports`、`GET /api/reports/:id` | 列表分页 | `{reports:[InspectionReport]}` 或单条（包含 Markdown/HTML 正文） |
| `PATCH /api/reports/:id` | `{title?,markdown_content?}`，至少一项 | 更新归档初稿；服务端重新转义并生成 `html_content`，不接受客户端 HTML |

报告、台账不会把 AI 疑似标注当终审。只读复测输出仅作取证；**自动复测不会自动判定整改闭环**，仍须管理员完成最终复核。

排查结果、派单和整改工单目前仅持久化业务系统 ID、没有可验证的组件 ID 归属：组件级账号对这些整系统记录的列表、详情、导出及写入均按系统过滤后再拒绝组件范围，整机汇总甄别、结果终审和 SLA 手动扫描也只处理其完整系统授权范围。总览的整改明细与进度遵守同一边界；完整系统普通账号仍可按细粒度功能权限执行合法流程，但终端退出审批、异常标记核销及整改最终关闭/介入处置只允许管理员角色。

| 方法与路径 | 请求 | 成功响应与权限边界 |
| --- | --- | --- |
| `GET /api/remediation?campaignId=&limit=&offset=` | 可按专项筛选并分页 | `{tasks:[RemediationTask]}` |
| `GET /api/remediation/progress?campaignId=` | 可按专项筛选 | `{total,closed,onTime,overdue,onTimeRate,overdueRate,byDepartment}`，按部门分组统计 |
| `GET /api/remediation/queue?campaignId=` | 可按专项筛选 | `{tasks:[RemediationTask]}`，仅 `disputed`/`escalated` 人工介入队列 |
| `POST /api/remediation/scan` | 无正文 | `{dueSoon,overdue,queued}`，手动触发一次 SLA 扫描；常规扫描每小时自动运行 |
| `GET /api/remediation/:taskId` | 无正文 | `{task,logs}`，查询该工单与催办/复测日志 |
| `POST /api/remediation/:taskId/submit` | `{ownerId,note}` | 更新后的工单；`ownerId` 必须等于工单绑定责任人，提交后进入 `pending_verify` 并尝试在线只读复测 |
| `POST /api/remediation/:taskId/dispute` | `{ownerId,reason}` | 更新后的 `disputed` 工单；责任人须绑定该工单 |
| `POST /api/remediation/:taskId/escalate` | `{reason}` | 管理员或获授 `remediation:escalate`/`remediation:manage` 且拥有完整系统范围的普通账号将争议或复杂工单置 `escalated`，停止机器催办并进入人工队列 |
| `POST /api/remediation/:taskId/retest` | 无正文 | 对 `pending_verify` 工单触发只读复测，返回工单；离线或无批准探针时保留待人工核验状态 |
| `POST /api/remediation/:taskId/finalize` | `{verdict:"verified_closed"|"reopen",reason}` | **仅管理员角色**依据复测证据或其他核验材料关闭/重开工单，写入处理日志；普通账号即使获授 `remediation:finalize`/`remediation:manage` 仍返回 403 |
| `POST /api/remediation/:taskId/resolve` | `{verdict:"open"|"accepted_risk",reason}` | **仅管理员角色**将 `disputed`/`escalated` 工单重新开启或接受风险，写入处理日志；普通账号即使获授 `remediation:resolve`/`remediation:manage` 仍返回 403 |

整改与争议接口由已鉴权控制台路由承载；除上述两项管理员最终审批外，可授权普通账号在完整系统范围内提交、争议、升级与只读复测。`ownerId` 是**绑定关系校验字段**，不是独立的责任人登录认证；不可仅凭任意填写 `ownerId` 将该接口对未认证用户开放。`disputed`/`escalated` 暂停机器催办；`pending_verify` 的探针只从检查项固定白名单中选用。工单的系统、专项与终审结果由数据库关系约束，不接受客户端自行指定。

## Agent 任务隔离证据

若业务系统、专项或关联对象删除造成 `agent_jobs` 外键级联，SQLite 同一事务保留不依赖业务外键的 `agent_job_tombstones` 请求凭证（原请求 JSON、SHA-256、原状态和删除时间）。终端重传同一 `reqId` 时，管理端先以 SHA-256 校验并隔离保存原始结果，写入高优先级审计后才回 `job_ack accepted`；相同摘要重放回 `duplicate`，冲突摘要拒绝。**隔离结果不等于业务扫描完成，也不写入已删除专项。**若隔离写入或审计失败，不回确认，终端 Outbox 保留原始结果。隔离原始结果单次最多 32 MiB；历史隔离证据不因达到累计字节数而永久拒绝新任务，磁盘写满则拒绝确认并要求管理员备份、扩容或受审计归档，不能静默丢弃。

隔离证据仅管理员角色可访问：`GET /api/agent-job-quarantine?agentId=&limit=&offset=` 返回不含原始结果和请求正文的元数据（每页最多 200 条）；`GET /api/agent-job-quarantine/:reqId` 返回元数据并写入查看审计；`GET /api/agent-job-quarantine/:reqId/evidence` 经长度及 SHA-256 复核后作为二进制附件导出原始结果，并写入导出审计。普通账号即使获授全部终端或退出审计细分权限仍返回 403。隔离凭证与已捕获结果受 SQLite 禁止删除和单次捕获触发器保护。IM/WS 实时通知是尽力发送，不替代持久高优先级审计和管理员主动检查隔离队列。

手动触发的终端 SBOM/只读探针任务采用 `manual_request=1` 的持久 `reqId`，终端离线或正在执行时 HTTP 只返回排队/执行中状态，不得宣称已完成。管理端在回 `job_ack accepted` 前将原始结果（探针最多 2 MiB、SBOM 最多 32 MiB）及 SHA-256 持久化于无业务对象外键的 `agent_job_outputs`；每终端**未提交的活跃手动结果**合计最多 128 MiB，超限不确认，交管理员处置；已提交历史不计活跃预算，原证据仍保留并需要容量监控、备份和人工归档。已捕获输出不可 UPDATE/DELETE。`GET /api/agent-jobs` 对非管理员先按原请求人做 SQL 分页前过滤，再按当前终端、系统、专项及细分权限过滤所有业务与手动任务；管理员仍可查看完整审计视图，共管同一终端的普通账号不得互见任务元数据。`GET /api/agents/:agentId/jobs/:reqId` 返回 `{job,output,evidenceDownloadAvailable}` 元数据（`output` 不含原始字节）；`GET /api/agents/:agentId/jobs/:reqId/evidence` 经长度/摘要验证后返回 `application/octet-stream` 附件。仅管理员，或仍具 `agents:manage` 且当前拥有该终端完整系统范围的**原请求人**可读取；读取/导出留不可变审计，撤权后立即拒绝，终端登记删除后仅管理员可查看保留原证据。
