# SentinelInspect 管理端接口契约（Step 3）

管理端默认监听 `https://0.0.0.0:7777`，`--gateway-port 8443` 可将检查端 WSS 及备用 HTTP 审计接口放到独立 TLS 端口。默认 `SENTINEL_OFFLINE=1`；不开外网服务，不依赖 Docker。`--check --offline` 只校验 SQLite、密钥与 TLS，不监听端口。`--no-tls` 仅供受控本机开发，不可用于正式检查端（Go 端要求 `wss:` 与 `certPin`）。

## 身份与入口

控制台启用 gate 时，启动日志打印 `/<gate-token>`；首次访问设置 `sentinel-gate` HMAC Cookie。管理员 `POST /api/auth/setup`（仅首次；关闭 gate 时限回环来源）创建 scrypt 口令，`POST /api/auth/login` 设置 `sentinel-auth` HMAC 无状态 Cookie；`POST /api/auth/logout` 轮换签名密钥。`GET /api/auth/session` 查询登录状态。所有 `/api/agents` 管理接口均要求有效管理员 Cookie；非同源 `Origin` 被拒绝。控制台 WS `/ws/console` 同时要求 gate 与管理员 Cookie。

`/ws/agent`、`/api/agents/v1/*`、`/fill/:token`、`/api/fill/:token` **不使用** gate/管理员 Cookie；前两者必须有检查端 `Authorization: Bearer <token>`。`/fill` 业务端点留待 Step 4/5 实现，当前返回 404，不接受未实现的填报。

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

`GET/PUT /api/settings/im` 仅管理员可调用；配置保存在 `data/im-config.json`（0600），支持飞书/钉钉/企业微信群机器人定向 `@` 与应用 1v1、内网 `apiBaseUrl` 和自签 CA。发送失败或未配置网关时写 `data/im-pending.jsonl`（0600）待处理，不回滚已落盘的审计。
