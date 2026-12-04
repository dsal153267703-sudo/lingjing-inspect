# SentinelInspect 麒麟 OS V10 全离线部署与验收

本文仅适用于获批的内网安全排查环境。构建机完成依赖解析、交叉编译与校验；交付后的麒麟 OS V10 不运行 npm、Go 或外网下载。管理端使用单库 sentinel.db（解包试运行默认在 data/，安装服务后在 /var/lib/sentinel-inspect/；启用 WAL、外键与审计防篡改触发器），前端静态资源及责任人填报页均随包内置。目标支持 x86_64、aarch64；4.19 内核与 glibc 2.28 兼容性仍须在目标主机上实测。

## 1. 构建输入、产物与来源核验

可信构建机需要 Go >= 1.23、Node.js >= 22.19.0、npm、Bash、Python 3.11+（仅使用标准库）、sha256sum 与 tar。准备官方 Linux x64/arm64 Node 运行时归档和发布校验和，放进 NODE_TARBALL_DIR；核对版本、ELF 架构、SHA-256 与目标 glibc 符号要求，不得靠改文件名伪造兼容性。依赖、缓存、输入归档与产物均留在 I:\哨兵改。构建期可使用受信包源，目标机不可。

    cd /path/to/sentinel-inspect
    node --version
    go version
    (cd apps/agent && go mod vendor)
    bash scripts/build-agent.sh vendor
    export NODE_TARBALL_DIR=/path/to/verified-node-tarballs
    bash scripts/build-kylin-bundle.sh --arch all --node-tarball-dir "$NODE_TARBALL_DIR"

依赖已在本地缓存时，打包命令可追加 --npm-offline。检查端构建脚本支持 vendor（同 -mod=vendor）和 module（同 -mod=mod），默认自动判断；隔离网复现必须用 vendor 且关闭 Go 外部代理。--npm-offline 只作用于构建机，绝非允许目标机执行 npm。

| 构建机路径 | 内容 |
| --- | --- |
| dist/agents/{linux-amd64,linux-arm64,windows-amd64}/ | 每平台 sentinel-agent、sentinel-guard、sentinel-tray、sentinel-ctl 四个二进制与 SHA256SUMS |
| dist/agents/{linux-amd64,linux-arm64,windows-amd64}.zip | 构建机的原始四二进制归档，**不含安装器**；dist/agents/SHA256SUMS 为汇总校验清单 |
| dist/bundles/sentinel-inspect-kylin-{x64,arm64}-offline.tar.gz | 麒麟管理端全离线包；同目录 SHA256SUMS 为外层校验清单 |

包内应有 runtime/node、app/apps/server/dist、app/apps/webui/dist、生产态 app/node_modules、agent-downloads、offline-assets/rules-bundle.zip、deploy/kylin 与 run.sh。打包脚本将原始检查端二进制与对应安装器重新组成 agent-downloads/{platform}.zip；这是下发给终端的安装包，不能直接把 dist/agents 的原始 ZIP 当作安装包。生产依赖只在构建机通过 npm ci --omit=optional 裁剪；核查无原生 .node 插件及不允许的可选图形依赖。外层 SHA-256 必须通过独立可信渠道传递，包内清单不能单独证明来源可信。缺 Node 运行时、校验失败或架构不符的归档不可称为可交付包。

## 2. 麒麟管理端：断网自检、TLS 与安装

在完全断网的目标机核对 uname -m、getconf GNU_LIBC_VERSION、uname -r、systemd 与端口占用；将 dist/bundles/SHA256SUMS 列出的归档一并传入目标机，先校验外层 SHA-256，再按架构解包。ARM 主机将示例中的 x64 改为 arm64。

    sha256sum -c SHA256SUMS
    tar -xzf sentinel-inspect-kylin-x64-offline.tar.gz
    cd sentinel-inspect-kylin-x64-offline
    ./deploy/kylin/install.sh --check --offline
    ./run.sh --check --offline

自检不得访问外网或安装服务，两个命令都须退出 0。首次创建 TLS 证书**之前**，经审批确定终端实际连接的内网 DNS/IP，在正式安装命令指定 --cert-host/--cert-ip（脚本会传入 SENTINEL_TLS_DNS/SENTINEL_TLS_IP），使证书 SAN 包含该地址。管理端在 /var/lib/sentinel-inspect/tls/ 生成自签 TLS **叶子证书**、私钥及叶子 DER SHA-256 certPin；它不是私有 CA。只将 server.crt 交给终端，绝不复制 server.key；证书持久化后若修改地址，须审批后重新签发并更新终端信任和 pin，不能关闭 TLS 验证。已批准的内网证书可按本机密钥管理制度预置成对证书和密钥。

    sudo ./deploy/kylin/install.sh --cert-host manager.internal --cert-ip 10.0.0.5
    sudo systemctl status sentinel-inspect.service
    ss -ltn | grep -E ':(7777|8443)\b'

服务默认 SENTINEL_OFFLINE=1。控制台 HTTPS 使用 7777；独立检查端网关启用时，反向 WSS 和备用异常退出 HTTPS 使用 8443。防火墙只向获批管理员/责任人网段开放 7777，向受控终端网段开放 8443；脚本不应擅自放通公网。启动日志打印随机 gate 入口和 certPin；首次访问入口后创建管理员口令。责任人 /fill/:token 是独立能力链接，不要求管理员 Cookie，但只能访问该令牌绑定的单条系统派单。

备份应包括 data/sentinel.db、master.key、TLS 密钥/证书、模型和 IM 配置及证据目录。在线备份使用 SQLite 一致性备份/快照，不要只复制正在写入的主 DB 而遗漏 WAL。恢复前核对权限、密钥与审计链；agent_audit_events 的 UPDATE/DELETE 会被数据库触发器拒绝。

## 3. 内网模型、IM 与离线规则

在「系统设置 → 模型」配置 vLLM、Ollama 或 MindIE 的**内网** OpenAI 兼容端点，把 extractor、matcher、triage、reporter 四种业务角色绑定到获批模型。模型权重和推理服务不包含在交付包中；没有模型时不得虚构 AI 结论。自签模型服务证书须配置批准的 PEM 信任材料，不得禁用 TLS 校验。服务端 GET 会脱敏密钥和 PEM；当前前端在完整覆盖保存前要求重新输入既有敏感字段，避免意外清空。

在「系统设置 → 通知」分别配置群机器人 @责任人和企业应用 1v1 私信的内网私有化 apiBaseUrl、可选受信 PEM。未配置或暂不可达时，消息进入加密待处理队列，派单流程不回滚；「已排队」不等于「已送达」。规则可由包内 offline-assets/rules-bundle.zip 或管理员的 POST /api/rules/import-bundle 导入。排查通知与 CycloneDX/SPDX SBOM 也从受控内网文件导入。静态组件匹配不得直接写成漏洞已证实。

## 4. 三平台检查端安装

先在「检查终端」预登记，**一次性**领取 token、deviceSecret、certPin。安装 JSON 的 managerUrl 必须是含 /ws/agent 路径的实际 wss:// 内网地址，主机名须在管理端证书 SAN 中。检查端同时验证 X.509 信任链和 certPin；只配置 pin 而未信任自签叶子证书或私有 CA，会被拒绝。证书及指纹须经独立可信渠道核对；安装 JSON 不写普通日志、工单或浏览器持久存储。

Linux／麒麟：从管理端内网下载 agent-downloads 下的 linux-amd64 或 linux-arm64 **最终安装 ZIP**，核对 SHA256SUMS，登记 JSON 置于 root-only 0600 文件。--ca-file 可提供获批的自签管理端叶子证书或私有 CA；如果已在系统信任库中，明确使用 --use-system-ca。

    sudo ./install.sh --check --source ./bin
    sudo ./install.sh --source ./bin --enroll-file /root/sentinel-enrollment.json --ca-file ./manager.crt
    sudo systemctl status sentinel-guard.service
    sudo systemctl status sentinel-agent.service
    sudo /opt/sentinel-agent/sentinel-ctl exit
    sudo /opt/sentinel-agent/sentinel-ctl exit --offline

安装器将四个二进制放入 /opt/sentinel-agent，受限加密配置及独立密钥放入 /var/lib/sentinel-agent。sentinel-guard.service 是唯一自动 supervisor，启动一个 Agent 子进程；sentinel-agent.service 是别名，不得启动第二个独立实例。systemd 设置 Restart=always，已授权退出或真实关机按专用状态码例外。UKUI/GNOME 会话由 /etc/xdg/autostart/sentinel-tray.desktop 拉起托盘；无图形会话由获准的本地操作者通过 sudo 使用 sentinel-ctl，本地 8 位码无回显输入。麒麟 KYSEC 白名单/签名应按组织审批加入，不关闭 KYSEC；--immutable 仅在文件系统支持且回滚流程明确时启用。

Windows：以管理员 PowerShell 核对管理端下发的 agent-downloads/windows-amd64.zip 与 SHA256SUMS，把登记 JSON 限为 Administrators/SYSTEM 可读。在批准的执行策略下运行：

    .\install.ps1 -Check -SourceDirectory .\bin
    .\install.ps1 -SourceDirectory .\bin -EnrollmentFile C:\Secure\sentinel-enrollment.json -CaCertificateFile .\manager.crt
    Get-Service SentinelGuard,SentinelAgent
    sc.exe sdshow SentinelGuard
    sc.exe qfailure SentinelGuard

安装目录为 C:\Program Files\SentinelAgent\，数据目录为 C:\ProgramData\SentinelAgent\。Guard 自动服务启动唯一 Agent 子进程，Agent 的 SCM 条目禁用以防双实例。服务 DACL 经 sc sdset 收紧普通/交互用户 STOP、PAUSE_CONTINUE、DELETE 权限；sc failure 配置失败约 3 秒重启。托盘经 HKLM Run 在交互会话自启。已有可信 CA 时显式以 -UseSystemCa 替代 -CaCertificateFile。托盘只是本地口令输入界面，不直接更改服务配置。

## 5. 授权退出、离线挑战与异常取证

只在获批隔离测试终端演练。记录 agentId、事件 ID、时间、构建 SHA-256 与服务日志；**不要**记录 8 位码、Token 或 deviceSecret 明文。

1. **在线受控退出**：管理员填写原因后一次性取得 8 位数字码（有效 300 秒），终端托盘或 sentinel-ctl exit 输入；检查端仅收到 authId/expiresAt，不收到明文码。连续错 5 次锁定并审计；正确码得到签名 ExitPermit，授权退出不应被标异常失联。
2. **断网应急**：只切断终端到管理端的链路。终端运行 sentinel-ctl exit --offline，把屏幕显示的 agentId 与 6 位挑战码 C 经受控渠道交给管理员；管理端离线算号器填入原因后给出 8 位响应码。端侧核验 300 秒时间窗及相邻窗口、挑战单次使用和连续错 5 次锁定。放行先写 HMAC 链 audit.wal，复联后通过 hello.pendingAudits[] 补报。
3. **强退取证**：未授权的普通停止信号应被拒绝并生成 abnormal_exit_attempt。在测试机确认 Guard 的 Agent 子进程 PID 后，仅对**子进程**执行 kill -9 <agent-pid>；不要杀管理端或整机。Guard 应收集信号/退出码，有网时备用 HTTPS 直报，断网时追加链式 WAL，再按策略拉起。管理端在异常断连或超过 35 秒心跳超时时标 abnormal_offline、写 critical 审计并实时告警。Windows 只在获批测试机做等价演练。

    systemctl show -p MainPID sentinel-guard.service
    ps -o pid,ppid,cmd -C sentinel-agent -C sentinel-guard
    journalctl -u sentinel-guard.service --since '10 minutes ago' --no-pager
    ls -l /var/lib/sentinel-agent/audit.wal*

root/SYSTEM 仍能强制终止本机进程；本设计提供受控退出、独立看门狗、审计补报和恢复，**不是**内核级绝对防强杀承诺。将控制台审计导出与 WAL 序号、时间、事件 ID 和签名链核对归档。

## 6. 最终门禁与限制

构建机运行 Shell 语法检查、三端 CGO_ENABLED=0 静态交叉构建、go test -v ./...、管理端/前端构建、node apps/server/dist/index.js --check --offline、Vitest、Biome 和依赖锁定检查。目标机复核外层/包内 SHA-256、--check --offline、端口/TLS、终端下载安装、在线/离线退出和强退审计。普通 Linux 或 Windows 虚拟机上的构建/冒烟不能代替麒麟 V10 UKUI、KYSEC、4.19 内核与 arm64 真机验收。
