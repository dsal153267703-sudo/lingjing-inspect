# 灵镜智查（LingJing Inspect）麒麟 OS V10 全离线部署与验收

本文仅适用于获批的内网安全排查环境。构建机完成依赖解析、交叉编译与校验；交付后的麒麟 OS V10 不运行 npm、Go 或外网下载。管理端使用单库 sentinel.db（解包试运行默认在 data/，安装服务后在 /var/lib/sentinel-inspect/；启用 WAL、外键与审计防篡改触发器），前端静态资源及责任人填报页均随包内置。目标支持 x86_64、aarch64；4.19 内核与 glibc 2.28 兼容性仍须在目标主机上实测。

## 1. 构建输入、产物与来源核验

可信构建机需要 Go >= 1.23、Node.js >= 22.19.0、npm、Bash、Python 3.11+（仅使用标准库）、sha256sum 与 tar。准备官方 Linux x64/arm64 Node 运行时归档和发布校验和，放进 NODE_TARBALL_DIR；核对版本、ELF 架构、SHA-256 与目标 glibc 符号要求，不得靠改文件名伪造兼容性。依赖、缓存、输入归档与产物建议统一存放在独立构建工作目录中。构建期可使用受信包源，目标机不可。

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

先在「检查终端」预登记，**一次性**领取 Agent 的 token、deviceSecret、certPin；仅管理员另行领取独立 Guard 密钥，或对普通用户预登记的离线终端调用管理员专属初次置入接口。两份密钥必须分别交付：Agent 的 enroll.json **不含** Guard 密钥，Guard 密钥单独保存为 root/SYSTEM 专属 `guard.secret`，不得写入 Agent 配置、日志、工单或浏览器持久存储。安装器还从管理员原始受保护登记文件生成 root/SYSTEM-only `guard-manifest.json`，固定 Guard 的 Agent ID、内网管理端 WSS 地址、certPin、IPC 与审计路径；旧端升级缺清单时必须提供原始可信登记文件，绝不能从 Agent 可写配置自举。安装 JSON 的 managerUrl 必须是含 /ws/agent 路径的实际 wss:// 内网地址，主机名须在管理端证书 SAN 中。检查端同时验证 X.509 信任链和 certPin；只配置 pin 而未信任自签叶子证书或私有 CA，会被拒绝。证书及指纹须经独立可信渠道核对。

Linux／麒麟：从管理端内网下载 agent-downloads 下的 linux-amd64 或 linux-arm64 **最终安装 ZIP**，核对 SHA256SUMS，登记 JSON 置于 root-only 0600 文件。--ca-file 可提供获批的自签管理端叶子证书或私有 CA；如果已在系统信任库中，明确使用 --use-system-ca。

    sudo ./install.sh --check --source ./bin
    sudo ./install.sh --source ./bin --enroll-file /root/sentinel-enrollment.json --guard-secret-file /root/guard.secret --ca-file ./manager.crt
    sudo systemctl status sentinel-guard.service
    sudo systemctl status sentinel-agent.service
    sudo /opt/sentinel-agent/sentinel-ctl exit
    sudo /opt/sentinel-agent/sentinel-ctl exit --offline

安装器将四个二进制放入 /opt/sentinel-agent；Guard 以 root 运行并独占 root:0600 的独立密钥与 `guard.wal`，Agent 以专用不可登录 UID/GID 运行，仅能读自身配置/Agent WAL、通过受控 IPC 与 Guard 交互。sentinel-guard.service 是唯一自动 supervisor，启动一个 Agent 子进程；sentinel-agent.service 是别名，不得启动第二个独立实例。systemd 设置 Restart=always，已授权退出或真实关机按专用状态码例外。UKUI/GNOME 会话由 /etc/xdg/autostart/sentinel-tray.desktop 拉起托盘；无图形会话由获准的本地操作者通过 sudo 使用 sentinel-ctl，本地 8 位码无回显输入。麒麟 KYSEC 白名单/签名应按组织审批加入，不关闭 KYSEC；--immutable 仅在文件系统支持且回滚流程明确时启用。

Guard v2 安全升级顺序：在隔离副本先验证独立 Guard 密钥/WAL、Linux UID 或 Windows Restricted Code ACL 拒读、在线/离线受控退出、独立 10 秒心跳与 35 秒失联告警、强杀直报和重启数据连续性，再安排同机 Agent/Guard 与管理端的受控切换。**未通过 Windows/Linux/麒麟各自实机门禁前不得部署到真实 7777**。旧 Guard 的共享 `deviceSecret` 报告只保留为不可信信息审计，不能授权关机宽限或冒充 Guard 高危告警；过渡期异常离线须人工复核，不能清 WAL 或关闭告警。Linux 启动标识来自内核 boot_id；Windows 使用 BootIdentifier，读取失败不得退回安装时固定值。Guard v2 独立密钥也不能防御拥有主机 root/管理员权限的完全攻陷，但受限 Agent 进程不应再能伪造 Guard 身份。

若麒麟主机启用 KYSEC 执行控制，升级包须先由 root 接管解压目录和文件、移除组/其他用户写权限，核对包哈希，再**仅认证安装脚本文件**。脚本的 `--check` 四项校验通过后，使用 `--defer-start` 复制二进制与单元但保持服务停止且禁用；通过「安全中心 → 应用防护 → 应用程序执行控制 → 高级配置」对 `/opt/sentinel-agent/` 下四个**已安装二进制逐文件认证**，核对 `/opt/sentinel-agent/SHA256SUMS`，然后运行 `--start-installed`。第二阶段会重新校验已安装文件的哈希和 KYSEC 标记，不会重拷贝二进制。旧实例升级前必须先用有效 8 位码完成受控退出；不要全局关闭 KYSEC，也不要认证整个目录或通用 shell。

**KYSEC 应用联网控制与执行认证相互独立。**即使执行标签为 `verified`，安全审计仍可能记录 `KYSEC_NETCTL denied`，表现为 TCP 已连接但 Agent 无法完成 WSS 握手。安全管理员应先运行 `getstatus`，确认 `net control` 状态；再从「安全中心 → 防火墙与网络保护 → 应用联网策略」及审计日志核查精确路径。启用联网控制时，安装器默认拒绝启动；安全管理员核验四个文件哈希和执行标签后，显式加 `--approve-kysec-network`，才会**仅对已安装的 `sentinel-agent` 与 `sentinel-guard` 两个精确文件**调用本机 `/usr/sbin/kysec_netctl --set -a <路径> -s allow`。不会关闭全局 KYSEC、联网控制或防火墙；工具不可用、状态无法读取或单文件授权失败均停止安装。该 CLI 成功**不等于** Agent 已联通：须在管理端核验 WSS 握手、10 秒心跳、只读探针与数据入库，并在重启后复查。文件升级后哈希改变，应重新执行本机审批；回滚由本机安全管理员依据原策略逐文件处理，不应清空全局规则。

    sudo ./install.sh --source ./bin --enroll-file /root/sentinel-enrollment.json --guard-secret-file /root/guard.secret --ca-file ./manager.crt --defer-start
    # 本机安全管理员逐文件批准四个已安装二进制，并确认本机 KYSEC 联网控制策略后：
    getstatus
    sudo ./install.sh --start-installed --enroll-file /root/sentinel-enrollment.json --approve-kysec-network
    sudo systemctl is-active sentinel-guard.service

Windows：以管理员 PowerShell 核对管理端下发的 agent-downloads/windows-amd64.zip 与 SHA256SUMS。先由管理员预置 `%ProgramData%\SentinelGuard\` 私有目录（owner 为 SYSTEM/Administrators、受保护 DACL 且仅这两主体有权限），再把原始登记 JSON 与独立 Guard 密钥作为同目录下的私有普通文件导入；安装器拒绝用户 Downloads、Agent 可写状态目录及其它父目录作为可信输入。在批准的执行策略下运行：

    .\install.ps1 -Check -SourceDirectory .\bin
    .\install.ps1 -SourceDirectory .\bin -EnrollmentFile C:\ProgramData\SentinelGuard\sentinel-enrollment.json -GuardSecretFile C:\ProgramData\SentinelGuard\guard.secret -CaCertificateFile .\manager.crt
    Get-Service SentinelGuard,SentinelAgent
    sc.exe sdshow SentinelGuard
    sc.exe qfailure SentinelGuard

安装目录为 C:\Program Files\SentinelAgent\。Guard 以 LocalSystem 运行，独立 Guard 密钥/WAL 位于仅 SYSTEM/Administrators 可读写的数据目录；Agent 子进程使用去特权 Restricted Code Token，配置目录只读、Agent WAL 单独可写，不能以共享父目录写权限替代分离。Guard 自动服务启动唯一 Agent 子进程，Agent 的 SCM 条目禁用以防双实例。服务 DACL 经 sc sdset 收紧普通/交互用户 STOP、PAUSE_CONTINUE、DELETE 权限；sc failure 配置失败约 3 秒重启。托盘经 HKLM Run 在交互会话自启。已有可信 CA 时显式以 -UseSystemCa 替代 -CaCertificateFile。托盘只是本地口令输入界面，不直接更改服务配置。

## 5. 授权退出、离线挑战与异常取证

只在获批隔离测试终端演练。记录 agentId、事件 ID、时间、构建 SHA-256 与服务日志；**不要**记录 8 位码、Token 或 deviceSecret 明文。

1. **在线受控退出**：管理员填写原因后一次性取得 8 位数字码（有效 300 秒），终端托盘或 sentinel-ctl exit 输入；检查端仅收到 authId/expiresAt，不收到明文码。连续错 5 次锁定并审计；正确码得到以独立 Guard 密钥签名的 ExitPermit，但管理端发出 Permit **不等于已授权退出**。Guard 必须验证 Permit、先将确认写入并 fsync 独立 Guard WAL、上报或待补报，管理端仅在收到与发行审计/启动周期匹配的 Guard v2 `exit_authorized` 后才改状态。
2. **断网应急**：只切断终端到管理端的链路。终端运行 sentinel-ctl exit --offline，把屏幕显示的 agentId 与 6 位挑战码 C 经受控渠道交给管理员；管理端使用独立 Guard 密钥离线算号并写预审计后给出 8 位响应码。Guard 独占校验 300 秒时间窗及相邻窗口、挑战单次使用和连续错 5 次锁定；Agent 只代理 IPC。放行前先写独立 HMAC 链 `guard.wal`，复联后通过 Guard-only HTTP 批次补报；Agent 自身 `hello.pendingAudits[]` 不得代替 Guard 确认。
3. **强退取证**：未授权的普通停止信号应被拒绝并生成 abnormal_exit_attempt。在测试机确认 Guard 的 Agent 子进程 PID 后，仅对**子进程**执行 kill -9 <agent-pid>；不要杀管理端或整机。Guard 应收集信号/退出码，有网时备用 HTTPS 直报，断网时追加链式 WAL，再按策略拉起。管理端在异常断连或超过 35 秒心跳超时时标 abnormal_offline、写 critical 审计并实时告警。Windows 只在获批测试机做等价演练。

    systemctl show -p MainPID sentinel-guard.service
    ps -o pid,ppid,cmd -C sentinel-agent -C sentinel-guard
    journalctl -u sentinel-guard.service --since '10 minutes ago' --no-pager
    ls -l /var/lib/sentinel-agent/audit.wal*

root/SYSTEM 仍能强制终止本机进程；本设计提供受控退出、独立看门狗、审计补报和恢复，**不是**内核级绝对防强杀承诺。将控制台审计导出与 WAL 序号、时间、事件 ID 和签名链核对归档。

## 6. 最终门禁与限制

构建机运行 Shell 语法检查、三端 CGO_ENABLED=0 静态交叉构建、go test -v ./...、管理端/前端构建、node apps/server/dist/index.js --check --offline、Vitest、Biome 和依赖锁定检查。目标机复核外层/包内 SHA-256、--check --offline、端口/TLS、终端下载安装、在线/离线退出和强退审计。普通 Linux 或 Windows 虚拟机上的构建/冒烟不能代替麒麟 V10 UKUI、KYSEC、4.19 内核与 arm64 真机验收。
