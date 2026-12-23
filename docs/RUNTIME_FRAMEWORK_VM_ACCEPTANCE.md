# 运行中框架版本：隔离 VM 验收（待实机执行）

本文件是**测试步骤，不是验收通过证明**。仅在位于 `I:\哨兵改` 的隔离 Linux／麒麟 VM 快照中执行；勿在客户生产主机运行夹具，勿停止任何真实业务进程。管理端使用隔离端口和隔离 `sentinel.db`，Agent／Guard 采用受保护安装配置。一次只启动一台 VM，并记录供电、宿主可用内存、VM 快照和测试前后数据库完整性。

## 要区分的三种事实

1. **进程关联构件版本**：Agent 从当前 Java 进程的 PID、`-jar`／`-cp`／`CATALINA_HOME` 等只读线索定位 JAR/WAR，读取 `MANIFEST.MF`、`pom.properties`、Tomcat `ServerInfo.properties` 等元数据，输出版本、PID、文件路径和来源；Linux／Windows 同时对进程启动标识前后复核，发现 PID 复用时丢弃结果。这只能证明“当前进程与当前磁盘构件有关联”，标为 `running_artifact`。
2. **磁盘静态版本**：全盘或软件包清单找到文件，但未关联运行进程，标为 `disk_static`。不能写成“正在运行”。
3. **进程内实际加载版本**：若 JAR 在服务启动后被替换，现有无侵入采集无法仅凭磁盘文件证明 JVM 内已加载类版本。当前代码不发出 `running_live_verified`，涉及“运行中版本”合规判定须为 `na`（待核验），但仍展示已查得的候选版本与来源；不得把包管理器查无此包、采集超时或空结果判为合规。客户若要求绝对确认，需另行批准应用自身经过鉴权的运行时版本端点或可信启动构件摘要；不得擅用 Attach/JMX、停服重启或任意 Shell。

| 栈 | 可返回的 PID 关联候选版本来源 | 不能保证的事实 |
| --- | --- | --- |
| Java／Spring Boot／Log4j／Tomcat | 活跃进程启动参数、映射 JAR／WAR、`MANIFEST.MF`、Maven `pom.properties`、Tomcat `ServerInfo.properties` | 同路径 JAR 替换后 JVM 已加载类版本；未映射、嵌入或改名组件的完整覆盖 |
| Python | 活跃解释器关联的虚拟环境 `site-packages`、`dist-info`、项目依赖锁文件 | 该包已被当前 PID 导入；锁文件与实际环境完全一致 |
| Node.js | 活跃进程工作目录下 `node_modules`、`package-lock.json`／`pnpm-lock.yaml`／`yarn.lock` | 包已被当前进程 `require`／`import`；工作目录覆盖全部动态依赖 |
| .NET／IIS | 活跃进程目录或 AppPool 映射的 `*.deps.json` | 程序集已被当前进程实际加载；应用池映射覆盖全部站点 |

以上都只能作为 `running_artifact` 候选。若权限不足、找不到可读路径、命中上限或没有版本元数据，结果应保留 `na`，不得虚构版本或自动 `clear`。Agent 自报 `runtimeFrameworkCoverage=complete`、`running_live_verified` 也不是管理端可独立信任的内存证明。明确“禁止部署／安装存在某受影响构件”的规则，只有 Agent 报出绝对构件路径、来源及版本时可报告**部署证据**命中；该结论仍以 Agent 本身未被攻陷为信任前提，不能宣称“运行中已加载”。

## 无害合成夹具：不停服和文件替换

前提：VM 中已安装 `java`、`javac`、`jar`。`scripts/qa-runtime-framework-vm.sh` 只在 VM 用户目录写合成测试文件。合成包的 Spring Boot／Log4j 元数据仅用于验证**采集和证据分级机制**，并不代表真实 Spring Boot／Log4j 类已加载。

```bash
bash scripts/qa-runtime-framework-vm.sh setup
bash scripts/qa-runtime-framework-vm.sh status
```

在隔离管理端绑定该 VM Agent 后，使用管理员界面分别下发 `service_version`（`spring-boot`／`log4j2`）或 `software_inventory_search`（`spring-boot,log4j-core`）。逐项保存：管理端请求 ID、Agent WS 帧 `reqId`、本机进程 PID、`Version`、`InstallPath`、`EvidenceSource`、`RuntimeStatus`、`ProcessIdentityVerified`、返回 SHA-256、`agent_jobs` 和 `inspection_results` 行。期望能查到合成构件 `spring-boot@2.7.10` 与 `log4j-core@2.17.1`，PID 与 `status` 命令一致，证据等级为 `running_artifact`、自动结论为 `na`；进程仍存活。

然后保持夹具 Java 进程运行，仅原子替换其路径上的 JAR：

```bash
bash scripts/qa-runtime-framework-vm.sh replace
bash scripts/qa-runtime-framework-vm.sh status
```

再次下发相同检查。预期 PID 不变，当前磁盘候选版本可变成 `spring-boot@2.7.20`、`log4j-core@2.17.2`，但**绝不可**因为新磁盘版本安全就声称旧 JVM 的内存类也已升级或自动判 `clear`。若 VM 中无法取得进程元数据、JAR 缺失或查询超时，应明确记录 `na` 和具体失败阶段，不得称通过。测试完只停止合成夹具，不触碰业务进程：

```bash
bash scripts/qa-runtime-framework-vm.sh cleanup
```

## 真实客户框架版本验收

在授权 VM 内使用**真实**的 Spring Boot、Log4j、Tomcat 服务重复上述只读查询；合成夹具不能替代。检查运行 PID 与启动参数、WAR/Fat JAR 中嵌套组件版本、Tomcat `catalina.jar` 元数据，分别列出每个 PID。覆盖：同一 JAR 多进程、运行后文件替换、无包管理器登记、只读权限不足、网络断开后任务重放及管理端重启后结果连续性。记录检查前后服务 PID、端口、健康检查延迟和 Agent CPU/内存峰值，要求**零停服、零配置变更**。只有有独立运行时证明时才可宣称“进程内已加载版本已验证”；当前版本不提供这种保证，此门槛应保持“待验收”。
