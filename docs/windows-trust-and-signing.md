# Windows 客户端可信发布与误报治理指南

为确保 Windows Defender、SmartScreen 及企业终端安全软件准确识别 SentinelInspect 客户端为正规、只读的合规检查程序（而非未知可疑程序），请严格遵循以下微软官方推荐的规范化发布与签名流程。

## 1. 二进制规范化治理（已内置于构建管线）

所有 4 个 Windows 可执行文件（`sentinel-agent.exe`、`sentinel-guard.exe`、`sentinel-tray.exe`、`sentinel-ctl.exe`）均已嵌入标准 PE 资源：

- **`VS_VERSIONINFO` 发布者与版本元数据**：包含完整的 `CompanyName`、`ProductName`、`FileDescription`、`FileVersion`、`OriginalFilename`、`LegalCopyright`。
- **Windows 应用清单（`RT_MANIFEST`）**：声明 `requestedExecutionLevel="asInvoker"`、Windows 10/11 兼容性 GUID、`PerMonitorV2` DPI 感知，以及 `sentinel-tray.exe` 的 `Microsoft.Windows.Common-Controls v6` 视觉样式。
- **独立应用图标（`RT_ICON`）** 与 **GUI 子系统**：`sentinel-tray.exe` 使用 `-H=windowsgui` 构建，消除开机自启黑框闪烁与控制台窗口启发式告警。
- **去除高敏感启发式行为**：
  - `process_cmdlines` 只读核查不再由 `LocalSystem` 服务拉起 `powershell.exe`，改为直接调用只读 Win32 `CreateToolhelp32Snapshot` + `QueryFullProcessImageName` API。
  - 二进制内移除第三方杀软进程名硬编码字典，仅保留标准操作系统管理工具标识。
- **服务描述与标准安装登记**：`install.ps1` 写入标准 Windows 服务描述及 `Uninstall` 注册表发布者信息（`Publisher`、`DisplayName`、`DisplayVersion`、`InstallLocation`）。

## 2. Authenticode 数字签名与企业信任链

### 生产环境（公网/混合网络推荐）
使用企业 OV/EV 代码签名证书（含时间戳服务器）签名全部 4 个 `.exe` 并重新打包：

```powershell
.\scripts\sign-windows-agent.ps1 `
  -PfxPath C:\Certs\enterprise-codesign.pfx `
  -TimestampUrl http://timestamp.digicert.com `
  -RepackZip
```

### 纯内网企业 PKI 环境
1. 使用企业内部 CA 签发代码签名证书（或使用脚本生成内部代码签名证书并导出 `.cer`）：
   ```powershell
   .\scripts\sign-windows-agent.ps1 `
     -CreateInternalCert `
     -ExportCertPath .\dist\agents\windows-amd64\sentinel-codesign.cer `
     -RepackZip
   ```
2. 通过域控 GPO（`计算机配置 -> 策略 -> Windows 设置 -> 安全设置 -> 公钥策略`）将企业根证书分发至终端的 **受信任的根证书颁发机构** 与 **受信任的发布者**；或在单机安装时传入 `-CodeSigningCertFile` 并启用 `-RequireValidSignature` 强校验：
   ```powershell
   .\install.ps1 `
     -SourceDirectory .\bin `
     -EnrollmentFile C:\Temp\enrollment.json `
     -CaCertificateFile C:\Temp\manager-ca.cer `
     -CodeSigningCertFile .\bin\sentinel-codesign.cer `
     -RequireValidSignature
   ```

## 3. 向微软安全智能中心提交正规软件误报复核（WDSI）

若在未部署企业内部信任链的公网 Windows 终端上，新版本发布初期仍触发 Windows Defender 云端启发式拦截，请勿尝试关闭防护，而是按微软官方流程提交已签名安装包复核：

1. 访问 [Microsoft Security Intelligence File Submission](https://www.microsoft.com/en-us/wdsi/filesubmission)。
2. 选择 **Software developer**，上传经 Authenticode 签名的 `windows-amd64.zip`。
3. 在说明中填写产品名称（`SentinelInspect Endpoint Compliance Agent`）、用途（企业内部只读软件组件清单采集与合规基线核查客户端）及 SHA-256 校验值（见 `SHA256SUMS`）。
4. 微软分析人员通常会在 24–48 小时内完成云端信誉白名单更新。
