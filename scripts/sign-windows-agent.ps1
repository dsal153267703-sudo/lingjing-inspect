#Requires -Version 5.1
<#
Applies standard Microsoft Authenticode SHA-256 digital signatures to the four
Windows LingJing Inspect (灵镜探针) binaries, updates SHA256SUMS, and repacks windows-amd64.zip.

Production usage (organization EV/OV Code Signing certificate):
  .\sign-windows-agent.ps1 -PfxPath C:\certs\org-codesign.pfx -TimestampUrl http://timestamp.digicert.com

Intranet enterprise PKI / lab testing usage (creates an internal Code Signing certificate
and exports its public .cer for GPO/MDM or install.ps1 -CodeSigningCertFile):
  .\sign-windows-agent.ps1 -CreateInternalCert -ExportCertPath .\dist\agents\windows-amd64\sentinel-codesign.cer
#>
[CmdletBinding()]
param(
    [string] $BinaryDir = '',
    [string] $PfxPath,
    [SecureString] $PfxPassword,
    [string] $CertThumbprint,
    [switch] $CreateInternalCert,
    [string] $InternalSubject = 'CN=LingJing Inspect Security Operations, O=LingJing Inspect, OU=Endpoint Compliance',
    [string] $ExportCertPath,
    [string] $TimestampUrl,
    [switch] $RepackZip
)

$ErrorActionPreference = 'Stop'
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$repoRoot = Split-Path -Parent $scriptDir
if (-not $BinaryDir) { $BinaryDir = Join-Path $repoRoot 'dist\agents\windows-amd64' }
$targetDir = (Resolve-Path -LiteralPath $BinaryDir -ErrorAction Stop).Path
$names = @('sentinel-agent.exe', 'sentinel-guard.exe', 'sentinel-tray.exe', 'sentinel-ctl.exe')

$cert = $null
if ($PfxPath) {
    if (-not $PfxPassword) {
        $PfxPassword = Read-Host 'Enter PFX password' -AsSecureString
    }
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
        $PfxPath,
        $PfxPassword,
        [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
    )
} elseif ($CertThumbprint) {
    $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Thumbprint -eq $CertThumbprint.Replace(' ', '').ToUpperInvariant() } |
        Select-Object -First 1
    if (-not $cert) { throw "Code signing certificate not found: $CertThumbprint" }
} elseif ($CreateInternalCert) {
    $existing = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -eq $InternalSubject -and $_.NotAfter -gt (Get-Date).AddDays(30) } |
        Sort-Object NotAfter -Descending |
        Select-Object -First 1
    if ($existing) {
        $cert = $existing
        Write-Output "Reusing internal Code Signing certificate: $($cert.Thumbprint)"
    } else {
        $cert = New-SelfSignedCertificate `
            -Type CodeSigningCert `
            -Subject $InternalSubject `
            -FriendlyName 'LingJing Inspect Internal Code Signing' `
            -KeyAlgorithm RSA `
            -KeyLength 3072 `
            -HashAlgorithm SHA256 `
            -CertStoreLocation 'Cert:\CurrentUser\My' `
            -NotAfter (Get-Date).AddYears(3)
        Write-Output "Created internal Code Signing certificate: $($cert.Thumbprint)"
    }
} else {
    throw 'Specify -PfxPath, -CertThumbprint, or -CreateInternalCert'
}

if ($ExportCertPath) {
    $exportDir = Split-Path -Parent ([System.IO.Path]::GetFullPath($ExportCertPath))
    if ($exportDir) { New-Item -ItemType Directory -Path $exportDir -Force | Out-Null }
    Export-Certificate -Cert $cert -FilePath $ExportCertPath -Type CERT | Out-Null
    Write-Output "Exported public code-signing certificate: $ExportCertPath"
}

$lines = New-Object System.Collections.Generic.List[string]
foreach ($name in $names) {
    $exe = Join-Path $targetDir $name
    if (-not (Test-Path -LiteralPath $exe)) { throw "Binary not found: $exe" }
    $signArgs = @{
        FilePath      = $exe
        Certificate   = $cert
        HashAlgorithm = 'SHA256'
    }
    if ($TimestampUrl) { $signArgs['TimestampServer'] = $TimestampUrl }
    $result = Set-AuthenticodeSignature @signArgs
    if (-not $result.SignerCertificate -or $result.SignerCertificate.Thumbprint -ne $cert.Thumbprint) {
        throw "Authenticode signature was not embedded for ${name}: $($result.Status) ($($result.StatusMessage))"
    }
    if ($result.Status -eq 'HashMismatch' -or $result.Status -eq 'NotSigned') {
        throw "Authenticode signing failed for ${name}: $($result.Status) ($($result.StatusMessage))"
    }
    if ($result.Status -eq 'UnknownError' -and -not ($CreateInternalCert -and $result.StatusMessage -match 'root certificate|not trusted|trust provider')) {
        throw "Authenticode signing failed for ${name}: $($result.Status) ($($result.StatusMessage))"
    }
    $hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
    $lines.Add("$hash *$name")
    Write-Output ("Signed {0,-20} Status={1} Thumbprint={2}" -f $name, $result.Status, $cert.Thumbprint)
}

[System.IO.File]::WriteAllText((Join-Path $targetDir 'SHA256SUMS'), (($lines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))

if ($RepackZip) {
    $outRoot = Split-Path -Parent $targetDir
    $zipPath = Join-Path $outRoot 'windows-amd64.zip'
    $nodeExe = (Get-Command node.exe -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source)
    if (-not $nodeExe) {
        $fallbackNode = Join-Path (Split-Path -Parent $repoRoot) '_preflight\node-v24.23.0-win-x64\node.exe'
        if (Test-Path $fallbackNode) { $nodeExe = $fallbackNode }
    }
    if (-not $nodeExe) { throw 'node.exe required to repack windows-amd64.zip' }
    $packScript = @'
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { deflateRawSync } from "node:zlib";
const [, , stageDir, destination] = process.argv;
function walk(dir, out = []) {
  for (const name of readdirSync(dir).sort()) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) walk(full, out);
    else if (st.isFile()) out.push(full);
  }
  return out;
}
const initialFiles = walk(stageDir);
writeFileSync(
  join(stageDir, "SHA256SUMS"),
  initialFiles.map((full) => `${createHash("sha256").update(readFileSync(full)).digest("hex")}  ${relative(stageDir, full).replace(/\\/g, "/")}\n`).join(""),
  "utf8"
);
const allFiles = walk(stageDir);
const local = []; const central = []; let offset = 0;
const crcTable = Array.from({ length: 256 }, (_, value) => { let crc = value; for (let bit = 0; bit < 8; bit++) crc = crc & 1 ? 0xedb88320 ^ (crc >>> 1) : crc >>> 1; return crc >>> 0; });
const crc32 = (bytes) => { let crc = 0xffffffff; for (const byte of bytes) crc = crcTable[(crc ^ byte) & 0xff] ^ (crc >>> 8); return (crc ^ 0xffffffff) >>> 0; };
for (const full of allFiles) {
  const name = relative(stageDir, full).replace(/\\/g, "/");
  const filename = Buffer.from(name, "utf8"); const bytes = readFileSync(full);
  const compressed = deflateRawSync(bytes, { level: 6 }); const checksum = crc32(bytes);
  const header = Buffer.alloc(30 + filename.length);
  header.writeUInt32LE(0x04034b50, 0); header.writeUInt16LE(20, 4); header.writeUInt16LE(0x0800, 6); header.writeUInt16LE(8, 8); header.writeUInt16LE(0x21, 12);
  header.writeUInt32LE(checksum, 14); header.writeUInt32LE(compressed.length, 18); header.writeUInt32LE(bytes.length, 22); header.writeUInt16LE(filename.length, 26);
  filename.copy(header, 30); local.push(header, compressed);
  const record = Buffer.alloc(46 + filename.length);
  record.writeUInt32LE(0x02014b50, 0); record.writeUInt16LE(0x0314, 4); record.writeUInt16LE(20, 6); record.writeUInt16LE(0x0800, 8); record.writeUInt16LE(8, 10); record.writeUInt16LE(0x21, 14);
  record.writeUInt32LE(checksum, 16); record.writeUInt32LE(compressed.length, 20); record.writeUInt32LE(bytes.length, 24); record.writeUInt16LE(filename.length, 28);
  record.writeUInt32LE((0o100644 << 16) >>> 0, 38); record.writeUInt32LE(offset, 42);
  filename.copy(record, 46); central.push(record); offset += header.length + compressed.length;
}
const centralBytes = Buffer.concat(central); const end = Buffer.alloc(22);
end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(allFiles.length, 8); end.writeUInt16LE(allFiles.length, 10);
end.writeUInt32LE(centralBytes.length, 12); end.writeUInt32LE(offset, 16);
writeFileSync(`${destination}.tmp`, Buffer.concat([...local, centralBytes, end]));
renameSync(`${destination}.tmp`, destination);
'@
    $stageDir = Join-Path $env:TEMP 'sentinel-repack-win-stage'
    if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force }
    $stageBin = Join-Path $stageDir 'bin'
    New-Item -ItemType Directory -Path $stageBin -Force | Out-Null
    foreach ($name in $names) {
        Copy-Item -LiteralPath (Join-Path $targetDir $name) -Destination (Join-Path $stageBin $name) -Force
    }
    Copy-Item -LiteralPath (Join-Path $targetDir 'SHA256SUMS') -Destination (Join-Path $stageBin 'SHA256SUMS') -Force
    Copy-Item -LiteralPath (Join-Path $repoRoot 'deploy\agent\windows\install.ps1') -Destination (Join-Path $stageDir 'install.ps1') -Force
    $cerPath = if ($ExportCertPath -and (Test-Path -LiteralPath $ExportCertPath)) { $ExportCertPath } else { Join-Path $targetDir 'sentinel-codesign.cer' }
    if (Test-Path -LiteralPath $cerPath) {
        Copy-Item -LiteralPath $cerPath -Destination (Join-Path $stageDir 'sentinel-codesign.cer') -Force
    }
    $winEnrollExample = @'
{
  "managerUrl": "wss://管理端内网IP或域名:7777/ws/agent",
  "agentId": "win-host-01",
  "token": "请替换为在管理端「预登记终端」生成的一次性接入令牌",
  "certPin": "请替换为管理端TLS证书64位小写SHA-256指纹",
  "deviceSecret": "请替换为在管理端「预登记终端」生成的Base64设备密钥",
  "bootId": "boot-win-host-01",
  "version": "1.0.0",
  "guardIpc": "\\\\.\\pipe\\SentinelAgent-guard",
  "controlIpc": "\\\\.\\pipe\\SentinelAgent-control",
  "auditPath": "C:\\ProgramData\\SentinelAgent\\audit.wal"
}
'@
    $winReadme = @'
灵镜智查（LingJing Inspect）Windows 灵镜探针离线安装说明
============================================================

一、目录结构说明
- install.ps1                Windows 自动化安装脚本（注册 SentinelGuard 系统服务与桌面托盘）
- bin\                       4 个已签名客户端可执行程序 + SHA256SUMS 校验清单
- sentinel-codesign.cer      内网代码签名公钥证书
- enroll.example.json        接入参数模板（仅作格式参考，请勿直接使用）

二、为什么安装包里没有 config.json？
出于安全设计，客户端不在磁盘保存明文 config.json！
请先在管理平台「灵镜探针 -> 预登记终端」中登记当前主机，点击「下载 enroll.json」保存到本目录，
再运行 install.ps1。安装脚本会通过安全 stdin 将其加密写入：
  C:\ProgramData\SentinelAgent\agent.enc.json  与  C:\ProgramData\SentinelAgent\config.key
安装完成后即可删除临时明文 enroll.json。

三、安装步骤（请以“管理员身份”打开 PowerShell 执行；无需手动新建安装目录）
说明：install.ps1 会自动创建 C:\Program Files\SentinelAgent 与 C:\ProgramData\SentinelAgent 并配置最小权限。
1. 将从管理平台下载的 enroll.json、独立 guard.secret 与管理端证书 server.crt 放到本解压目录；
2. 收紧 enroll.json 与 guard.secret 权限（仅允许 SYSTEM 和 Administrators 读取）：
   icacls .\enroll.json /inheritance:r /grant:r "SYSTEM:F" "Administrators:F"
   icacls .\guard.secret /inheritance:r /grant:r "SYSTEM:F" "Administrators:F"
3. 执行安装脚本（如管理端证书已受企业 CA 信任，可将 -CaCertificateFile .\server.crt 替换为 -UseSystemCa）：
   .\install.ps1 -EnrollmentFile .\enroll.json -GuardSecretFile .\guard.secret -CaCertificateFile .\server.crt -CodeSigningCertFile .\sentinel-codesign.cer -RequireValidSignature
4. 安装成功后立即删除临时明文文件：
   Remove-Item .\enroll.json, .\guard.secret -Force
5. 回到管理平台「灵镜探针」刷新列表，确认该主机状态变为绿色「在线受控」。
'@
    [System.IO.File]::WriteAllText((Join-Path $stageDir 'enroll.example.json'), $winEnrollExample, (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText((Join-Path $stageDir 'README-安装说明.txt'), $winReadme, (New-Object System.Text.UTF8Encoding($false)))
    $tmpPack = Join-Path $env:TEMP 'sentinel-repack-win.mjs'
    [System.IO.File]::WriteAllText($tmpPack, $packScript, (New-Object System.Text.UTF8Encoding($false)))
    & $nodeExe $tmpPack $stageDir $zipPath
    if ($LASTEXITCODE -ne 0) { throw 'Failed to repack windows-amd64.zip' }
    $topSums = Join-Path $outRoot 'SHA256SUMS'
    $allZipLines = New-Object System.Collections.Generic.List[string]
    foreach ($z in @('windows-amd64.zip', 'linux-amd64.zip', 'linux-arm64.zip')) {
        $zp = Join-Path $outRoot $z
        if (Test-Path -LiteralPath $zp) {
            $zh = (Get-FileHash -LiteralPath $zp -Algorithm SHA256).Hash.ToLowerInvariant()
            $allZipLines.Add("$zh *$z")
        }
    }
    [System.IO.File]::WriteAllText($topSums, (($allZipLines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
    Write-Output "Repacked signed archive: $zipPath"
}
