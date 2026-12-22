#Requires -Version 5.1
<#
Native Windows PowerShell build for all three LingJing Inspect (灵镜智查) endpoint archives
(windows-amd64, linux-amd64, linux-arm64), with embedded Windows PE VERSIONINFO,
Win10/11 application manifest, icon, and GUI subsystem for sentinel-tray.exe.
#>
[CmdletBinding()]
param(
    [string] $CacheDir = '',
    [string] $OutputDir = '',
    [switch] $SkipResourceCompile
)

$ErrorActionPreference = 'Stop'
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$root = Split-Path -Parent $scriptDir
$module = Join-Path $root 'apps\agent'
if (-not $CacheDir) { $CacheDir = Join-Path (Split-Path -Parent $root) '_preflight\step6-build-cache' }
if (-not $OutputDir) { $OutputDir = Join-Path $root 'dist\agents' }
$cache = [System.IO.Path]::GetFullPath($CacheDir)
$out = [System.IO.Path]::GetFullPath($OutputDir)

New-Item -ItemType Directory -Path (Join-Path $cache 'go\pkg\mod'), (Join-Path $cache 'go-build'), (Join-Path $cache 'tmp'), $out -Force | Out-Null

$env:GOPATH = Join-Path $cache 'go'
$env:GOMODCACHE = Join-Path $cache 'go\pkg\mod'
$env:GOCACHE = Join-Path $cache 'go-build'
$env:TMPDIR = Join-Path $cache 'tmp'
$env:TEMP = Join-Path $cache 'tmp'
$env:TMP = Join-Path $cache 'tmp'
$env:GOTOOLCHAIN = 'local'
$env:CGO_ENABLED = '0'
$env:GOPROXY = 'off'
$env:GOSUMDB = 'off'

$goExe = (Get-Command go.exe -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source)
if (-not $goExe -and (Test-Path 'C:\Program Files\Go\bin\go.exe')) { $goExe = 'C:\Program Files\Go\bin\go.exe' }
if (-not $goExe) { throw 'go.exe not found' }

$nodeExe = (Get-Command node.exe -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source)
if (-not $nodeExe) {
    $fallbackNode = Join-Path (Split-Path -Parent $root) '_preflight\node-v24.23.0-win-x64\node.exe'
    if (Test-Path $fallbackNode) { $nodeExe = $fallbackNode }
}
if (-not $nodeExe) { throw 'node.exe not found' }

if (-not $SkipResourceCompile) {
    Write-Output 'Compiling Windows PE VERSIONINFO, manifest, and icon resources (.syso)...'
    & $nodeExe (Join-Path $scriptDir 'generate-windows-resources.mjs')
    if ($LASTEXITCODE -ne 0) { throw "generate-windows-resources.mjs failed with exit code $LASTEXITCODE" }
}

$zipScript = @'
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
const manifestLines = initialFiles.map((full) => {
  const rel = relative(stageDir, full).replace(/\\/g, "/");
  const digest = createHash("sha256").update(readFileSync(full)).digest("hex");
  return `${digest}  ${rel}\n`;
});
writeFileSync(join(stageDir, "SHA256SUMS"), manifestLines.join(""), "utf8");

const allFiles = walk(stageDir);
const local = [];
const central = [];
let offset = 0;
const crcTable = Array.from({ length: 256 }, (_, value) => {
  let crc = value;
  for (let bit = 0; bit < 8; bit++) crc = crc & 1 ? 0xedb88320 ^ (crc >>> 1) : crc >>> 1;
  return crc >>> 0;
});
function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) crc = crcTable[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}
for (const full of allFiles) {
  const name = relative(stageDir, full).replace(/\\/g, "/");
  const filename = Buffer.from(name, "utf8");
  const bytes = readFileSync(full);
  const compressed = deflateRawSync(bytes, { level: 6 });
  const checksum = crc32(bytes);
  const header = Buffer.alloc(30 + filename.length);
  header.writeUInt32LE(0x04034b50, 0);
  header.writeUInt16LE(20, 4);
  header.writeUInt16LE(0x0800, 6);
  header.writeUInt16LE(8, 8);
  header.writeUInt16LE(0x21, 12);
  header.writeUInt32LE(checksum, 14);
  header.writeUInt32LE(compressed.length, 18);
  header.writeUInt32LE(bytes.length, 22);
  header.writeUInt16LE(filename.length, 26);
  filename.copy(header, 30);
  local.push(header, compressed);

  const isExec = name === "install.sh" || (name.startsWith("bin/sentinel-") && !name.endsWith(".exe"));
  const record = Buffer.alloc(46 + filename.length);
  record.writeUInt32LE(0x02014b50, 0);
  record.writeUInt16LE(0x0314, 4);
  record.writeUInt16LE(20, 6);
  record.writeUInt16LE(0x0800, 8);
  record.writeUInt16LE(8, 10);
  record.writeUInt16LE(0x21, 14);
  record.writeUInt32LE(checksum, 16);
  record.writeUInt32LE(compressed.length, 20);
  record.writeUInt32LE(bytes.length, 24);
  record.writeUInt16LE(filename.length, 28);
  record.writeUInt32LE(((isExec ? 0o100755 : 0o100644) << 16) >>> 0, 38);
  record.writeUInt32LE(offset, 42);
  filename.copy(record, 46);
  central.push(record);
  offset += header.length + compressed.length;
}
const centralBytes = Buffer.concat(central);
const end = Buffer.alloc(22);
end.writeUInt32LE(0x06054b50, 0);
end.writeUInt16LE(allFiles.length, 8);
end.writeUInt16LE(allFiles.length, 10);
end.writeUInt32LE(centralBytes.length, 12);
end.writeUInt32LE(offset, 16);
const temporary = `${destination}.tmp`;
writeFileSync(temporary, Buffer.concat([...local, centralBytes, end]));
renameSync(temporary, destination);
'@
$zipScriptPath = Join-Path $cache 'tmp\pack-agent-zip.mjs'
[System.IO.File]::WriteAllText($zipScriptPath, $zipScript, (New-Object System.Text.UTF8Encoding($false)))

$winEnrollExample = @'
{
  "managerUrl": "wss://管理端内网IP或域名:7777/ws/agent",
  "agentId": "win-host-01",
  "token": "请替换为在管理端「预登记终端」生成的一次性接入令牌",
  "certPin": "请替换为管理端TLS证书64位小写SHA-256指纹",
  "deviceSecret": "请替换为在管理端「预登记终端」生成的Base64设备密钥",
  "bootId": "boot-win-host-01",
  "version": "1.1.0",
  "guardIpc": "\\\\.\\pipe\\SentinelAgent-guard",
  "controlIpc": "\\\\.\\pipe\\SentinelAgent-control",
  "auditPath": "C:\\ProgramData\\SentinelAgent\\audit.wal"
}
'@
$linuxEnrollExample = @'
{
  "managerUrl": "wss://管理端内网IP或域名:7777/ws/agent",
  "agentId": "linux-host-01",
  "token": "请替换为在管理端「预登记终端」生成的一次性接入令牌",
  "certPin": "请替换为管理端TLS证书64位小写SHA-256指纹",
  "deviceSecret": "请替换为在管理端「预登记终端」生成的Base64设备密钥",
  "bootId": "boot-linux-host-01",
  "version": "1.1.0",
  "guardIpc": "/run/sentinel-agent/guard/guard.sock",
  "controlIpc": "/run/sentinel-agent/control.sock",
  "auditPath": "/var/lib/sentinel-agent/audit.wal"
}
'@
$winReadme = @'
灵镜智查（LingJing Inspect）Windows 灵镜探针离线安装说明
============================================================

一、目录结构说明
- install.ps1                Windows 自动化安装脚本（注册 SentinelGuard 系统服务与桌面托盘）
- bin\                       4 个已签名客户端可执行程序 + SHA256SUMS 校验清单
- sentinel-codesign.cer      内网代码签名公钥证书（如使用企业代码签名证书时附带）
- enroll.example.json        接入参数模板（仅作格式参考，请勿直接使用）

二、为什么安装包里没有 config.json？
出于安全设计，客户端不在磁盘保存明文 config.json！
您需要先在管理平台「灵镜探针 -> 预登记终端」中登记当前主机，直接点击「下载 enroll.json」
将一次性接入参数保存到本目录，再运行 install.ps1。安装脚本会通过安全标准输入将其加密
写入 C:\ProgramData\SentinelAgent\agent.enc.json 与 config.key，随后即可删除 enroll.json。

三、安装步骤（请以“管理员身份”打开 PowerShell 执行；无需手动新建安装目录）
说明：install.ps1 会自动创建 C:\Program Files\SentinelAgent 与 C:\ProgramData\SentinelAgent 并配置最小权限。
1. 将从管理平台下载的 enroll.json、独立 guard.secret 与管理端证书 server.crt 放到本解压目录；
2. 收紧 enroll.json 与 guard.secret 权限（仅允许 SYSTEM 和 Administrators 读取）：
   icacls .\enroll.json /inheritance:r /grant:r "SYSTEM:F" "Administrators:F"
   icacls .\guard.secret /inheritance:r /grant:r "SYSTEM:F" "Administrators:F"
3. 执行安装脚本（如管理端证书已由企业 CA 信任，可将 -CaCertificateFile .\server.crt 替换为 -UseSystemCa）：
   .\install.ps1 -EnrollmentFile .\enroll.json -GuardSecretFile .\guard.secret -CaCertificateFile .\server.crt -CodeSigningCertFile .\sentinel-codesign.cer -RequireValidSignature
4. 安装成功后立即删除临时明文文件：
   Remove-Item .\enroll.json, .\guard.secret -Force
5. 回到管理平台「灵镜探针」刷新列表，确认该主机状态变为绿色「在线受控」。
'@
$linuxReadme = @'
灵镜智查（LingJing Inspect）Linux / 银河麒麟灵镜探针离线安装说明
===================================================================

一、目录结构说明
- install.sh                 Linux / 银河麒麟自动化安装脚本（注册 sentinel-guard.service）
- bin/                       4 个静态编译可执行程序 + SHA256SUMS 校验清单
- enroll.example.json        接入参数模板（仅作格式参考，请勿直接使用）

二、为什么安装包里没有 config.json？
出于安全设计，客户端不在磁盘保存明文 config.json！
请先在管理平台「灵镜探针 -> 预登记终端」中登记当前主机，点击「下载 enroll.json」保存到本目录，
再执行 install.sh。安装脚本会通过 stdin 将其 AES-GCM 加密写入：
  /var/lib/sentinel-agent/agent.enc.json  与  /var/lib/sentinel-agent/config.key
（权限严格为 root:root 0600），安装完成后删除临时明文 enroll.json 即可。

三、安装步骤（请使用 root 用户执行；无需手动新建 /opt/sentinel-agent 目录）
说明：install.sh 会自动创建 /opt/sentinel-agent、/var/lib/sentinel-agent 与 /run/sentinel-agent 并配置权限。
1. 将从管理平台下载的 enroll.json、独立 guard.secret 与管理端证书 server.crt 放到本解压目录；
2. 收紧 enroll.json 与 guard.secret 权限为仅 root 可读：
   chown root:root ./enroll.json ./guard.secret && chmod 600 ./enroll.json ./guard.secret
3. 执行安装脚本（若管理端证书已受系统 CA 信任，可将 --ca-file ./server.crt 替换为 --use-system-ca）：
   bash ./install.sh --enroll-file ./enroll.json --guard-secret-file ./guard.secret --ca-file ./server.crt
4. 安装成功后立即删除临时明文文件：
   rm -f ./enroll.json ./guard.secret
5. 验证服务状态并回到管理平台「灵镜探针」刷新查看「在线受控」：
   systemctl status sentinel-guard.service
'@

$targets = @(
    @{ OS = 'windows'; Arch = 'amd64' },
    @{ OS = 'linux'; Arch = 'amd64' },
    @{ OS = 'linux'; Arch = 'arm64' }
)

$topHashes = New-Object System.Collections.Generic.List[string]
foreach ($t in $targets) {
    $platform = "$($t.OS)-$($t.Arch)"
    $targetDir = Join-Path $out $platform
    New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
    $binaries = New-Object System.Collections.Generic.List[string]
    $lines = New-Object System.Collections.Generic.List[string]
    Push-Location $module
    try {
        $env:GOOS = $t.OS
        $env:GOARCH = $t.Arch
        foreach ($binary in @('sentinel-agent', 'sentinel-guard', 'sentinel-tray', 'sentinel-ctl')) {
            $suffix = if ($t.OS -eq 'windows') { '.exe' } else { '' }
            $artifact = "$binary$suffix"
            $ldflags = if ($t.OS -eq 'windows' -and $binary -eq 'sentinel-tray') { '-H=windowsgui -buildid=' } else { '-buildid=' }
            $dest = Join-Path $targetDir $artifact
            & $goExe build -mod=vendor -buildvcs=false -trimpath "-ldflags=$ldflags" -o $dest "./cmd/$binary"
            if ($LASTEXITCODE -ne 0) { throw "go build failed for $platform/$artifact" }
            $binaries.Add($artifact)
            $hash = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant()
            $lines.Add("$hash *$artifact")
        }
    } finally {
        Pop-Location
    }
    [System.IO.File]::WriteAllText((Join-Path $targetDir 'SHA256SUMS'), (($lines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))

    # Assemble complete ready-to-install archive layout (installer + bin/ + enroll.example.json + README)
    $stageDir = Join-Path $cache "tmp\stage-$platform"
    if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force }
    $stageBin = Join-Path $stageDir 'bin'
    New-Item -ItemType Directory -Path $stageBin -Force | Out-Null
    foreach ($artifact in $binaries) {
        Copy-Item -LiteralPath (Join-Path $targetDir $artifact) -Destination (Join-Path $stageBin $artifact) -Force
    }
    Copy-Item -LiteralPath (Join-Path $targetDir 'SHA256SUMS') -Destination (Join-Path $stageBin 'SHA256SUMS') -Force
    if ($t.OS -eq 'windows') {
        Copy-Item -LiteralPath (Join-Path $root 'deploy\agent\windows\install.ps1') -Destination (Join-Path $stageDir 'install.ps1') -Force
        [System.IO.File]::WriteAllText((Join-Path $stageDir 'enroll.example.json'), $winEnrollExample, (New-Object System.Text.UTF8Encoding($false)))
        [System.IO.File]::WriteAllText((Join-Path $stageDir 'README-安装说明.txt'), $winReadme, (New-Object System.Text.UTF8Encoding($false)))
        $cerFile = Join-Path $targetDir 'sentinel-codesign.cer'
        if (Test-Path -LiteralPath $cerFile) {
            Copy-Item -LiteralPath $cerFile -Destination (Join-Path $stageDir 'sentinel-codesign.cer') -Force
        }
    } else {
        $shText = ([System.IO.File]::ReadAllText((Join-Path $root 'deploy\agent\linux-kylin\install.sh'))).Replace("`r`n", "`n")
        [System.IO.File]::WriteAllText((Join-Path $stageDir 'install.sh'), $shText, (New-Object System.Text.UTF8Encoding($false)))
        [System.IO.File]::WriteAllText((Join-Path $stageDir 'enroll.example.json'), $linuxEnrollExample, (New-Object System.Text.UTF8Encoding($false)))
        [System.IO.File]::WriteAllText((Join-Path $stageDir 'README-安装说明.txt'), $linuxReadme, (New-Object System.Text.UTF8Encoding($false)))
    }

    $zipPath = Join-Path $out "$platform.zip"
    & $nodeExe $zipScriptPath $stageDir $zipPath
    if ($LASTEXITCODE -ne 0) { throw "Failed to pack $zipPath" }
    $zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $topHashes.Add("$zipHash *$platform.zip")
    Write-Output "built $platform -> $zipPath"
}

[System.IO.File]::WriteAllText((Join-Path $out 'SHA256SUMS'), (($topHashes -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
Write-Output "agent artifacts complete: $out"
