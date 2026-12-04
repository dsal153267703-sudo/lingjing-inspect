#Requires -Version 5.1
<#
Installs the protected Windows endpoint. SentinelGuard is the sole automatic
service and owns a child SentinelAgent process. A second automatic agent
service would race for the same protected pipe and destroy watchdog evidence.
#>
[CmdletBinding()]
param(
    [string] $SourceDirectory = (Join-Path $PSScriptRoot 'bin'),
    [string] $EnrollmentFile,
    [string] $CaCertificateFile,
    [switch] $UseSystemCa,
    [switch] $Check
)

$ErrorActionPreference = 'Stop'

function Assert-PlainFile([string] $Path) {
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    if (-not ($item -is [System.IO.FileInfo]) -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw "Expected a regular, non-reparse file: $Path"
    }
}

function Assert-PlainDirectory([string] $Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    if (-not ($item -is [System.IO.DirectoryInfo]) -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw "Refusing a reparse-point installation directory: $Path"
    }
}

function Invoke-ServiceControl([string[]] $Arguments) {
    & sc.exe @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe $($Arguments[0]) $($Arguments[1]) failed with exit code $LASTEXITCODE"
    }
}

function Set-PrivateDacl([string] $Path, [bool] $DesktopRead) {
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to change ACL on a reparse point: $Path"
    }
    $isDirectory = $item -is [System.IO.DirectoryInfo]
    $flags = if ($isDirectory) { 'OICI' } else { '' }
    $sddl = "D:P(A;$flags;FA;;;SY)(A;$flags;FA;;;BA)"
    if ($DesktopRead) { $sddl += "(A;$flags;0x1200a9;;;BU)" }
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetSecurityDescriptorSddlForm($sddl, [System.Security.AccessControl.AccessControlSections]::Access)
    Set-Acl -LiteralPath $Path -AclObject $acl
    $actual = (Get-Acl -LiteralPath $Path).Sddl
    if ($actual -notmatch 'D:P' -or $actual -notmatch ';;;SY\)' -or $actual -notmatch ';;;BA\)') {
        throw "Private DACL verification failed: $Path"
    }
}

function Assert-EnrollmentIsPrivate([string] $Path) {
    Assert-PlainFile $Path
    $acl = Get-Acl -LiteralPath $Path
    foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
        try {
            $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        } catch {
            throw "Cannot verify enrollment ACL principal: $($ace.IdentityReference)"
        }
        if ($sid -notin @('S-1-5-18', 'S-1-5-32-544')) {
            throw 'Enrollment JSON must grant read access only to SYSTEM and Administrators; remove other allow ACEs first'
        }
    }
}

Assert-PlainDirectory $SourceDirectory
$source = (Resolve-Path -LiteralPath $SourceDirectory -ErrorAction Stop).Path
$manifest = Join-Path $source 'SHA256SUMS'
Assert-PlainFile $manifest
$names = @('sentinel-agent.exe', 'sentinel-guard.exe', 'sentinel-tray.exe', 'sentinel-ctl.exe')
$seen = @{}
foreach ($line in (Get-Content -LiteralPath $manifest -Encoding Ascii)) {
    if ($line -notmatch '^([0-9a-fA-F]{64}) [ *](sentinel-(?:agent|guard|tray|ctl)\.exe)$') {
        throw "Unexpected SHA256SUMS entry: $line"
    }
    $expected = $Matches[1].ToUpperInvariant()
    $name = $Matches[2]
    if ($seen.ContainsKey($name)) { throw "Duplicate SHA256SUMS entry: $name" }
    $seen[$name] = $true
    $binary = Join-Path $source $name
    Assert-PlainFile $binary
    $actual = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($actual -ne $expected) { throw "SHA-256 mismatch: $name" }
}
if ($seen.Count -ne $names.Count) { throw 'SHA256SUMS must contain all four binaries exactly once' }
foreach ($name in $names) {
    if (-not $seen.ContainsKey($name)) { throw "Missing binary from SHA256SUMS: $name" }
}

if ($CaCertificateFile -and $UseSystemCa) { throw 'Choose -CaCertificateFile or -UseSystemCa, not both' }
if (-not $Check -and -not $CaCertificateFile -and -not $UseSystemCa) {
    throw 'Choose -CaCertificateFile for a trusted manager certificate/private CA or -UseSystemCa when it is already trusted'
}
if ($CaCertificateFile) {
    Assert-PlainFile $CaCertificateFile
    $ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($CaCertificateFile)
    if ($ca.NotBefore -gt [DateTime]::Now -or $ca.NotAfter -le [DateTime]::Now) { throw 'Manager CA certificate is not currently valid' }
}
if ($Check) {
    Write-Output "Windows agent package verified: $source"
    return
}

$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Installation requires an elevated Administrator PowerShell session'
}

$programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
$programData = $env:ProgramData
if (-not $programFiles -or -not $programData) { throw 'Windows ProgramFiles/ProgramData paths are unavailable' }
$installDir = Join-Path $programFiles 'SentinelAgent'
$stateDir = Join-Path $programData 'SentinelAgent'
$config = Join-Path $stateDir 'agent.enc.json'
$key = Join-Path $stateDir 'config.key'
Assert-PlainDirectory $installDir
Assert-PlainDirectory $stateDir
foreach ($name in $names) {
    $target = Join-Path $installDir $name
    if (Test-Path -LiteralPath $target) { Assert-PlainFile $target }
}
$targetManifest = Join-Path $installDir 'SHA256SUMS'
if (Test-Path -LiteralPath $targetManifest) { Assert-PlainFile $targetManifest }
foreach ($private in @($config, $key)) {
    if (Test-Path -LiteralPath $private) { Assert-PlainFile $private }
}
$guardService = Get-Service -Name 'SentinelGuard' -ErrorAction SilentlyContinue
$agentService = Get-Service -Name 'SentinelAgent' -ErrorAction SilentlyContinue
if (($guardService -and $guardService.Status -ne 'Stopped') -or ($agentService -and $agentService.Status -ne 'Stopped')) {
    throw 'A Sentinel service is running; complete the authorized 8-digit exit before upgrading'
}
if ((Test-Path -LiteralPath $config) -xor (Test-Path -LiteralPath $key)) {
    throw 'Encrypted config and key must both exist, or neither must exist'
}
if (-not (Test-Path -LiteralPath $config)) {
    if (-not $EnrollmentFile) { throw 'First installation requires -EnrollmentFile with protected JSON' }
    Assert-EnrollmentIsPrivate $EnrollmentFile
}

New-Item -ItemType Directory -Path $installDir -Force | Out-Null
New-Item -ItemType Directory -Path $stateDir -Force | Out-Null
Set-PrivateDacl $installDir $true
Set-PrivateDacl $stateDir $false
foreach ($name in $names) {
    Copy-Item -LiteralPath (Join-Path $source $name) -Destination (Join-Path $installDir $name) -Force
    Set-PrivateDacl (Join-Path $installDir $name) $true
}
Copy-Item -LiteralPath $manifest -Destination (Join-Path $installDir 'SHA256SUMS') -Force
Set-PrivateDacl (Join-Path $installDir 'SHA256SUMS') $true

$agentExe = Join-Path $installDir 'sentinel-agent.exe'
$guardExe = Join-Path $installDir 'sentinel-guard.exe'
$trayExe = Join-Path $installDir 'sentinel-tray.exe'
if (-not (Test-Path -LiteralPath $config)) {
    $OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    Get-Content -LiteralPath $EnrollmentFile -Raw -Encoding UTF8 | & $agentExe --config $config --key $key --enroll-stdin
    if ($LASTEXITCODE -ne 0) { throw "Enrollment failed with exit code $LASTEXITCODE" }
}
Set-PrivateDacl $config $false
Set-PrivateDacl $key $false

if ($CaCertificateFile) {
    $imported = Import-Certificate -FilePath $CaCertificateFile -CertStoreLocation 'Cert:\LocalMachine\Root' -ErrorAction Stop
    if (-not $imported -or -not (Test-Path -LiteralPath ("Cert:\LocalMachine\Root\" + $ca.Thumbprint))) {
        throw 'Manager CA certificate was not installed in LocalMachine Root'
    }
    Write-Output "Trusted manager certificate/private CA thumbprint: $($ca.Thumbprint)"
}

$agentBinPath = '"' + $agentExe + '" --config "' + $config + '" --key "' + $key + '"'
$guardBinPath = '"' + $guardExe + '" --config "' + $config + '" --key "' + $key + '" --agent "' + $agentExe + '"'
if ($guardService) {
    Invoke-ServiceControl -Arguments @('config', 'SentinelGuard', 'binPath=', $guardBinPath, 'start=', 'auto', 'obj=', 'LocalSystem')
} else {
    Invoke-ServiceControl -Arguments @('create', 'SentinelGuard', 'binPath=', $guardBinPath, 'start=', 'auto', 'obj=', 'LocalSystem', 'DisplayName=', 'Sentinel Guard')
}
if ($agentService) {
    Invoke-ServiceControl -Arguments @('config', 'SentinelAgent', 'binPath=', $agentBinPath, 'start=', 'disabled', 'obj=', 'LocalSystem')
} else {
    Invoke-ServiceControl -Arguments @('create', 'SentinelAgent', 'binPath=', $agentBinPath, 'start=', 'disabled', 'obj=', 'LocalSystem', 'DisplayName=', 'Sentinel Agent (Guard-owned)')
}

# AU includes normal interactive users. Its ACE allows query only, not WP
# (SERVICE_STOP), DT (SERVICE_PAUSE_CONTINUE), or SD (DELETE). Administrators
# retain configuration/repair rights, while the running Go handlers refuse
# unauthorized Stop requests and the normal exit path remains protected IPC.
$serviceSddl = 'D:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)'
foreach ($name in @('SentinelGuard', 'SentinelAgent')) {
    Invoke-ServiceControl -Arguments @('sdset', $name, $serviceSddl)
    $shown = (& sc.exe sdshow $name | Out-String)
    if ($LASTEXITCODE -ne 0 -or $shown -notmatch '\(A;;CCLCSWLOCRRC;;;AU\)') {
        throw "Restricted service DACL verification failed: $name"
    }
    Invoke-ServiceControl -Arguments @('failure', $name, 'reset=', '0', 'actions=', 'restart/3000')
}

$runPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$trayCommand = '"' + $trayExe + '" --ipc \\.\pipe\SentinelAgent-control'
New-ItemProperty -Path $runPath -Name 'SentinelAgentTray' -Value $trayCommand -PropertyType String -Force | Out-Null
Invoke-ServiceControl -Arguments @('start', 'SentinelGuard')
Start-Sleep -Seconds 2
if ((Get-Service -Name 'SentinelGuard').Status -ne 'Running') {
    throw 'SentinelGuard did not remain running'
}
if ((Get-Service -Name 'SentinelAgent').Status -ne 'Stopped') {
    throw 'SentinelAgent must remain a disabled SCM entry; the guard owns the live child process'
}
Write-Output 'Installed SentinelGuard as the sole automatic service; SentinelAgent is registered but disabled to prevent a second instance.'
Write-Output "Encrypted identity: $config (key: $key)"
Write-Output 'The tray starts in each interactive desktop session via HKLM Run.'
