#Requires -Version 5.1
<#
Installs the protected Windows endpoint. SentinelGuard is the sole automatic
service and owns a child SentinelAgent process. A second automatic agent
service would race for the same protected pipe and destroy watchdog evidence.
#>
[CmdletBinding()]
param(
    [string] $SourceDirectory = '',
    [string] $EnrollmentFile,
    [string] $GuardSecretFile,
    [string] $CaCertificateFile,
    [string] $CodeSigningCertFile,
    [switch] $RequireValidSignature,
    [switch] $UseSystemCa,
    [switch] $Check
)

$ErrorActionPreference = 'Stop'
if (-not $SourceDirectory) {
    $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
    $SourceDirectory = Join-Path $scriptDir 'bin'
}

function Assert-PlainFile([string] $Path) {
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    if (-not ($item -is [System.IO.FileInfo]) -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw "Expected a regular, non-reparse file: $Path"
    }
}

function Get-ExistingFile([string] $Path) {
    try {
        return Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    } catch [System.Management.Automation.ItemNotFoundException] {
        return $null
    }
}

function Assert-PlainDirectory([string] $Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    if (-not ($item -is [System.IO.DirectoryInfo]) -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw "Refusing a reparse-point installation directory: $Path"
    }
}

function Assert-GuardOnlyAcl([string] $Path, [string] $Label, [switch] $Directory) {
    if ($Directory) {
        Assert-PlainDirectory $Path
        if (-not (Test-Path -LiteralPath $Path)) {
            throw "${Label} directory is missing: $Path"
        }
    } else {
        Assert-PlainFile $Path
    }
    $acl = Get-Acl -LiteralPath $Path
    if (-not $acl.AreAccessRulesProtected) { throw "${Label} DACL must be protected: $Path" }
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin @('S-1-5-18', 'S-1-5-32-544')) { throw "${Label} owner must be SYSTEM or Administrators: $Path" }
    foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
        try {
            $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        } catch {
            throw "Cannot verify ${Label} ACL principal: $($ace.IdentityReference)"
        }
        if ($sid -notin @('S-1-5-18', 'S-1-5-32-544')) {
            throw "${Label} grants an unexpected principal access: $Path ($sid)"
        }
    }
}

function Assert-GuardInputFilePath([string] $Path) {
    Assert-GuardOnlyAcl $Path 'Trusted input file'
    Assert-GuardOnlyAcl (Split-Path -Parent ([IO.Path]::GetFullPath($Path))) 'Trusted input parent' -Directory
}

function Invoke-ServiceControl([string[]] $Arguments) {
    $output = & sc.exe @Arguments 2>&1 | Out-String
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        throw "sc.exe $($Arguments[0]) $($Arguments[1]) failed with exit code $code`: $($output.Trim())"
    }
}

function Ensure-SentinelService([string] $Name, [string] $BinaryPath, [string] $StartMode, [string] $DisplayName) {
    $existing = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
    if ($existing) {
        # Win32_Service.Change passes PathName directly to SCM. Windows PowerShell
        # 5.1's native-argument quoting can corrupt sc.exe's binPath= option.
        $changed = Invoke-CimMethod -InputObject $existing -MethodName Change -Arguments @{
            PathName = $BinaryPath
            StartMode = $StartMode
            StartName = 'LocalSystem'
            StartPassword = ''
        } -ErrorAction Stop
        if ($changed.ReturnValue -ne 0) {
            throw "SCM rejected Sentinel service reconfiguration for ${Name}: $($changed.ReturnValue)"
        }
    } else {
        New-Service -Name $Name -BinaryPathName $BinaryPath -DisplayName $DisplayName -StartupType $StartMode -ErrorAction Stop | Out-Null
    }
    $actual = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
    $expectedMode = if ($StartMode -eq 'Automatic') { 'Auto' } else { 'Disabled' }
    if (-not $actual -or $actual.PathName -cne $BinaryPath -or $actual.StartMode -ne $expectedMode -or
        $actual.StartName -notin @('LocalSystem', 'NT AUTHORITY\SYSTEM')) {
        throw "Sentinel service SCM configuration verification failed: $Name"
    }
}

function Set-PrivateDacl([string] $Path, [bool] $DesktopRead, [string] $RestrictedAccess = 'None') {
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to change ACL on a reparse point: $Path"
    }
    $isDirectory = $item -is [System.IO.DirectoryInfo]
    $flags = if ($isDirectory) { 'OICI' } else { '' }
    $sddl = "D:P(A;$flags;FA;;;SY)(A;$flags;FA;;;BA)"
    if ($DesktopRead) { $sddl += "(A;$flags;0x1200a9;;;BU)" }
    if ($RestrictedAccess -eq 'Read') { $sddl += "(A;$flags;0x1200a9;;;RC)" }
    elseif ($RestrictedAccess -eq 'Full') { $sddl += "(A;$flags;FA;;;RC)" }
    elseif ($RestrictedAccess -ne 'None') { throw "Invalid restricted access mode: $RestrictedAccess" }
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetSecurityDescriptorSddlForm($sddl, [System.Security.AccessControl.AccessControlSections]::Access)
    Set-Acl -LiteralPath $Path -AclObject $acl
    $actual = (Get-Acl -LiteralPath $Path).Sddl
    if ($actual -notmatch 'D:P' -or $actual -notmatch ';;;SY\)' -or $actual -notmatch ';;;BA\)') {
        throw "Private DACL verification failed: $Path"
    }
    $allowed = @('S-1-5-18', 'S-1-5-32-544')
    if ($DesktopRead) { $allowed += 'S-1-5-32-545' }
    if ($RestrictedAccess -ne 'None') { $allowed += 'S-1-5-12' }
    $present = @()
    foreach ($ace in (Get-Acl -LiteralPath $Path).Access) {
        if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
        $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        if ($sid -notin $allowed) { throw "Unexpected allow principal on private DACL: $Path ($sid)" }
        $present += $sid
    }
    if ($RestrictedAccess -ne 'None' -and 'S-1-5-12' -notin $present) {
        throw "Restricted Code ACE was not installed: $Path"
    }
}

function Set-GuardOwner([string] $Path) {
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetOwner([System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Set-Acl -LiteralPath $Path -AclObject $acl
    $owner = (Get-Acl -LiteralPath $Path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($owner -ne 'S-1-5-32-544') { throw "Guard path owner verification failed: $Path" }
}

function Assert-TrustedExistingAuditOwner([string] $Path) {
    Assert-PlainFile $Path
    $owner = (Get-Acl -LiteralPath $Path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin @('S-1-5-18', 'S-1-5-32-544')) {
        throw "Existing audit evidence has an untrusted owner; refusing to rewrite it: $Path ($owner)"
    }
}

function Assert-GuardSecret([string] $Path) {
    Assert-GuardOnlyAcl $Path 'Guard key'
    $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::ASCII)
    if ($raw -cnotmatch '\A([A-Za-z0-9+/]{43}=)(?:\r?\n|\r)?\z') {
        throw 'Guard key must contain canonical Base64 for exactly 32 bytes'
    }
    $encoded = $Matches[1]
    $decoded = [Convert]::FromBase64String($encoded)
    if ($decoded.Length -ne 32 -or [Convert]::ToBase64String($decoded) -cne $encoded) {
        throw 'Guard key does not encode exactly 32 bytes'
    }
    [Array]::Clear($decoded, 0, $decoded.Length)
}

function Assert-GuardManifest([string] $Path, [string] $ExpectedGuardIpc, [string] $ExpectedAgentAudit, [string] $TrustedEnrollment = '') {
    Assert-GuardOnlyAcl $Path 'Guard manifest'
    $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    if ($raw.Length -lt 1 -or $raw.Length -gt 65536) { throw 'Guard manifest size out of bounds' }
    try { $m = $raw | ConvertFrom-Json -ErrorAction Stop }
    catch { throw 'Guard manifest is not valid JSON' }
    $expectedFields = @('version','agentId','managerUrl','certPin','caPath','caSha256','guardIpc','agentAuditPath')
    $actualFields = @($m.PSObject.Properties.Name)
    if (@($actualFields | Where-Object { $_ -notin $expectedFields }).Count -ne 0 -or $actualFields.Count -ne $expectedFields.Count) {
        throw 'Guard manifest fields are not the exact trusted v2 schema'
    }
    $managerUrl = $null
    if (-not [Uri]::TryCreate([string]$m.managerUrl, [UriKind]::Absolute, [ref]$managerUrl) -or
        $managerUrl.Scheme -cne 'wss' -or $managerUrl.AbsolutePath -cne '/ws/agent' -or
        $managerUrl.Query -ne '' -or $managerUrl.Fragment -ne '' -or $managerUrl.UserInfo -ne '') {
        throw 'Guard manifest manager URL is invalid'
    }
    $validVersion = ($m.version -is [int] -or $m.version -is [long]) -and ([long]$m.version -eq 2)
    if (-not $validVersion -or [string]$m.agentId -cnotmatch '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$' -or
        [string]$m.certPin -cnotmatch '^[0-9a-f]{64}$' -or $m.caPath -cne '' -or $m.caSha256 -cne '' -or
        $m.guardIpc -cne $ExpectedGuardIpc -or $m.agentAuditPath -cne $ExpectedAgentAudit) {
        throw 'Guard manifest identity, trust or path is invalid'
    }
    if ($TrustedEnrollment) {
        $e = Get-Content -LiteralPath $TrustedEnrollment -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        foreach ($field in @('agentId','managerUrl','certPin')) {
            if ($e.$field -cne $m.$field) { throw "Guard manifest differs from trusted enrollment: $field" }
        }
    }
}

function Write-GuardManifest([string] $Path, [string] $EnrollmentPath, [string] $ExpectedGuardIpc, [string] $ExpectedAgentAudit) {
    if (-not $EnrollmentPath) { throw 'Initial Guard trusted manifest requires -EnrollmentFile; Agent config cannot bootstrap Guard trust' }
    $e = Get-Content -LiteralPath $EnrollmentPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    $m = [ordered]@{
        version = 2
        agentId = [string]$e.agentId
        managerUrl = [string]$e.managerUrl
        certPin = [string]$e.certPin
        caPath = ''
        caSha256 = ''
        guardIpc = $ExpectedGuardIpc
        agentAuditPath = $ExpectedAgentAudit
    }
    $json = $m | ConvertTo-Json -Compress -Depth 3
    [System.IO.File]::WriteAllText($Path, $json, [System.Text.UTF8Encoding]::new($false))
    Set-PrivateDacl $Path $false
    Set-GuardOwner $Path
    Assert-GuardManifest $Path $ExpectedGuardIpc $ExpectedAgentAudit $EnrollmentPath
}

function Assert-EnrollmentIsPrivate([string] $Path) {
    Assert-GuardOnlyAcl $Path 'Enrollment JSON'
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
if ($CodeSigningCertFile) {
    Assert-PlainFile $CodeSigningCertFile
    $csCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($CodeSigningCertFile)
    if ($csCert.NotBefore -gt [DateTime]::Now -or $csCert.NotAfter -le [DateTime]::Now) { throw 'Code signing certificate is not currently valid' }
}
if ($Check) {
    if ($RequireValidSignature) {
        foreach ($name in $names) {
            $sig = Get-AuthenticodeSignature -LiteralPath (Join-Path $source $name)
            if ($sig.Status -ne 'Valid') {
                throw "Authenticode signature check failed for ${name}: $($sig.Status) ($($sig.StatusMessage))"
            }
        }
    }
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
$configDir = Join-Path $programData 'SentinelAgentConfig'
$guardDir = Join-Path $programData 'SentinelGuard'
$guardAuditDir = Join-Path $programData 'SentinelGuardAudit'
$config = Join-Path $configDir 'agent.enc.json'
$key = Join-Path $configDir 'config.key'
$legacyConfig = Join-Path $stateDir 'agent.enc.json'
$legacyKey = Join-Path $stateDir 'config.key'
$agentAudit = Join-Path $stateDir 'audit.wal'
$guardSecret = Join-Path $guardDir 'guard.secret'
$guardManifest = Join-Path $guardDir 'guard-manifest.json'
$guardAudit = Join-Path $guardAuditDir 'guard.wal'
if ($EnrollmentFile) { Assert-GuardInputFilePath $EnrollmentFile }
if ($GuardSecretFile) { Assert-GuardInputFilePath $GuardSecretFile }
Assert-PlainDirectory $installDir
Assert-PlainDirectory $stateDir
Assert-PlainDirectory $configDir
Assert-PlainDirectory $guardDir
Assert-PlainDirectory $guardAuditDir
foreach ($name in $names) {
    $target = Join-Path $installDir $name
    if (Test-Path -LiteralPath $target) { Assert-PlainFile $target }
}
$targetManifest = Join-Path $installDir 'SHA256SUMS'
if (Test-Path -LiteralPath $targetManifest) { Assert-PlainFile $targetManifest }
foreach ($private in @($config, $key, $legacyConfig, $legacyKey)) {
    if (Test-Path -LiteralPath $private) { Assert-PlainFile $private }
}
foreach ($private in @($agentAudit, "$agentAudit.head", "$agentAudit.lock", $guardSecret, $guardManifest, $guardAudit, "$guardAudit.head", "$guardAudit.lock")) {
    if (Get-ExistingFile $private) { Assert-PlainFile $private }
}
foreach ($evidence in @($agentAudit, "$agentAudit.head", "$agentAudit.lock", $guardAudit, "$guardAudit.head", "$guardAudit.lock")) {
    if (Get-ExistingFile $evidence) { Assert-TrustedExistingAuditOwner $evidence }
}
$guardService = Get-Service -Name 'SentinelGuard' -ErrorAction SilentlyContinue
$agentService = Get-Service -Name 'SentinelAgent' -ErrorAction SilentlyContinue
if (($guardService -and $guardService.Status -ne 'Stopped') -or ($agentService -and $agentService.Status -ne 'Stopped')) {
    throw 'A Sentinel service is running; complete the authorized 8-digit exit before upgrading'
}
$activeSentinel = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='sentinel-agent.exe' OR Name='sentinel-guard.exe'" -ErrorAction Stop |
    Where-Object { $_.ExecutablePath -and [IO.Path]::GetFullPath($_.ExecutablePath).StartsWith([IO.Path]::GetFullPath($installDir + '\'), [StringComparison]::OrdinalIgnoreCase) })
if ($activeSentinel.Count -gt 0) {
    throw 'A Sentinel Agent or Guard process remains active outside a running service; stop it through the authorized exit flow before upgrading'
}
if ((Test-Path -LiteralPath $config) -xor (Test-Path -LiteralPath $key)) {
    throw 'Encrypted config and key must both exist, or neither must exist'
}
if ((Test-Path -LiteralPath $legacyConfig) -xor (Test-Path -LiteralPath $legacyKey)) {
    throw 'Legacy encrypted config and key must both exist, or neither must exist'
}
if ($EnrollmentFile) { Assert-EnrollmentIsPrivate $EnrollmentFile }
if (-not (Test-Path -LiteralPath $guardManifest) -and -not $EnrollmentFile) {
    throw 'Existing Agent config cannot bootstrap Guard trust; supply protected -EnrollmentFile to create the Guard manifest'
}
if (Test-Path -LiteralPath $guardManifest) {
    Assert-GuardManifest $guardManifest '\\.\pipe\SentinelAgent-guard' $agentAudit $EnrollmentFile
}
if (-not (Test-Path -LiteralPath $config)) {
    if (Test-Path -LiteralPath $legacyConfig) {
        Assert-PlainFile $legacyConfig
        Assert-PlainFile $legacyKey
    } else {
        if (-not $EnrollmentFile) { throw 'First installation requires -EnrollmentFile with protected JSON' }
        Assert-EnrollmentIsPrivate $EnrollmentFile
    }
}
if ($GuardSecretFile) { Assert-GuardSecret $GuardSecretFile }
if (Test-Path -LiteralPath $guardSecret) {
    Assert-GuardSecret $guardSecret
    if ($GuardSecretFile) {
        $oldHash = (Get-FileHash -LiteralPath $guardSecret -Algorithm SHA256).Hash
        $newHash = (Get-FileHash -LiteralPath $GuardSecretFile -Algorithm SHA256).Hash
        if ($oldHash -cne $newHash) { throw 'Guard key rotation is not implicit; supplied key differs from installed key' }
    }
} elseif (-not $GuardSecretFile) {
    throw 'First Guard v2 installation requires -GuardSecretFile from manager registration'
}

Write-Output 'Ensuring separated Agent and Guard directories exist.'
New-Item -ItemType Directory -Path $installDir -Force | Out-Null
New-Item -ItemType Directory -Path $stateDir -Force | Out-Null
New-Item -ItemType Directory -Path $configDir -Force | Out-Null
New-Item -ItemType Directory -Path $guardDir -Force | Out-Null
New-Item -ItemType Directory -Path $guardAuditDir -Force | Out-Null
Set-PrivateDacl $installDir $true 'Read'
Set-PrivateDacl $stateDir $false 'Full'
Set-PrivateDacl $configDir $false 'Read'
Set-GuardOwner $configDir
Set-PrivateDacl $guardDir $false
Set-PrivateDacl $guardAuditDir $false
Set-GuardOwner $guardDir
Set-GuardOwner $guardAuditDir
if (-not (Test-Path -LiteralPath $guardSecret)) {
    Copy-Item -LiteralPath $GuardSecretFile -Destination $guardSecret
    Set-PrivateDacl $guardSecret $false
    Set-GuardOwner $guardSecret
}
Assert-GuardSecret $guardSecret
if (-not (Test-Path -LiteralPath $guardManifest)) {
    Write-GuardManifest $guardManifest $EnrollmentFile '\\.\pipe\SentinelAgent-guard' $agentAudit
}
Assert-GuardManifest $guardManifest '\\.\pipe\SentinelAgent-guard' $agentAudit $EnrollmentFile
foreach ($private in @($guardAudit, "$guardAudit.head", "$guardAudit.lock")) {
    if (Get-ExistingFile $private) {
        Set-PrivateDacl $private $false
        Set-GuardOwner $private
    }
}
foreach ($name in $names) {
    Copy-Item -LiteralPath (Join-Path $source $name) -Destination (Join-Path $installDir $name) -Force
    if ($name -eq 'sentinel-agent.exe') {
        Set-PrivateDacl (Join-Path $installDir $name) $true 'Read'
    } elseif ($name -eq 'sentinel-guard.exe') {
        Set-PrivateDacl (Join-Path $installDir $name) $false
    } else {
        Set-PrivateDacl (Join-Path $installDir $name) $true
    }
}
Copy-Item -LiteralPath $manifest -Destination (Join-Path $installDir 'SHA256SUMS') -Force
Set-PrivateDacl (Join-Path $installDir 'SHA256SUMS') $true

$agentExe = Join-Path $installDir 'sentinel-agent.exe'
$guardExe = Join-Path $installDir 'sentinel-guard.exe'
$trayExe = Join-Path $installDir 'sentinel-tray.exe'
if (-not (Test-Path -LiteralPath $config)) {
    if (Test-Path -LiteralPath $legacyConfig) {
        Copy-Item -LiteralPath $legacyConfig -Destination $config
        Copy-Item -LiteralPath $legacyKey -Destination $key
    } else {
        $OutputEncoding = New-Object System.Text.UTF8Encoding($false)
        Get-Content -LiteralPath $EnrollmentFile -Raw -Encoding UTF8 | & $agentExe --config $config --key $key --enroll-stdin
        if ($LASTEXITCODE -ne 0) { throw "Enrollment failed with exit code $LASTEXITCODE" }
    }
}
Set-PrivateDacl $config $false 'Read'
Set-PrivateDacl $key $false 'Read'
Set-GuardOwner $config
Set-GuardOwner $key
$inspectRaw = & $agentExe --config $config --key $key --inspect-install-paths 2>&1
if ($LASTEXITCODE -ne 0) { throw "Cannot inspect encrypted Agent install paths: $inspectRaw" }
try { $installPaths = ($inspectRaw | Out-String | ConvertFrom-Json -ErrorAction Stop) }
catch { throw 'Agent returned invalid install metadata' }
if (-not $installPaths -or -not [string]::Equals([IO.Path]::GetFullPath($installPaths.auditPath), [IO.Path]::GetFullPath($agentAudit), [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Configured Agent WAL is outside the dedicated Agent state directory; migrate it explicitly before upgrading'
}
if ($installPaths.controlIpc -and $installPaths.controlIpc -cne '\\.\pipe\SentinelAgent-control') {
    throw 'Configured Agent control IPC is not the protected local pipe'
}
if ($installPaths.guardIpc -and $installPaths.guardIpc -cne '\\.\pipe\SentinelAgent-guard') {
    throw 'Configured Guard IPC is not the protected local pipe'
}
foreach ($private in @($agentAudit, "$agentAudit.head", "$agentAudit.lock")) {
    if (Get-ExistingFile $private) {
        Set-PrivateDacl $private $false 'Full'
        Set-GuardOwner $private
    }
}
if ($installPaths.caPath) {
    $caPath = [IO.Path]::GetFullPath([string] $installPaths.caPath)
    $caParent = [IO.Path]::GetDirectoryName($caPath)
    if (-not [string]::Equals($caParent, [IO.Path]::GetFullPath($configDir), [StringComparison]::OrdinalIgnoreCase) -or
        $caPath -in @($config, $key)) {
        throw 'Custom caPath must be a separate CA file in the read-only Agent config directory; otherwise use machine trust with caPath omitted'
    }
    Assert-PlainFile $caPath
    Set-PrivateDacl $caPath $false 'Read'
    Set-GuardOwner $caPath
}

if ($CaCertificateFile) {
    $imported = Import-Certificate -FilePath $CaCertificateFile -CertStoreLocation 'Cert:\LocalMachine\Root' -ErrorAction Stop
    if (-not $imported -or -not (Test-Path -LiteralPath ("Cert:\LocalMachine\Root\" + $ca.Thumbprint))) {
        throw 'Manager CA certificate was not installed in LocalMachine Root'
    }
    Write-Output "Trusted manager certificate/private CA thumbprint: $($ca.Thumbprint)"
}
if ($CodeSigningCertFile) {
    Import-Certificate -FilePath $CodeSigningCertFile -CertStoreLocation 'Cert:\LocalMachine\Root' -ErrorAction Stop | Out-Null
    Import-Certificate -FilePath $CodeSigningCertFile -CertStoreLocation 'Cert:\LocalMachine\TrustedPublisher' -ErrorAction Stop | Out-Null
    Write-Output "Trusted enterprise code-signing certificate thumbprint: $($csCert.Thumbprint)"
}
if ($RequireValidSignature) {
    foreach ($name in $names) {
        $sig = Get-AuthenticodeSignature -LiteralPath (Join-Path $installDir $name)
        if ($sig.Status -ne 'Valid') {
            throw "Installed binary failed Authenticode verification (${name}): $($sig.Status)"
        }
    }
    Write-Output 'Verified valid Authenticode digital signatures on all four Windows binaries.'
}

$agentBinPath = '"' + $agentExe + '" --config "' + $config + '" --key "' + $key + '"'
$guardBinPath = '"' + $guardExe + '" --config "' + $config + '" --key "' + $key + '" --guard-secret "' + $guardSecret + '" --guard-manifest "' + $guardManifest + '" --guard-audit "' + $guardAudit + '" --agent-restricted-sid S-1-5-12 --agent "' + $agentExe + '"'
Ensure-SentinelService -Name 'SentinelGuard' -BinaryPath $guardBinPath -StartMode 'Automatic' -DisplayName 'Sentinel Guard'
Ensure-SentinelService -Name 'SentinelAgent' -BinaryPath $agentBinPath -StartMode 'Disabled' -DisplayName 'Sentinel Agent (Guard-owned)'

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
    Invoke-ServiceControl -Arguments @('failure', $name, 'reset=', '60', 'actions=', 'restart/3000/restart/3000/restart/3000')
    Invoke-ServiceControl -Arguments @('failureflag', $name, '1')
}
Set-Service -Name 'SentinelGuard' -Description 'LingJing Inspect (灵镜探针) Endpoint Compliance Guard Service (monitors the read-only compliance inspection agent).' -ErrorAction Stop
Set-Service -Name 'SentinelAgent' -Description 'LingJing Inspect (灵镜探针) Read-Only Compliance Inspection Agent (managed by SentinelGuard).' -ErrorAction Stop

$uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SentinelInspectAgent'
New-Item -Path $uninstallKey -Force | Out-Null
New-ItemProperty -Path $uninstallKey -Name 'DisplayName' -Value '灵镜探针 · 终端合规检查客户端 (LingJing Agent)' -PropertyType String -Force | Out-Null
New-ItemProperty -Path $uninstallKey -Name 'Publisher' -Value 'LingJing Inspect Security Operations' -PropertyType String -Force | Out-Null
New-ItemProperty -Path $uninstallKey -Name 'DisplayVersion' -Value '1.0.0' -PropertyType String -Force | Out-Null
New-ItemProperty -Path $uninstallKey -Name 'InstallLocation' -Value $installDir -PropertyType String -Force | Out-Null
New-ItemProperty -Path $uninstallKey -Name 'DisplayIcon' -Value $trayExe -PropertyType String -Force | Out-Null
New-ItemProperty -Path $uninstallKey -Name 'NoModify' -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path $uninstallKey -Name 'NoRepair' -Value 1 -PropertyType DWord -Force | Out-Null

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
Write-Output "Guard-only signing key: $guardSecret (SYSTEM/Administrators only); independent WAL: $guardAudit"
Write-Output 'The Guard child must be a Restricted Code token; verify denial of Guard key and SERVICE_STOP in an isolated Windows VM before production switch.'
Write-Output 'The tray starts in each interactive desktop session via HKLM Run.'
