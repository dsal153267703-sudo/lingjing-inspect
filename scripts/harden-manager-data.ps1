#Requires -Version 5.1
# Run as the Windows account that owns and starts the manager. No service is stopped here.
# Apply requires an offline DB and keeps an ACL manifest plus verified data backup.
# This protects the data tree, not a shared writable ancestor from rename/DoS.
[CmdletBinding(DefaultParameterSetName = 'Check')]
param(
    [Parameter(Mandatory = $true)] [string] $DataDir,
    [Parameter(ParameterSetName = 'Check')] [switch] $Check,
    [Parameter(Mandatory = $true, ParameterSetName = 'DryRun')] [switch] $DryRun,
    [Parameter(Mandatory = $true, ParameterSetName = 'Apply')] [switch] $Apply,
    [Parameter(Mandatory = $true, ParameterSetName = 'RestoreAcl')] [switch] $RestoreAcl,
    [Parameter(Mandatory = $true, ParameterSetName = 'Apply')]
    [Parameter(Mandatory = $true, ParameterSetName = 'RestoreAcl')]
    [string] $BackupDir,
    [string] $AllowedRoot = ''
)

$ErrorActionPreference = 'Stop'
$comparison = [StringComparison]::OrdinalIgnoreCase
$sidCurrent = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$sidSystem = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$sidAdmins = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$approved = @($sidCurrent.Value, $sidSystem.Value, $sidAdmins.Value)

function Assert-AbsolutePath([string] $Path, [string] $ScopeRoot = '') {
    if (-not [IO.Path]::IsPathRooted($Path)) { throw 'An absolute filesystem path is required' }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    if ($ScopeRoot) {
        $rootFull = [IO.Path]::GetFullPath($ScopeRoot).TrimEnd('\', '/') + '\'
        if (-not $full.StartsWith($rootFull, $comparison)) {
            throw "Path is outside the allowed manager-data root ($rootFull): $full"
        }
    }
    return $full
}

function Assert-NoReparseAncestors([string] $Path) {
    $full = [IO.Path]::GetFullPath($Path)
    $root = [IO.Path]::GetPathRoot($full)
    $current = $root
    foreach ($part in $full.Substring($root.Length).Split([char[]]@('\', '/'), [StringSplitOptions]::RemoveEmptyEntries)) {
        $current = Join-Path $current $part
        if (-not (Test-Path -LiteralPath $current)) { continue }
        $item = Get-Item -LiteralPath $current -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Reparse point is not allowed in manager-data path: $current"
        }
    }
}

function Get-Tree([string] $Directory) {
    if (-not (Test-Path -LiteralPath (Join-Path $Directory 'sentinel.db') -PathType Leaf)) {
        throw 'Expected sentinel.db is absent; refusing to operate on an unknown directory'
    }
    $items = @((Get-Item -LiteralPath $Directory -Force)) +
        @(Get-ChildItem -LiteralPath $Directory -Force -Recurse -ErrorAction Stop)
    if ($items.Count -gt 100000) { throw 'Manager-data tree is unexpectedly large' }
    foreach ($item in $items) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Reparse point is not allowed inside manager data: $($item.FullName)"
        }
    }
    return $items
}

function Test-PrivateAcl([IO.FileSystemInfo] $Item) {
    $acl = Get-Acl -LiteralPath $Item.FullName
    if (-not $acl.AreAccessRulesProtected) { return $false }
    try { $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value }
    catch { return $false }
    if ($ownerSid -notin $approved) { return $false }
    foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and
            $rule.IdentityReference.Value -notin $approved) { return $false }
    }
    return $true
}

function Set-PrivateAcl([IO.FileSystemInfo] $Item) {
    $acl = Get-Acl -LiteralPath $Item.FullName
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) {
        [void] $acl.RemoveAccessRuleSpecific($rule)
    }
    $acl.SetOwner($sidCurrent)
    $inheritance = if ($Item.PSIsContainer) {
        [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
            [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    } else { [System.Security.AccessControl.InheritanceFlags]::None }
    foreach ($sid in @($sidCurrent, $sidSystem, $sidAdmins)) {
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $sid, [System.Security.AccessControl.FileSystemRights]::FullControl,
            $inheritance, [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        [void] $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Item.FullName -AclObject $acl
}

function Restore-OriginalAcl([string] $Path, [string] $Sddl) {
    $item = Get-Item -LiteralPath $Path -Force
    $original = if ($item.PSIsContainer) {
        [System.Security.AccessControl.DirectorySecurity]::new()
    } else {
        [System.Security.AccessControl.FileSecurity]::new()
    }
    $original.SetSecurityDescriptorSddlForm($Sddl, [System.Security.AccessControl.AccessControlSections]::Access)
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) {
        [void] $acl.RemoveAccessRuleSpecific($rule)
    }
    foreach ($rule in @($original.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) {
        [void] $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
    # Set-Acl cannot clear the protected-DACL bit without SeSecurityPrivilege on
    # some Windows builds. icacls toggles inheritance without touching the SACL.
    if (-not $original.AreAccessRulesProtected) {
        & icacls.exe $Path /inheritance:e /Q | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not restore inherited DACL: $Path" }
    }
    if ((Get-Acl -LiteralPath $Path).AreAccessRulesProtected -ne $original.AreAccessRulesProtected) {
        throw "Restored DACL protection state does not match the manifest: $Path"
    }
}

function Lock-OfflineDatabase([string] $Directory) {
    $locks = @{}
    try {
        foreach ($name in @('sentinel.db', 'sentinel.db-wal', 'sentinel.db-shm')) {
            $file = Join-Path $Directory $name
            if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { continue }
            $locks[$name] = [IO.File]::Open($file, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        }
        if ($locks.Count -lt 1) { throw 'Database lock probe did not open sentinel.db' }
        return ,$locks
    } catch {
        foreach ($lock in $locks.Values) { $lock.Dispose() }
        throw 'Database is active, inaccessible, or changing; stop the manager before Apply/RestoreAcl'
    }
}

function Get-SourceHash([IO.FileInfo] $File, [hashtable] $Locks, [string] $Directory) {
    if ($File.DirectoryName -eq $Directory -and $Locks.ContainsKey($File.Name)) {
        $stream = $Locks[$File.Name]
        $position = $stream.Position
        try {
            $stream.Position = 0
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try { return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') }
            finally { $sha.Dispose() }
        } finally { $stream.Position = $position }
    }
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $File.FullName).Hash
}

function Save-Backup([string] $Directory, [string] $Destination, [IO.FileSystemInfo[]] $Items, [hashtable] $Locks) {
    if (Test-Path -LiteralPath $Destination) { throw 'BackupDir already exists; refusing to overwrite evidence' }
    Assert-NoReparseAncestors (Split-Path -Parent $Destination)
    New-Item -ItemType Directory -Path $Destination -ErrorAction Stop | Out-Null
    Set-PrivateAcl (Get-Item -LiteralPath $Destination)
    $backupData = Join-Path $Destination 'data'
    New-Item -ItemType Directory -Path $backupData -ErrorAction Stop | Out-Null
    foreach ($entry in Get-ChildItem -LiteralPath $Directory -Force) {
        $copy = Join-Path $backupData $entry.Name
        if (-not $entry.PSIsContainer -and $Locks.ContainsKey($entry.Name)) {
            $source = $Locks[$entry.Name]
            $source.Position = 0
            $target = [IO.File]::Open($copy, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            try { $source.CopyTo($target); $target.Flush($true) }
            finally { $target.Dispose() }
        } else {
            Copy-Item -LiteralPath $entry.FullName -Destination $copy -Recurse -ErrorAction Stop
        }
    }
    $manifest = foreach ($entry in $Items) {
        $relative = if ($entry.FullName -eq $Directory) { '.' } else { $entry.FullName.Substring($Directory.Length + 1) }
        [pscustomobject]@{ relativePath = $relative; sddl = (Get-Acl -LiteralPath $entry.FullName).Sddl }
    }
    [pscustomobject]@{ version = 1; sourceDataDir = $Directory; createdAt = [DateTime]::UtcNow.ToString('o'); entries = @($manifest) } |
        ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $Destination 'acl-before.json') -Encoding UTF8
    $files = @(Get-ChildItem -LiteralPath $Directory -File -Force -Recurse)
    foreach ($file in $files) {
        $relative = $file.FullName.Substring($Directory.Length + 1)
        $copy = Join-Path $backupData $relative
        if (-not (Test-Path -LiteralPath $copy -PathType Leaf) -or
            (Get-SourceHash $file $Locks $Directory) -cne
            (Get-FileHash -Algorithm SHA256 -LiteralPath $copy).Hash) {
            throw "Backup verification failed: $relative"
        }
    }
    return $files.Count
}

$dataPath = Assert-AbsolutePath $DataDir $AllowedRoot
Assert-NoReparseAncestors $dataPath
$tree = @(Get-Tree $dataPath)
$insecure = @($tree | Where-Object { -not (Test-PrivateAcl $_) })
if ($PSCmdlet.ParameterSetName -eq 'Check') {
    [pscustomobject]@{ mode = 'check'; dataDir = $dataPath; items = $tree.Count; insecureItems = $insecure.Count; secure = ($insecure.Count -eq 0) } |
        ConvertTo-Json -Compress
    if ($insecure.Count -gt 0) { exit 1 }
    exit 0
}
if ($PSCmdlet.ParameterSetName -eq 'DryRun') {
    [pscustomobject]@{ mode = 'dry-run'; dataDir = $dataPath; items = $tree.Count; insecureItems = $insecure.Count; changesMade = $false } |
        ConvertTo-Json -Compress
    exit 0
}
$backupPath = Assert-AbsolutePath $BackupDir $AllowedRoot
if ($backupPath.StartsWith($dataPath + '\', $comparison) -or $dataPath.StartsWith($backupPath + '\', $comparison)) {
    throw 'BackupDir and DataDir must be disjoint'
}
$locks = Lock-OfflineDatabase $dataPath
try {
    if ($PSCmdlet.ParameterSetName -eq 'RestoreAcl') {
        Assert-NoReparseAncestors $backupPath
        if (-not (Test-PrivateAcl (Get-Item -LiteralPath $backupPath -Force))) {
            throw 'ACL rollback backup directory is not private'
        }
        $manifestPath = Join-Path $backupPath 'acl-before.json'
        if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw 'ACL rollback manifest is missing' }
        $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($manifest.version -ne 1 -or $manifest.sourceDataDir -cne $dataPath -or
            @($manifest.entries).Count -ne $tree.Count) { throw 'ACL rollback manifest does not match this directory' }
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($entry in $manifest.entries) {
            $relative = [string] $entry.relativePath
            if ($relative -ne '.' -and ($relative -eq '' -or [IO.Path]::IsPathRooted($relative) -or
                $relative.Split([char[]]@('\', '/')) -contains '..' -or
                $relative.Split([char[]]@('\', '/')) -contains '.' -or
                $relative.IndexOfAny([char[]]@(':', '*', '?', '"', '<', '>', '|')) -ge 0)) {
                throw 'Unsafe ACL rollback relative path'
            }
            $path = if ($relative -eq '.') { $dataPath } else { [IO.Path]::GetFullPath((Join-Path $dataPath $relative)) }
            if ($path -ne $dataPath -and -not $path.StartsWith($dataPath + '\', $comparison)) {
                throw 'Unsafe ACL rollback relative path'
            }
            if (-not $seen.Add($path) -or -not (Test-Path -LiteralPath $path)) { throw 'ACL rollback tree changed' }
        }
        foreach ($entry in @($manifest.entries) | Sort-Object { ([string] $_.relativePath).Length } -Descending) {
            $path = if ($entry.relativePath -eq '.') { $dataPath } else { Join-Path $dataPath $entry.relativePath }
            Restore-OriginalAcl $path ([string] $entry.sddl)
        }
        [pscustomobject]@{ mode = 'restore-acl'; dataDir = $dataPath; items = $tree.Count; restored = $true } | ConvertTo-Json -Compress
        exit 0
    }
    foreach ($entry in $tree) {
        if ((Get-Acl -LiteralPath $entry.FullName).GetOwner([System.Security.Principal.SecurityIdentifier]).Value -notin $approved) {
            throw "Manager data has an untrusted owner: $($entry.FullName)"
        }
    }
    $backedUpFiles = Save-Backup $dataPath $backupPath $tree $locks
    try {
        foreach ($entry in $tree | Sort-Object { $_.FullName.Length }) { Set-PrivateAcl $entry }
        $post = @(Get-Tree $dataPath)
        if ($post.Count -ne $tree.Count -or @($post | Where-Object { -not (Test-PrivateAcl $_) }).Count -ne 0) {
            throw 'Post-hardening ACL verification failed'
        }
    } catch {
        foreach ($entry in $tree | Sort-Object { $_.FullName.Length } -Descending) {
            $relative = if ($entry.FullName -eq $dataPath) { '.' } else { $entry.FullName.Substring($dataPath.Length + 1) }
            $record = @((Get-Content -LiteralPath (Join-Path $backupPath 'acl-before.json') -Raw | ConvertFrom-Json).entries |
                Where-Object { $_.relativePath -ceq $relative })[0]
            if ($record) {
                Restore-OriginalAcl $entry.FullName ([string] $record.sddl)
            }
        }
        throw
    }
    [pscustomobject]@{ mode = 'apply'; dataDir = $dataPath; backupDir = $backupPath; items = $tree.Count; backedUpFiles = $backedUpFiles; secure = $true } |
        ConvertTo-Json -Compress
} finally {
    foreach ($lock in $locks.Values) { $lock.Dispose() }
}
