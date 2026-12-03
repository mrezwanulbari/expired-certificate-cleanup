#Requires -Version 5.1
<#
.SYNOPSIS
    Validates certificate thumbprints (one or thousands) and archives only those that pass every safety check.

.DESCRIPTION
    Default mode is REPORT ONLY. Nothing is removed unless -Archive is supplied.
    A certificate is eligible only if ALL of the following are true:
      - It is in an eligible store (My or WebHosting)
      - It expired more than -GraceDays days ago
      - It is not a CA certificate
      - It is not a decryption-capable certificate with a private key (EFS, recovery, S/MIME, etc.)
      - No reference to it was found (HTTP.sys, IIS, WinRM, RDP, SQL, NPS, AD FS, Exchange, registry, config files)
      - Every mandatory dependency check completed successfully
    Before removal, a backup is written, re-opened, verified and recorded in manifest.csv.
    If any of those steps fails, the certificate is NOT removed.

    The script never prompts, so it can run as SYSTEM from SCCM, Intune or GPO.

    Safe to run repeatedly. Earlier manifests under -ArchiveRoot are read on every run:
      AlreadyArchived : removed by an earlier run and the backup still verifies (success, nothing to do)
      NotFound        : not on this computer and never archived here (success, nothing to do)
      Reappeared      : archived earlier but present again (restored or redeployed); left in place
      BackupProblem   : archived earlier but the backup is missing or altered (exit code 2)

.PARAMETER Thumbprint
    One or more SHA-1 thumbprints. Accepts pipeline input.

.PARAMETER InputFile
    Text file (one thumbprint per line; # starts a comment line) or CSV with a 'Thumbprint' column.

.PARAMETER Archive
    Back up and remove eligible certificates. Requires an elevated session.

.PARAMETER ArchiveRoot
    Parent folder for run folders (reports, backups, manifest).

.PARAMETER RecoveryCertPath
    Public certificate (.cer, RSA) used to encrypt the random PFX backup password. Required to archive
    certificates that have a private key. Only the holder of the matching private key can restore them.

.PARAMETER ReArchive
    Also archive certificates that were archived earlier and have since reappeared.

.EXAMPLE
    .\Invoke-CertArchive.ps1 -InputFile C:\Temp\thumbprints.txt

.EXAMPLE
    .\Invoke-CertArchive.ps1 -InputFile C:\Temp\thumbprints.csv -Archive -RecoveryCertPath C:\Temp\CertArchiveRecovery.cer

.NOTES
    Exit codes: 0 = completed (including nothing to do), 1 = fatal error,
                2 = one or more certificates failed to archive or have a backup problem,
                3 = a mandatory check failed (nothing was archived).
    Run locally on each server. CurrentUser stores are those of the account running the script.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0, ValueFromPipeline = $true)]
    [AllowNull()][AllowEmptyString()][AllowEmptyCollection()]
    [string[]]$Thumbprint,

    [string]$InputFile,

    [switch]$Archive,

    [ValidateRange(0, 3650)]
    [int]$GraceDays = 30,

    [string]$ArchiveRoot = (Join-Path $env:ProgramData 'CertArchive'),

    [string]$RecoveryCertPath,

    [switch]$ReArchive,

    [ValidateSet('My', 'WebHosting')]
    [string[]]$EligibleStore = @('My', 'WebHosting'),

    [string[]]$ScanPath = @(
        'C:\inetpub', 'C:\Program Files', 'C:\Program Files (x86)', $env:ProgramData,
        'C:\Apps', 'D:\Apps', 'C:\Certs', $env:APPDATA, $env:LOCALAPPDATA
    ),

    [ValidateRange(1, 100)]
    [int]$MaxConfigFileMB = 5
)

begin {
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $RawInput = New-Object 'System.Collections.Generic.List[string]'

    # hash (SHA-1 or SHA-256) -> SHA-1 thumbprint, for every certificate under evaluation
    $Lookup       = @{}
    $Dependencies = @{}
    $FailedChecks = New-Object 'System.Collections.Generic.List[string]'
    $ScanGaps     = New-Object 'System.Collections.Generic.List[object]'

    $HexRun = New-Object System.Text.RegularExpressions.Regex('[0-9A-Fa-f]{40,}', 'Compiled')
    $SepRun = New-Object System.Text.RegularExpressions.Regex('(?:[0-9A-Fa-f]{2}[ :\-]){19,}[0-9A-Fa-f]{2}', 'Compiled')

    function ConvertTo-CleanThumbprint {
        param([string]$Value)
        # Strips separators, quotes and the invisible characters picked up when copying from certlm.msc
        return ($Value -replace '[\s:\-"''\p{Cf}]', '').ToUpperInvariant()
    }

    function Add-Dependency {
        param([string]$Hash, [string]$Source)
        $key = $Hash.ToUpperInvariant()
        if (-not $Lookup.ContainsKey($key)) { return }
        $tp = $Lookup[$key]
        if (-not $Dependencies.ContainsKey($tp)) {
            $Dependencies[$tp] = New-Object 'System.Collections.Generic.List[string]'
        }
        if (-not $Dependencies[$tp].Contains($Source)) { $Dependencies[$tp].Add($Source) }
    }

    function Search-Text {
        param([string]$Text, [string]$Source, [switch]$Deep)
        if ([string]::IsNullOrEmpty($Text) -or $Text.Length -lt 40) { return }
        foreach ($regex in @($HexRun, $SepRun)) {
            foreach ($match in $regex.Matches($Text)) {
                $hex = $match.Value -replace '[ :\-]', ''
                if ($hex.Length -eq 40 -or $hex.Length -eq 64) {
                    Add-Dependency -Hash $hex -Source $Source
                }
                if ($Deep -and $hex.Length -gt 40) {
                    # Thumbprints can be embedded inside longer hex blobs (for example NPS ias.xml)
                    for ($i = 0; $i -le ($hex.Length - 40); $i++) {
                        Add-Dependency -Hash $hex.Substring($i, 40) -Source $Source
                    }
                }
            }
        }
    }

    function Add-ScanGap {
        param([string]$Path, [string]$Reason)
        $ScanGaps.Add([pscustomobject]@{ Path = $Path; Reason = $Reason })
    }

    function Search-RegistryTree {
        param([Microsoft.Win32.RegistryKey]$Hive, [string]$SubPath)

        # A failure to open the root key throws, which fails the whole check (fail closed)
        $rootKey = $Hive.OpenSubKey($SubPath)
        if ($null -eq $rootKey) { return }
        $rootKey.Close()

        $stack = New-Object 'System.Collections.Generic.Stack[string]'
        $stack.Push($SubPath)
        while ($stack.Count -gt 0) {
            $path = $stack.Pop()
            $key = $null
            try {
                $key = $Hive.OpenSubKey($path)
                if ($null -eq $key) { continue }
                foreach ($name in $key.GetValueNames()) {
                    $value = $key.GetValue($name)
                    $source = "Registry: $($Hive.Name)\$path [$name]"
                    if ($value -is [byte[]]) {
                        if ($value.Length -eq 20 -or $value.Length -eq 32) {
                            Add-Dependency -Hash ([BitConverter]::ToString($value) -replace '-', '') -Source $source
                        }
                    } elseif ($value -is [string] -or $value -is [string[]]) {
                        Search-Text -Text ($value -join "`n") -Source $source
                    }
                }
                foreach ($child in $key.GetSubKeyNames()) {
                    # The certificate stores themselves are not dependencies
                    if ($child -ine 'SystemCertificates') { $stack.Push("$path\$child") }
                }
            } catch {
                Add-ScanGap -Path "$($Hive.Name)\$path" -Reason $_.Exception.Message
            } finally {
                if ($null -ne $key) { $key.Close() }
            }
        }
    }

    function Search-ConfigFiles {
        param([string[]]$Root, [string[]]$ExcludePath)

        $extensions = @('.config', '.json', '.xml', '.yaml', '.yml', '.ini', '.properties', '.conf', '.env',
                        '.ps1', '.psm1', '.cmd', '.bat')
        $stack = New-Object 'System.Collections.Generic.Stack[string]'
        foreach ($r in $Root) {
            if (-not [string]::IsNullOrWhiteSpace($r) -and (Test-Path -LiteralPath $r)) { $stack.Push((Resolve-Path -LiteralPath $r).ProviderPath) }
        }

        $count = 0
        while ($stack.Count -gt 0) {
            $dir = $stack.Pop()
            if ($ExcludePath -contains $dir.TrimEnd('\')) { continue }
            try {
                $items = @((New-Object System.IO.DirectoryInfo($dir)).GetFileSystemInfos())
            } catch {
                Add-ScanGap -Path $dir -Reason $_.Exception.Message
                continue
            }
            foreach ($item in $items) {
                if ($item -is [System.IO.DirectoryInfo]) {
                    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                        Add-ScanGap -Path $item.FullName -Reason 'Junction or symbolic link not followed'
                    } else {
                        $stack.Push($item.FullName)
                    }
                    continue
                }
                if ($extensions -notcontains $item.Extension) { continue }
                if ($ExcludePath -contains $item.FullName) { continue }
                try {
                    if ($item.Length -gt ($MaxConfigFileMB * 1MB)) {
                        Add-ScanGap -Path $item.FullName -Reason "Larger than $MaxConfigFileMB MB, not scanned"
                        continue
                    }
                    Search-Text -Text ([System.IO.File]::ReadAllText($item.FullName)) -Source "File: $($item.FullName)"
                } catch {
                    Add-ScanGap -Path $item.FullName -Reason $_.Exception.Message
                }
                $count++
                if (($count % 500) -eq 0) {
                    Write-Progress -Activity 'Scanning configuration files' -Status "$count files read"
                }
            }
        }
        Write-Progress -Activity 'Scanning configuration files' -Completed
    }

    function Invoke-DependencyCheck {
        param([string]$Name, [scriptblock]$Check)
        Write-Host "  Checking $Name..."
        try {
            & $Check
        } catch {
            $FailedChecks.Add($Name)
            Write-Warning "Dependency check '$Name' FAILED: $($_.Exception.Message)"
        }
    }

    function Get-BlockReason {
        param(
            [System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert,
            [string]$StoreName,
            [datetime]$Cutoff
        )
        if ($EligibleStore -notcontains $StoreName) { "Store '$StoreName' is protected or not eligible" }
        if ($Cert.NotAfter -ge $Cutoff) {
            "Not expired for more than $GraceDays days (NotAfter $($Cert.NotAfter.ToString('yyyy-MM-dd')))"
        }

        $hasEku = $false
        foreach ($ext in $Cert.Extensions) {
            if ($ext -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]) {
                if ($ext.CertificateAuthority) { 'CA certificate' }
            }
            if (-not $Cert.HasPrivateKey) { continue }
            if ($ext -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
                $hasEku = $true
                foreach ($oid in $ext.EnhancedKeyUsages) {
                    $purpose = switch ($oid.Value) {
                        '1.3.6.1.4.1.311.10.3.4'   { 'EFS' }
                        '1.3.6.1.4.1.311.10.3.4.1' { 'EFS recovery' }
                        '1.3.6.1.4.1.311.21.6'     { 'Key recovery agent' }
                        '1.3.6.1.4.1.311.67.1.1'   { 'BitLocker' }
                        '1.3.6.1.4.1.311.67.1.2'   { 'BitLocker recovery' }
                        '1.3.6.1.4.1.311.80.1'     { 'Document encryption' }
                        '1.3.6.1.5.5.7.3.4'        { 'Secure email' }
                        '2.5.29.37.0'              { 'Any purpose' }
                    }
                    if ($purpose) { "Private key may be needed to decrypt old data ($purpose)" }
                }
            }
            if ($ext -is [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]) {
                if (($ext.KeyUsages -band [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DataEncipherment) -ne 0) {
                    'Private key may be needed to decrypt old data (DataEncipherment key usage)'
                }
            }
        }
        if ($Cert.HasPrivateKey -and -not $hasEku) {
            'Private key with no EKU restriction (any use possible); review manually'
        }
    }

    function Read-ArchiveHistory {
        param([string]$Root, [hashtable]$Wanted, [string]$Account)

        $backups = @{}   # "thumbprint|location|store" -> manifest entries
        $removed = @{}   # "thumbprint|location|store" -> $true when removal was confirmed
        foreach ($dir in @(Get-ChildItem -LiteralPath $Root -Directory)) {
            $folder = Join-Path $dir.FullName 'Backups'
            foreach ($fileName in @('manifest.csv', 'removed.csv')) {
                $csv = Join-Path $folder $fileName
                try {
                    if (-not (Test-Path -LiteralPath $csv)) { continue }
                    foreach ($entry in @(Import-Csv -LiteralPath $csv)) {
                        if (-not $Wanted.ContainsKey($entry.Thumbprint)) { continue }
                        if ($entry.ComputerName -ne $env:COMPUTERNAME) { continue }
                        if ($entry.StoreLocation -eq 'CurrentUser' -and $entry.BackedUpBy -ne $Account) { continue }
                        $key = '{0}|{1}|{2}' -f $entry.Thumbprint, $entry.StoreLocation, $entry.StoreName
                        if ($fileName -eq 'removed.csv') {
                            $removed[$key] = $true
                        } else {
                            if (-not $backups.ContainsKey($key)) {
                                $backups[$key] = New-Object 'System.Collections.Generic.List[object]'
                            }
                            $backups[$key].Add([pscustomobject]@{ Entry = $entry; Folder = $folder })
                        }
                    }
                } catch {
                    # Without history a restored certificate could be removed again, so fail closed
                    $FailedChecks.Add("Archive history ($csv)")
                    Write-Warning "Cannot read '$csv': $($_.Exception.Message)"
                }
            }
        }
        return @{ Backups = $backups; Removed = $removed }
    }

    function Find-VerifiedBackup {
        param($Candidates)
        foreach ($c in @($Candidates | Sort-Object -Property { $_.Entry.BackedUpAt } -Descending)) {
            try {
                $file = Join-Path $c.Folder (Split-Path -Leaf $c.Entry.BackupFile)
                if ((Test-Path -LiteralPath $file -PathType Leaf) -and
                    (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -eq $c.Entry.BackupSha256) {
                    return [pscustomobject]@{ Entry = $c.Entry; File = $file }
                }
            } catch {
                Write-Warning "Cannot verify a backup in '$($c.Folder)': $($_.Exception.Message)"
            }
        }
        return $null
    }

    function Protect-Folder {
        param([string]$Path)
        # Administrators and SYSTEM only
        & icacls.exe $Path /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Warning "Could not restrict permissions on '$Path'. Secure it manually." }
    }

    function Open-CertStore {
        param([string]$Location, [string]$Name, [string]$Mode)
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store(
            $Name, [System.Security.Cryptography.X509Certificates.StoreLocation]$Location)
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]"$Mode, OpenExistingOnly")
        return $store
    }

    function Backup-AndRemoveCertificate {
        param($Row, [string]$BackupDir, [string]$ManifestPath)

        $store = Open-CertStore -Location $Row.StoreLocation -Name $Row.StoreName -Mode 'ReadWrite'
        try {
            $found = $store.Certificates.Find('FindByThumbprint', $Row.Thumbprint, $false)
            if ($found.Count -eq 0) { throw 'Certificate is no longer present in the store.' }
            $cert = $found[0]

            $extension = 'cer'
            if ($cert.HasPrivateKey) { $extension = 'pfx' }
            $fileName = '{0}_{1}_{2}.{3}' -f $Row.StoreLocation, $Row.StoreName, $Row.Thumbprint, $extension
            $backupPath = Join-Path $BackupDir $fileName

            # 1. Export. A non-exportable private key throws here, so the certificate stays in place.
            if ($cert.HasPrivateKey) {
                $item = Get-Item -LiteralPath "Cert:\$($Row.StoreLocation)\$($Row.StoreName)\$($Row.Thumbprint)"
                $null = Export-PfxCertificate -Cert $item -FilePath $backupPath -Password $PfxPassword -ChainOption EndEntityCertOnly
                $check = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($backupPath, $PfxPassword)
            } else {
                [System.IO.File]::WriteAllBytes($backupPath, $cert.Export('Cert'))
                $check = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($backupPath)
            }

            # 2. Verify the backup by re-opening it
            try {
                if ($check.Thumbprint -ne $Row.Thumbprint) { throw 'Backup verification failed: thumbprint mismatch.' }
                if ($cert.HasPrivateKey -and -not $check.HasPrivateKey) { throw 'Backup verification failed: private key missing.' }
            } finally {
                $check.Reset()
            }

            # 3. Record in the manifest BEFORE removal, so an interrupted run is still restorable
            [pscustomobject]@{
                Thumbprint    = $Row.Thumbprint
                StoreLocation = $Row.StoreLocation
                StoreName     = $Row.StoreName
                Subject       = $cert.Subject
                Issuer        = $cert.Issuer
                FriendlyName  = $cert.FriendlyName
                NotAfter      = $cert.NotAfter.ToString('s')
                HasPrivateKey = $cert.HasPrivateKey
                BackupFile    = $fileName
                EncryptedPassword  = $(if ($cert.HasPrivateKey) { $EncryptedPassword } else { '' })
                RecoveryThumbprint = $(if ($cert.HasPrivateKey) { $RecoveryThumbprint } else { '' })
                BackupSha256  = (Get-FileHash -LiteralPath $backupPath -Algorithm SHA256).Hash
                ComputerName  = $env:COMPUTERNAME
                BackedUpBy    = [Security.Principal.WindowsIdentity]::GetCurrent().Name
                BackedUpAt    = (Get-Date).ToString('s')
            } | Export-Csv -LiteralPath $ManifestPath -Append -NoTypeInformation -Encoding UTF8
            $Row.BackupFile = $backupPath

            # 4. Remove and confirm
            $store.Remove($cert)
            $store.Close()
            $store = Open-CertStore -Location $Row.StoreLocation -Name $Row.StoreName -Mode 'ReadOnly'
            if ($store.Certificates.Find('FindByThumbprint', $Row.Thumbprint, $false).Count -gt 0) {
                throw 'Certificate is still present after the removal attempt.'
            }

            # 5. Record the confirmed removal, used by later runs
            [pscustomobject]@{
                Thumbprint    = $Row.Thumbprint
                StoreLocation = $Row.StoreLocation
                StoreName     = $Row.StoreName
                ComputerName  = $env:COMPUTERNAME
                BackedUpBy    = [Security.Principal.WindowsIdentity]::GetCurrent().Name
                RemovedAt     = (Get-Date).ToString('s')
            } | Export-Csv -LiteralPath (Join-Path $BackupDir 'removed.csv') -Append -NoTypeInformation -Encoding UTF8
        } finally {
            $store.Close()
        }
    }
}

process {
    if ($null -ne $Thumbprint) {
        foreach ($value in $Thumbprint) { $RawInput.Add($value) }
    }
}

end {
    trap {
        Write-Host "FATAL: $($_.Exception.Message)"
        exit 1
    }
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        throw 'Run this script in 64-bit PowerShell; a 32-bit session cannot see all registry dependencies.'
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($Archive -and -not $isAdmin) { throw '-Archive requires an elevated (Run as Administrator) session.' }
    if (-not $isAdmin) { Write-Warning 'Not elevated: results are indicative only.' }

    # Load the recovery certificate before doing any work, so a bad package fails immediately
    $recoveryKey = $null
    $RecoveryThumbprint = ''
    $EncryptedPassword = ''
    $PfxPassword = $null
    if ($RecoveryCertPath) {
        $RecoveryCertPath = (Resolve-Path -LiteralPath $RecoveryCertPath).ProviderPath
        $recoveryCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($RecoveryCertPath)
        $recoveryKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($recoveryCert)
        if ($null -eq $recoveryKey -or $recoveryKey.KeySize -lt 2048) {
            throw 'The recovery certificate must have an RSA public key of at least 2048 bits.'
        }
        $RecoveryThumbprint = $recoveryCert.Thumbprint
    }

    # --- 1. Collect input ---
    $excluded = @()
    if ($InputFile) {
        $InputFile = (Resolve-Path -LiteralPath $InputFile).ProviderPath
        $excluded += $InputFile
        if ([System.IO.Path]::GetExtension($InputFile) -ieq '.csv') {
            $rows = @(Import-Csv -LiteralPath $InputFile)
            if ($rows.Count -gt 0 -and $rows[0].PSObject.Properties.Name -notcontains 'Thumbprint') {
                throw "CSV '$InputFile' has no 'Thumbprint' column."
            }
            foreach ($r in $rows) { $RawInput.Add([string]$r.Thumbprint) }
        } else {
            foreach ($line in (Get-Content -LiteralPath $InputFile)) {
                if ($line.TrimStart().StartsWith('#')) { continue }
                foreach ($part in ($line -split '[,;]')) { $RawInput.Add($part) }
            }
        }
    }

    $results = New-Object 'System.Collections.Generic.List[object]'
    function New-ResultRow {
        param($Tp, $Status, $Reason, $Location = '', $Name = '', $Cert = $null)
        $subject = ''; $notAfter = ''; $hasKey = ''
        if ($null -ne $Cert) {
            $subject = $Cert.Subject
            $notAfter = $Cert.NotAfter.ToString('yyyy-MM-dd')
            $hasKey = $Cert.HasPrivateKey
        }
        [pscustomobject]@{
            Thumbprint = $Tp; StoreLocation = $Location; StoreName = $Name; Subject = $subject
            NotAfter = $notAfter; HasPrivateKey = $hasKey; Status = $Status; Reason = $Reason; BackupFile = ''
        }
    }

    $wanted = @{}
    $duplicates = 0
    foreach ($raw in $RawInput) {
        if ([string]::IsNullOrWhiteSpace($raw)) { continue }
        $tp = ConvertTo-CleanThumbprint -Value $raw
        if ($tp -notmatch '^[0-9A-F]{40}$') {
            $results.Add((New-ResultRow -Tp $raw -Status 'InvalidInput' -Reason 'Not a 40-character hexadecimal SHA-1 thumbprint'))
        } elseif ($wanted.ContainsKey($tp)) {
            $duplicates++
        } else {
            $wanted[$tp] = $false   # becomes $true when found in a store
        }
    }
    if ($wanted.Count -eq 0 -and $results.Count -eq 0) { throw 'No thumbprints supplied. Use -Thumbprint, -InputFile or the pipeline.' }
    Write-Host "Input: $($wanted.Count) unique thumbprints, $($results.Count) invalid, $duplicates duplicates."

    # --- 2. Prepare run folder ---
    $ArchiveRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ArchiveRoot).TrimEnd('\')
    foreach ($p in $ScanPath) {
        if ($p -and ($p.TrimEnd('\') + '\').StartsWith($ArchiveRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
            throw "ArchiveRoot '$ArchiveRoot' must not contain scan path '$p'. Use a dedicated folder."
        }
    }
    $excluded += $ArchiveRoot
    $isNewRoot = -not (Test-Path -LiteralPath $ArchiveRoot)
    $isDefaultRoot = $ArchiveRoot -ieq (Join-Path $env:ProgramData 'CertArchive')
    $runDir = Join-Path $ArchiveRoot ('{0}_{1}' -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmmss_fff'))
    $backupDir = Join-Path $runDir 'Backups'
    $null = New-Item -ItemType Directory -Path $backupDir -Force
    $manifestPath = Join-Path $backupDir 'manifest.csv'
    $resultPath = Join-Path $runDir 'Results.csv'

    if ($isAdmin -and ($isNewRoot -or $isDefaultRoot)) { Protect-Folder -Path $ArchiveRoot }
    if ($Archive) { Protect-Folder -Path $runDir }

    try {
        # --- 3. Index the stores once (fast even for thousands of thumbprints) ---
        $instances = New-Object 'System.Collections.Generic.List[object]'
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        foreach ($location in @('LocalMachine', 'CurrentUser')) {
            foreach ($storeName in @(Get-ChildItem -Path "Cert:\$location" | ForEach-Object { $_.PSChildName })) {
                $store = $null
                try {
                    $store = Open-CertStore -Location $location -Name $storeName -Mode 'ReadOnly'
                    foreach ($cert in $store.Certificates) {
                        $tp = $cert.Thumbprint.ToUpperInvariant()
                        if (-not $wanted.ContainsKey($tp)) { continue }
                        $wanted[$tp] = $true
                        $Lookup[$tp] = $tp
                        $Lookup[([BitConverter]::ToString($sha256.ComputeHash($cert.RawData)) -replace '-', '')] = $tp
                        $instances.Add([pscustomobject]@{ Thumbprint = $tp; Location = $location; Name = $storeName; Cert = $cert })
                    }
                } catch {
                    Write-Warning "Cannot read store $location\${storeName}: $($_.Exception.Message)"
                    if ($EligibleStore -contains $storeName) { $FailedChecks.Add("Store $location\$storeName") }
                } finally {
                    if ($null -ne $store) { $store.Close() }
                }
            }
        }
        # --- Compare with earlier runs ---
        $history = Read-ArchiveHistory -Root $ArchiveRoot -Wanted $wanted -Account $identity.Name
        $present = @{}
        foreach ($inst in $instances) { $present['{0}|{1}|{2}' -f $inst.Thumbprint, $inst.Location, $inst.Name] = $true }

        $archivedBefore = @{}
        foreach ($key in @($history.Backups.Keys)) {
            if ($present.ContainsKey($key)) { continue }
            $parts = $key -split '\|'
            $archivedBefore[$parts[0]] = $true
            $backup = Find-VerifiedBackup -Candidates $history.Backups[$key]
            if ($null -ne $backup) {
                $row = New-ResultRow -Tp $parts[0] -Status 'AlreadyArchived' -Location $parts[1] -Name $parts[2] `
                    -Reason "Archived on $($backup.Entry.BackedUpAt); backup verified. Nothing to do."
                $row.Subject = $backup.Entry.Subject
                $row.NotAfter = $backup.Entry.NotAfter
                $row.HasPrivateKey = $backup.Entry.HasPrivateKey
                $row.BackupFile = $backup.File
            } else {
                $row = New-ResultRow -Tp $parts[0] -Status 'BackupProblem' -Location $parts[1] -Name $parts[2] `
                    -Reason 'Archived earlier and no longer in the store, but no backup file passes verification'
            }
            $results.Add($row)
        }
        foreach ($tp in @($wanted.Keys)) {
            if (-not $wanted[$tp] -and -not $archivedBefore.ContainsKey($tp)) {
                $results.Add((New-ResultRow -Tp $tp -Status 'NotFound' `
                            -Reason 'Not in any readable store and no archive record on this computer. Nothing to do.'))
            }
        }

        # Check the certificates themselves first; the slow dependency scan runs only if needed
        $cutoff = (Get-Date).AddDays(-$GraceDays)
        $candidates = New-Object 'System.Collections.Generic.List[object]'
        foreach ($inst in $instances) {
            $key = '{0}|{1}|{2}' -f $inst.Thumbprint, $inst.Location, $inst.Name
            if (-not $ReArchive -and $history.Removed.ContainsKey($key)) {
                $results.Add((New-ResultRow -Tp $inst.Thumbprint -Status 'Reappeared' -Location $inst.Location -Name $inst.Name -Cert $inst.Cert `
                            -Reason 'Archived earlier but present again (restored or redeployed); left in place. Use -ReArchive to override.'))
                continue
            }
            $reasons = @(Get-BlockReason -Cert $inst.Cert -StoreName $inst.Name -Cutoff $cutoff)
            $candidates.Add([pscustomobject]@{ Instance = $inst; Reasons = $reasons })
        }
        $needScan = @($candidates | Where-Object { @($_.Reasons).Count -eq 0 }).Count -gt 0

        # --- 4. Collect dependencies once for all certificates ---
        if ($needScan) {
            Write-Host 'Running dependency checks...'

            Invoke-DependencyCheck -Name 'HTTP.sys bindings' -Check {
                $output = & netsh.exe http show sslcert
                if ($LASTEXITCODE -ne 0) { throw "netsh exited with code $LASTEXITCODE" }
                Search-Text -Text ($output -join "`n") -Source 'HTTP.sys SSL binding (netsh)'
            }

            Invoke-DependencyCheck -Name 'Registry (services, HTTP.sys, RDP, WinRM, SQL, software)' -Check {
                foreach ($path in @(
                        'SYSTEM\CurrentControlSet\Services',
                        'SYSTEM\CurrentControlSet\Control\Terminal Server',
                        'SYSTEM\CurrentControlSet\Control\SecurityProviders',
                        'SOFTWARE\Microsoft\Microsoft SQL Server',
                        'SOFTWARE\WOW6432Node\Microsoft\Microsoft SQL Server',
                        'SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN',
                        'SOFTWARE\Microsoft\ADFS',
                        'SOFTWARE\Microsoft\ExchangeServer',
                        'SOFTWARE\Microsoft\CCM',
                        'SOFTWARE\Microsoft\SMS')) {
                    Search-RegistryTree -Hive ([Microsoft.Win32.Registry]::LocalMachine) -SubPath $path
                }
                Search-RegistryTree -Hive ([Microsoft.Win32.Registry]::CurrentUser) -SubPath 'SOFTWARE'
            }

            Invoke-DependencyCheck -Name 'IIS and NPS configuration' -Check {
                foreach ($relative in @('System32\inetsrv\config\applicationHost.config', 'System32\ias\ias.xml')) {
                    $path = Join-Path $env:SystemRoot $relative
                    if (Test-Path -LiteralPath $path) {
                        Search-Text -Text ([System.IO.File]::ReadAllText($path)) -Source "File: $path" -Deep
                    }
                }
            }

            if (Get-Service -Name 'adfssrv' -ErrorAction SilentlyContinue) {
                Invoke-DependencyCheck -Name 'AD FS' -Check {
                    foreach ($a in @(Get-AdfsCertificate)) {
                        if ($a.Thumbprint) { Add-Dependency -Hash $a.Thumbprint -Source "AD FS ($($a.CertificateType))" }
                    }
                }
            }

            if (Get-Service -Name 'MSExchangeServiceHost', 'MSExchangeTransport' -ErrorAction SilentlyContinue) {
                Invoke-DependencyCheck -Name 'Exchange (run from Exchange Management Shell)' -Check {
                    foreach ($e in @(Get-ExchangeCertificate)) {
                        if ("$($e.Services)" -ne 'None') {
                            Add-Dependency -Hash $e.Thumbprint -Source "Exchange services: $($e.Services)"
                        }
                    }
                }
            }

            Invoke-DependencyCheck -Name 'application configuration files' -Check {
                Search-ConfigFiles -Root $ScanPath -ExcludePath $excluded
            }
        }

        # --- 5. Evaluate every remaining store instance ---
        foreach ($candidate in $candidates) {
            $inst = $candidate.Instance
            $reasons = @($candidate.Reasons)
            if ($Dependencies.ContainsKey($inst.Thumbprint)) {
                $reasons += 'Dependency: ' + ($Dependencies[$inst.Thumbprint] -join ' | ')
            }
            if ($FailedChecks.Count -gt 0) {
                $reasons += 'Cannot prove safe; failed check(s): ' + ($FailedChecks -join ', ')
            }
            $status = 'SafeToArchive'
            if ($reasons.Count -gt 0) { $status = 'Blocked' }
            $results.Add((New-ResultRow -Tp $inst.Thumbprint -Status $status -Reason (@($reasons | Select-Object -Unique) -join '; ') `
                        -Location $inst.Location -Name $inst.Name -Cert $inst.Cert))
        }

        # --- 6. Archive ---
        $safe = @($results | Where-Object { $_.Status -eq 'SafeToArchive' })
        if ($Archive -and $safe.Count -gt 0) {
            if ($null -ne $recoveryKey) {
                # Random password per run, stored only in encrypted form
                $bytes = New-Object byte[] 32
                [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
                $plain = [Convert]::ToBase64String($bytes)
                $PfxPassword = ConvertTo-SecureString -String $plain -AsPlainText -Force
                $EncryptedPassword = [Convert]::ToBase64String($recoveryKey.Encrypt(
                        [System.Text.Encoding]::UTF8.GetBytes($plain),
                        [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA1))
                $plain = $null
            }

            $done = 0
            foreach ($row in $safe) {
                $done++
                Write-Progress -Activity 'Archiving certificates' -Status "$done of $($safe.Count)" `
                    -PercentComplete (100 * $done / $safe.Count)
                if ($row.HasPrivateKey -eq $true -and $null -eq $recoveryKey) {
                    $row.Status = 'Error'
                    $row.Reason = 'Has a private key but -RecoveryCertPath was not supplied; not removed'
                    continue
                }
                try {
                    Backup-AndRemoveCertificate -Row $row -BackupDir $backupDir -ManifestPath $manifestPath
                    $row.Status = 'Archived'
                    $row.Reason = 'Backup verified; certificate removed from store'
                } catch {
                    $row.Status = 'Error'
                    $row.Reason = $_.Exception.Message
                    # A permanent condition, not a run failure (matches English error text)
                    if ($row.Reason -match 'non-exportable|not valid for use in specified state') {
                        $row.Status = 'Blocked'
                        $row.Reason = "Private key cannot be exported; left in place. $($row.Reason)"
                    }
                }
            }
            Write-Progress -Activity 'Archiving certificates' -Completed
        }
    } finally {
        # Written even if the run is interrupted
        $results | Export-Csv -LiteralPath $resultPath -NoTypeInformation -Encoding UTF8
        if ($ScanGaps.Count -gt 0) {
            $ScanGaps | Export-Csv -LiteralPath (Join-Path $runDir 'ScanGaps.csv') -NoTypeInformation -Encoding UTF8
        }
    }

    # --- 7. Summary ---
    $results | Group-Object -Property Status | Sort-Object Name | Format-Table Name, Count -AutoSize | Out-Host
    Write-Host "Results  : $resultPath"
    if (Test-Path -LiteralPath $manifestPath) { Write-Host "Manifest : $manifestPath" }
    if ($ScanGaps.Count -gt 0) {
        Write-Warning "$($ScanGaps.Count) locations could not be scanned. Review ScanGaps.csv in '$runDir' before relying on the results."
    }
    $pending = @($results | Where-Object { @('SafeToArchive', 'Error', 'BackupProblem') -contains $_.Status }).Count
    $archivedNow = @($results | Where-Object { $_.Status -eq 'Archived' }).Count
    if ($pending -eq 0 -and $archivedNow -eq 0 -and $FailedChecks.Count -eq 0) {
        Write-Host 'Nothing to archive in this run. See Results.csv for the status of each thumbprint.'
    }
    if (-not $Archive) { Write-Host 'REPORT ONLY: nothing was removed. Re-run with -Archive to archive SafeToArchive certificates.' }

    if ($FailedChecks.Count -gt 0) { exit 3 }
    if (@($results | Where-Object { @('Error', 'BackupProblem') -contains $_.Status }).Count -gt 0) { exit 2 }
    exit 0
}
