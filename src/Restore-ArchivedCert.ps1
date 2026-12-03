#Requires -Version 5.1
<#
.SYNOPSIS
    Restores certificates archived by Invoke-CertArchive.ps1.

.PARAMETER ManifestPath
    Path to the manifest.csv inside a run folder's Backups directory.

.PARAMETER PfxPassword
    Only for backups that have no encrypted password in the manifest. Normally the password is decrypted
    with the recovery certificate, whose private key must be in CurrentUser\My or LocalMachine\My.

.PARAMETER Thumbprint
    Thumbprints to restore. Use -All to restore everything in the manifest.

.EXAMPLE
    .\Restore-ArchivedCert.ps1 -ManifestPath E:\CertArchive\SRV01_...\Backups\manifest.csv -Thumbprint <thumbprint> -WhatIf

.EXAMPLE
    .\Restore-ArchivedCert.ps1 -ManifestPath E:\CertArchive\SRV01_...\Backups\manifest.csv -All
#>
[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'ById')]
param(
    [Parameter(Mandatory = $true)][string]$ManifestPath,
    [Parameter(Mandatory = $true, ParameterSetName = 'ById')][string[]]$Thumbprint,
    [Parameter(Mandatory = $true, ParameterSetName = 'All')][switch]$All,
    [securestring]$PfxPassword
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ManifestPath = (Resolve-Path -LiteralPath $ManifestPath).ProviderPath
$backupDir = Split-Path -Parent $ManifestPath
$rows = @(Import-Csv -LiteralPath $ManifestPath)
$results = New-Object 'System.Collections.Generic.List[object]'

if (-not $All) {
    $wanted = @{}
    foreach ($t in $Thumbprint) {
        $clean = ($t -replace '[\s:\-"''\p{Cf}]', '').ToUpperInvariant()
        if ($clean) { $wanted[$clean] = $true }
    }
    $rows = @($rows | Where-Object { $wanted.ContainsKey($_.Thumbprint) })
    $inManifest = @{}
    foreach ($r in $rows) { $inManifest[$r.Thumbprint] = $true }
    foreach ($t in @($wanted.Keys)) {
        if (-not $inManifest.ContainsKey($t)) {
            $results.Add([pscustomobject]@{ Thumbprint = $t; Store = ''; Status = 'NotInManifest'; Detail = '' })
        }
    }
}

function Get-BackupPassword {
    param($Row)
    $columns = $Row.PSObject.Properties.Name
    if ($columns -contains 'EncryptedPassword' -and $Row.EncryptedPassword) {
        foreach ($location in @('CurrentUser', 'LocalMachine')) {
            $path = "Cert:\$location\My\$($Row.RecoveryThumbprint)"
            if (-not (Test-Path -LiteralPath $path)) { continue }
            $cert = Get-Item -LiteralPath $path
            if (-not $cert.HasPrivateKey) { continue }
            $key = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
            $bytes = $key.Decrypt([Convert]::FromBase64String($Row.EncryptedPassword),
                [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA1)
            return (ConvertTo-SecureString -String ([System.Text.Encoding]::UTF8.GetString($bytes)) -AsPlainText -Force)
        }
        throw "Recovery certificate $($Row.RecoveryThumbprint) with its private key was not found."
    }
    if ($null -eq $PfxPassword) { throw 'This backup needs -PfxPassword.' }
    return $PfxPassword
}

foreach ($row in $rows) {
    $target = "Cert:\$($row.StoreLocation)\$($row.StoreName)"
    $status = 'Error'
    $detail = ''
    try {
        if (@('LocalMachine', 'CurrentUser') -notcontains $row.StoreLocation -or
            @('My', 'WebHosting') -notcontains $row.StoreName -or
            $row.Thumbprint -notmatch '^[0-9A-F]{40}$') {
            throw 'Manifest row has an unexpected store or thumbprint.'
        }
        $certPath = "$target\$($row.Thumbprint)"
        if (Test-Path -LiteralPath $certPath) {
            $status = 'AlreadyPresent'
        } else {
            $file = Join-Path $backupDir (Split-Path -Leaf $row.BackupFile)
            if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $row.BackupSha256) {
                throw 'Backup file hash does not match the manifest; file may be damaged or altered.'
            }
            if ($PSCmdlet.ShouldProcess($certPath, "Restore from $file")) {
                if ($file -like '*.pfx') {
                    $password = Get-BackupPassword -Row $row
                    $null = Import-PfxCertificate -FilePath $file -CertStoreLocation $target -Password $password -Exportable
                } else {
                    $null = Import-Certificate -FilePath $file -CertStoreLocation $target
                }
                $restored = Get-Item -LiteralPath $certPath
                if ($row.HasPrivateKey -eq 'True' -and -not $restored.HasPrivateKey) {
                    throw 'Certificate restored without its private key.'
                }
                if ($row.FriendlyName -and $restored.FriendlyName -ne $row.FriendlyName) {
                    try { $restored.FriendlyName = $row.FriendlyName }
                    catch { $detail = "Restored, but friendly name not set: $($_.Exception.Message)" }
                }
                $status = 'Restored'
            } else {
                $status = 'Skipped'
            }
        }
    } catch {
        $detail = $_.Exception.Message
    }
    $results.Add([pscustomobject]@{ Thumbprint = $row.Thumbprint; Store = $target; Status = $status; Detail = $detail })
}

$logPath = Join-Path $backupDir ('RestoreResults_{0}.csv' -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
if (-not $WhatIfPreference) {
    $results | Export-Csv -LiteralPath $logPath -NoTypeInformation -Encoding UTF8
    Write-Host "Restore log: $logPath"
}
$results | Format-Table -AutoSize -Wrap | Out-Host

if (@($results | Where-Object { $_.Status -eq 'Error' }).Count -gt 0) { exit 2 }
exit 0
