#Requires -Version 5.1
<#
.SYNOPSIS
    Unattended launcher for Invoke-CertArchive.ps1 (SCCM, Intune Win32 app, GPO startup script).

.DESCRIPTION
    Keep these files in the same folder:
      Deploy-CertArchive.ps1, Invoke-CertArchive.ps1, thumbprints.txt, CertArchiveRecovery.cer
    Report only unless -Archive is supplied. Must run as SYSTEM or an elevated administrator.

    On a successful -Archive run it sets HKLM\SOFTWARE\CertArchive\LastSuccessfulListSha256 to the
    SHA-256 of the thumbprint list, for use as an SCCM or Intune detection rule. "Successful" means
    the run completed; blocked certificates are still listed in Results.csv.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Deploy-CertArchive.ps1 -Archive
#>
[CmdletBinding()]
param(
    [switch]$Archive,
    [string]$InputFile,
    [string]$RecoveryCertPath,
    [string]$ArchiveRoot,
    [int]$GraceDays = 30
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    # SCCM and Intune can start a 32-bit host; restart in 64-bit PowerShell
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        $native = Join-Path $env:SystemRoot 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
        $forward = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
        foreach ($p in $PSBoundParameters.GetEnumerator()) {
            if ($p.Value -is [switch]) {
                if ($p.Value.IsPresent) { $forward += "-$($p.Key)" }
            } else {
                $forward += "-$($p.Key)"
                $forward += [string]$p.Value
            }
        }
        & $native @forward
        exit $LASTEXITCODE
    }

    if (-not $InputFile) { $InputFile = Join-Path $PSScriptRoot 'thumbprints.txt' }
    if (-not $RecoveryCertPath) { $RecoveryCertPath = Join-Path $PSScriptRoot 'CertArchiveRecovery.cer' }
    if (-not $ArchiveRoot) { $ArchiveRoot = Join-Path $env:ProgramData 'CertArchive' }
    $main = Join-Path $PSScriptRoot 'Invoke-CertArchive.ps1'

    $required = @($main, $InputFile)
    if ($Archive) { $required += $RecoveryCertPath }
    foreach ($file in $required) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Required file not found: $file" }
    }

    $logDir = Join-Path $ArchiveRoot 'Logs'
    $null = New-Item -ItemType Directory -Path $logDir -Force
    $log = Join-Path $logDir ('Deploy_{0}.log' -f (Get-Date -Format 'yyyyMMdd_HHmmss_fff'))

    $arguments = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $main,
                   '-InputFile', $InputFile, '-ArchiveRoot', $ArchiveRoot, '-GraceDays', $GraceDays)
    if ($Archive) { $arguments += @('-Archive', '-RecoveryCertPath', $RecoveryCertPath) }

    # Child process, so the exit code of the main script is returned reliably
    $ErrorActionPreference = 'Continue'
    $output = & (Join-Path $PSHOME 'powershell.exe') @arguments 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'

    @($output) + "Exit code: $code" | Set-Content -LiteralPath $log -Encoding UTF8
    $output

    if ($Archive -and $code -eq 0) {
        $regPath = 'HKLM:\SOFTWARE\CertArchive'
        if (-not (Test-Path -LiteralPath $regPath)) { $null = New-Item -Path $regPath -Force }
        Set-ItemProperty -LiteralPath $regPath -Name 'LastSuccessfulListSha256' `
            -Value (Get-FileHash -LiteralPath $InputFile -Algorithm SHA256).Hash
        Set-ItemProperty -LiteralPath $regPath -Name 'LastSuccessfulRun' -Value (Get-Date).ToString('s')
    }
    exit $code
} catch {
    Write-Output "FATAL: $($_.Exception.Message)"
    exit 1
}
