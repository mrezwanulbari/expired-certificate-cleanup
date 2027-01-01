# Certificate archive: deployment guide

> **Do not deploy archival to production yet.** Static review found scan gaps that do not block removal, post-removal errors without automatic rollback, and an interruption window in removal history. See [Validation status](../README.md#validation-status). The commands below document the intended workflow; validate fixes and the full archive/restore cycle on non-production Windows hosts before enabling `-Archive`.

## Package contents

Build the package folder by copying the three scripts from `src/` and adding your own list and recovery certificate (both are blocked by `.gitignore` on purpose):

| File | Purpose |
|---|---|
| `Deploy-CertArchive.ps1` | Launcher that SCCM, Intune or GPO runs |
| `Invoke-CertArchive.ps1` | Validation and archiving |
| `thumbprints.txt` | One thumbprint per line |
| `CertArchiveRecovery.cer` | Public recovery certificate (created below) |

Keep `Restore-ArchivedCert.ps1` with the team. Anyone who can write to the package folder can run code as SYSTEM, so restrict write access to administrators.

## One-time setup: recovery certificate

Run on a secure admin workstation, not on a target server.

```powershell
$c = New-SelfSignedCertificate -Type DocumentEncryptionCert -Subject 'CN=CertArchive Recovery' `
    -KeyUsage KeyEncipherment, DataEncipherment -KeyAlgorithm RSA -KeyLength 3072 `
    -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(10) -CertStoreLocation Cert:\CurrentUser\My
Export-Certificate -Cert $c -FilePath .\CertArchiveRecovery.cer
Export-PfxCertificate -Cert $c -FilePath .\CertArchiveRecovery-PRIVATE.pfx `
    -Password (Read-Host 'Password' -AsSecureString)
```

Store the private PFX and its password in the team vault. **Never put the private PFX in the package.** If it is lost, archived private keys cannot be restored from these backups.

## Commands

Report only (removes nothing). Use this first:

```
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Deploy-CertArchive.ps1
```

Archive:

```
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Deploy-CertArchive.ps1 -Archive
```

## Detection value (SCCM and Intune)

After a successful archive run:

- Key: `HKEY_LOCAL_MACHINE\SOFTWARE\CertArchive`
- Value: `LastSuccessfulListSha256` (string)
- Expected: output of `(Get-FileHash .\thumbprints.txt -Algorithm SHA256).Hash`
- Use the 64-bit registry view (do not select the 32-bit application option).

A new thumbprint list has a new hash, so update the detection rule and the deployment runs again.
"Successful" means the run returned code 0, not that every certificate was archived or all dependency locations were scanned. Some certificates may still be `Blocked`, and `ScanGaps.csv` may contain unreadable or skipped locations. Do not use this hash alone as proof of remediation.

## SCCM

1. Create an Application (script installer) or a Package and Program with the files as content.
2. Use the archive command above. Run with administrative rights, whether or not a user is logged on.
3. For an Application, add the registry detection rule.
4. For recurring verification, use a Package with a recurring schedule and "Always rerun".

## Intune

1. Package the folder as a Win32 app (`.intunewin`). Platform scripts upload only one file.
2. Install command: the archive command above. Install behavior: System.
3. Uninstall command: `cmd.exe /c exit 0`
4. Add the registry detection rule.

## GPO

1. Copy the folder to a share that Domain Computers can read and only administrators can change.
2. Computer Configuration > Policies > Windows Settings > Scripts > Startup. Add program `powershell.exe` with parameters:
   `-NoProfile -ExecutionPolicy Bypass -File "\\server\share\CertArchive\Deploy-CertArchive.ps1" -Archive`
3. Startup scripts have a maximum wait time (10 minutes by default). Time a report run first. If it is close, use a scheduled task running as SYSTEM.

## Results

Each run writes `C:\ProgramData\CertArchive\<computer>_<time>\Results.csv`. Logs are in `C:\ProgramData\CertArchive\Logs`.

| Status | Meaning | Fails the run? |
|---|---|---|
| `Archived` | Backed up and removed in this run | No |
| `AlreadyArchived` | Removed earlier; backup verified again | No |
| `NotFound` | Not on this computer, no archive record | No |
| `Reappeared` | Archived earlier, present again; left in place | No |
| `Blocked` | Not safe, or key not exportable | No |
| `InvalidInput` | Not a valid thumbprint | No |
| `SafeToArchive` | Report mode only | No |
| `BackupProblem` | Archived earlier; backup missing or altered | Yes |
| `Error` | Archiving failed | Yes |

| Exit code | Meaning |
|---|---|
| 0 | Completed, including nothing to do |
| 1 | Fatal error (missing file, not elevated, bad recovery certificate) |
| 2 | `Error` or `BackupProblem` present |
| 3 | A top-level mandatory check failed; no eligible certificate is archived on that run. Not all scan gaps currently trigger this code. |

**Before trusting results:** review `ScanGaps.csv` and `Results.csv` together. A zero exit code can coexist with unscanned locations, and an `Error` row after a removal attempt does not guarantee the certificate remains in the store. Inspect both the store and backup before retrying.

Do not delete or move run folders on the server: later runs use them to recognize archived certificates. Copy them elsewhere for safekeeping. If they are removed, those certificates show as `NotFound`.

## Restore

On the affected server, in an elevated session:

1. Import the private recovery PFX into `Cert:\LocalMachine\My`.
2. `.\Restore-ArchivedCert.ps1 -ManifestPath "<run folder>\Backups\manifest.csv" -Thumbprint <thumbprint>`
3. Reapply private key permissions if an application needs them.
4. Remove the recovery certificate and its key:
   `Remove-Item Cert:\LocalMachine\My\<recovery thumbprint> -DeleteKey`

## Limits when running as SYSTEM

- `CurrentUser` stores and `HKCU` are those of SYSTEM. Other users' stores and profiles are not checked.
- AD FS and Exchange servers are likely to exit with code 3 because their cmdlets may not work as SYSTEM. Run those manually with an account that has the required role.
- Applications that select certificates by subject or friendly name are not detected.
