# Expired Doesn't Mean Unused: Cleaning Up Certificates Across 2,500+ Servers Without Breaking Production

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![PowerShell 5.1](https://img.shields.io/badge/PowerShell-5.1-5391FE)
![Platform: Windows Server](https://img.shields.io/badge/platform-Windows%20Server-0078D4)

**Read it as a web page:** https://github.com/mrezwanulbari/expired-certificate-cleanup

Every large Windows estate has the same quiet problem. Certificates pile up in the machine stores, long expired, and nobody can say with confidence which ones still matter. This write-up explains why that happens, why it is more dangerous than it looks, and the approach I took to get visibility and start removing unused certificates safely across an environment of more than 2,500 servers running critical services.

The tooling from this work is in this repository:

| File | What it does |
|---|---|
| `src/Invoke-CertArchive.ps1` | Takes thumbprints, checks each one against a set of safety rules, and archives it only if every rule passes |
| `src/Deploy-CertArchive.ps1` | Unattended launcher for SCCM, Intune or GPO |
| `src/Restore-ArchivedCert.ps1` | Puts an archived certificate back, with a hash check |
| `docs/DEPLOYMENT.md` | Packaging, rollout and restore steps |
| `examples/` | A sample thumbprint list and a sample results file, with made-up data |

---

## The problem

### Expired certificates are not the same as unused certificates

The obvious fix is to delete everything that has expired. That is how outages happen.

An expired certificate can still be:

- Bound to an IIS site, an HTTP.sys listener, or the RDP or WinRM service. The service often keeps running on an expired certificate, and clients just complain.
- Referenced by thumbprint in an application config file, a SQL Server setting, or a service registry key.
- The only way to decrypt old data. EFS files, S/MIME mail and recovery certificates need the private key long after the certificate has expired.

Removing one of these does not fail loudly. It fails on the next restart, the next failover, or the day someone needs an old file.

### Why this is hard in every company

1. **Nobody owns the stores.** Certificates are requested by app teams, web teams, network teams and contractors. When they leave, the certificates stay.
2. **There is no single record of use.** Windows tells you what is in a store. It does not tell you what is using it. That knowledge sits in IIS bindings, registry values, config files and people's heads.
3. **Thumbprints get copied everywhere.** The same certificate can be referenced in a binding, a config file and a script, each owned by a different team.
4. **Scale hides the risk.** With a handful of servers, you can check by hand. With thousands, manual review stops happening, so the stores only grow.
5. **Deleting is irreversible in practice.** Few teams keep a copy before they delete. Once a certificate and its key are gone, there is nothing to put back.
6. **The cost is uneven.** Keeping an expired certificate costs nothing today. Removing the wrong one costs an incident. So people leave them.

The result is stores full of noise. Real expiry problems get lost among hundreds of dead entries, audit findings repeat every year, and the next expiring certificate that does matter is harder to spot.

---

## What I set out to do

Three goals, in this order:

1. **See everything.** Get a trustworthy inventory of what is in the stores and what depends on it.
2. **Prove safety before touching anything.** A certificate is removed only when the evidence says it is unused, and a failed check blocks removal instead of being ignored.
3. **Make every removal reversible.** If a team needs a certificate back, they can restore it, including the private key.

---

## The approach

```mermaid
flowchart TD
    A[Thumbprints in: file, CSV or pipeline] --> B[Clean and de-duplicate]
    B --> C[Read certificate stores once]
    C --> D{Archived by an earlier run?}
    D -- Yes, backup verifies --> E[AlreadyArchived: nothing to do]
    D -- Restored since --> F[Reappeared: leave in place]
    D -- No --> G[Check dependencies: HTTP.sys, IIS, registry, NPS, AD FS, Exchange, config files]
    G --> H{All safety rules pass and all checks completed?}
    H -- No --> I[Blocked: leave in place]
    H -- Yes, report-only --> J[SafeToArchive]
    H -- Yes, -Archive --> K[Export backup]
    K --> L[Verify backup and write manifest]
    L --> M[Remove from store and record removal]
    M --> N[Archived]
```

### 1. Inventory first, with report-only as the default

The script runs in report mode unless `-Archive` is passed. The first pass across any group of servers changes nothing. It produces a CSV showing, for each thumbprint, whether it was found, where, when it expired, whether it has a private key, and why it was or was not considered safe.

This gave app owners something concrete to review before any removal was scheduled.

### 2. Thumbprint in, decision out

The input is a list of thumbprints, one per line or in a CSV. It handles thousands of entries in one run. The stores are read once and indexed, and dependencies are collected once and matched against the whole list, so the run time does not grow with the number of thumbprints.

Input is cleaned before use. Spaces, colons and the invisible characters that come along when you copy from the certificate console are stripped, duplicates are dropped, and anything that is not a valid thumbprint is reported as such.

### 3. Safety rules

A certificate is eligible only if all of these are true:

- It is in an eligible store (Personal or WebHosting). Root, intermediate and trust stores are never touched.
- It expired more than a set number of days ago (30 by default).
- It is not a CA certificate.
- If it has a private key, it is not one that could be needed to decrypt data (EFS, key recovery, BitLocker, S/MIME, or no usage restriction at all).
- No reference to it was found in any of the places the script looks.
- Every mandatory check completed.

The last rule matters most. If a check cannot run, for example the registry cannot be read or `netsh` returns an error, the script does not guess. Nothing is archived on that run and it exits with a distinct code.

### 4. Where the script looks for dependencies

- HTTP.sys SSL bindings
- IIS bindings, by searching `applicationHost.config`
- The registry: services, Remote Desktop, WinRM, SQL Server and installed software, including binary values
- NPS configuration
- AD FS and Exchange certificate assignments, when those roles are present
- Configuration and script files under the application folders (`.config`, `.json`, `.xml`, `.yml`, `.ini`, `.ps1` and similar)

Anything it could not read, such as an access-denied folder, a junction or an oversized file, is written to a separate `ScanGaps.csv` so the gaps are visible instead of silent.

### 5. Back up, verify, then remove

For each eligible certificate:

1. Export it. Certificates with a private key go to a `.pfx`, and the others to a `.cer`.
2. Open the backup again and confirm the thumbprint matches and the key is present.
3. Write a manifest entry with the backup's SHA-256 hash.
4. Remove the certificate from the store.
5. Check that it is gone, and record the removal.

If any step fails, the certificate stays where it is. A key that cannot be exported is left in place and reported as blocked, not forced.

The PFX password is random for each run and is stored only in encrypted form, using a public recovery certificate. The private half of that recovery certificate stays in the team vault and never goes to the servers. This is what allowed the script to run unattended without leaving a readable password anywhere.

### 6. Safe to run again

Deployment tools run things more than once, so the script is built for that. On a second run it reads earlier manifests and reports each thumbprint as one of:

| Status | Meaning |
|---|---|
| `AlreadyArchived` | Removed earlier, backup checked again, nothing to do |
| `NotFound` | Not on this server and never archived here |
| `Reappeared` | Archived earlier but present again, so someone restored it. It is left alone |
| `BackupProblem` | Archived earlier but the backup is missing or changed. This is the only rerun case that raises an error |

`Reappeared` is there for a specific reason. Without it, a certificate a team restored on Monday would be removed again by the next scheduled run.

### 7. Rolling it out at scale

The launcher runs under SCCM, an Intune Win32 app or a GPO startup script. It restarts itself in 64-bit PowerShell when the deployment tool starts a 32-bit host, writes a log, and returns the exit code. On success it sets a registry value holding the hash of the thumbprint list, which works as a detection rule. Changing the list changes the hash, so the next deployment runs again.

Exit codes are simple: 0 for completed (including nothing to do), 1 for a fatal error, 2 for an archive or backup failure, and 3 when a mandatory check failed.

### 8. Restoring

`Restore-ArchivedCert.ps1` reads the manifest, checks the backup file against its recorded hash, decrypts the password with the recovery certificate, and imports the certificate back into the original store. It supports `-WhatIf`, so a restore can be previewed first.

---

## How I ran it

1. Collected the thumbprints from the inventory and grouped them by owner.
2. Ran report-only across a pilot group and reviewed every `Blocked` and `ScanGaps` entry with the app owners.
3. Tested the full cycle on a non-production server: archive, rerun, restore, rerun again.
4. Archived the clean results in waves, starting with the lowest-risk servers, and kept the manifests off the servers as well.
5. Fed what the reviews turned up back into the dependency checks.

### Results

> Fill in with your own numbers before publishing.

| Measure | Value |
|---|---|
| Servers in scope | 2,500+ |
| Thumbprints evaluated | |
| Archived | |
| Blocked (dependency found) | |
| Blocked (private key rules) | |
| Restores needed | |
| Incidents caused | |

---

## What this does not solve

I would rather say this up front than have someone find it later.

- **Detection is by thumbprint.** An application that picks a certificate by subject name or friendly name will not show up as a dependency.
- **Dependencies outside the machine are invisible.** Load balancers, appliances, databases on other hosts and cloud services that hold a copy of the same certificate are not checked.
- **Running as SYSTEM has limits.** User certificate stores and user registry hives belong to SYSTEM, not to the people who use the server. AD FS and Exchange servers may need a manual run under an account with the right role.
- **Private key permissions are not restored.** After a restore, any special access, such as for an app pool identity, has to be set again.
- **"Safe" means no evidence of use.** It does not mean proof of non-use. The grace period, the owner review and the backups exist for that reason.

---

## Lessons

- Make the safe path the easy one. A report-only default and a backup that cannot be skipped did more for confidence than any amount of caution in a runbook.
- Let a failed check stop the run. A script that quietly carries on after a failed dependency check is not safe, whatever its output says.
- Make reruns boring. If running it twice causes anything more than a line saying "already done", people will stop trusting it.
- Visibility comes before cleanup. Once teams could see their own certificates, ownership questions that had been avoided for years started getting answered.

---

## Using the scripts

Report only:

```powershell
.\src\Invoke-CertArchive.ps1 -InputFile .\thumbprints.txt
```

Archive:

```powershell
.\src\Invoke-CertArchive.ps1 -InputFile .\thumbprints.txt -Archive -RecoveryCertPath .\CertArchiveRecovery.cer
```

Restore (preview first):

```powershell
.\src\Restore-ArchivedCert.ps1 -ManifestPath "<run folder>\Backups\manifest.csv" -Thumbprint <thumbprint> -WhatIf
```

Requirements: Windows PowerShell 5.1, an elevated 64-bit session for `-Archive`. See [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) for packaging and rollout.

**Test on a non-production server before using this anywhere that matters.** Check the full cycle yourself: archive, rerun, restore, and confirm the private key works.

---

## Repository topics

Suggested GitHub topics: `certificate-management`, `expired-certificates`, `certificate-lifecycle`, `powershell`, `windows-server`, `pki`, `sccm`, `intune`, `group-policy`, `iis`, `security-automation`, `devsecops`, `certificate-store`, `cybersecurity`.

## Author

Shakil Md. Rezwanul Bari, Cybersecurity Engineer. Questions and improvements are welcome through issues and pull requests.
