# Expired Doesn't Mean Unused: A Certificate Cleanup Case Study at 2,500+ Servers

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![PowerShell 5.1](https://img.shields.io/badge/PowerShell-5.1-5391FE)
![Platform: Windows Server](https://img.shields.io/badge/platform-Windows%20Server-0078D4)

**Read it as a web page:** https://mrezwanulbari.github.io/expired-certificate-cleanup

> **Operational status:** Do not use `-Archive` in production based on this case study. Static review identified gaps in scan-failure handling, post-removal recovery, and interrupted-run history. See [Validation status](#validation-status) and the [deployment guide](docs/DEPLOYMENT.md). Report-only output is not proof that a certificate is unused.

**Explore:** [Problem](#the-problem) · [Approach](#the-approach) · [Validation status](#validation-status) · [Validation plan](docs/VALIDATION.md) · [Limitations](#what-this-does-not-solve) · [Deployment guide](docs/DEPLOYMENT.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

This case study describes certificate inventory and cleanup challenges in a Windows environment reported to include more than 2,500 servers. Expiry alone does not establish whether a certificate is unused. The repository contains PowerShell tooling intended to gather dependency evidence and support backup/restore workflows; production archival is not recommended until the validation gaps below are resolved.

The repository includes the following tooling and supporting materials:

| File | What it does |
|---|---|
| `src/Invoke-CertArchive.ps1` | Evaluates thumbprints against configured checks and supports report-only or archive mode; see validation warnings before relying on archive mode |
| `src/Deploy-CertArchive.ps1` | Unattended launcher for SCCM, Intune or GPO |
| `src/Restore-ArchivedCert.ps1` | Implements a manifest-driven restore flow with backup hash checking; runtime behavior needs non-production validation |
| `docs/DEPLOYMENT.md` | Packaging, rollout and restore steps |
| `examples/` | A sample thumbprint list and a sample results file, with made-up data |

---

## The problem

### Expired certificates are not the same as unused certificates

A certificate's expiration date alone does not establish that it is safe to remove; dependencies and historical decryption needs may remain.

An expired certificate can still be:

- Bound to an IIS site, an HTTP.sys listener, or the RDP or WinRM service. The service often keeps running on an expired certificate, and clients just complain.
- Referenced by thumbprint in an application config file, a SQL Server setting, or a service registry key.
- The only way to decrypt old data. EFS files, S/MIME mail and recovery certificates need the private key long after the certificate has expired.

Removing a certificate that still has a dependency can cause problems later, such as during a restart, failover, or historical data-recovery task.

### Why this is hard in every company

1. **Nobody owns the stores.** Certificates are requested by app teams, web teams, network teams and contractors. When they leave, the certificates stay.
2. **There is no single record of use.** Windows tells you what is in a store. It does not tell you what is using it. That knowledge sits in IIS bindings, registry values, config files and people's heads.
3. **Thumbprints get copied everywhere.** The same certificate can be referenced in a binding, a config file and a script, each owned by a different team.
4. **Scale hides the risk.** With a handful of servers, you can check by hand. With thousands, manual review stops happening, so the stores only grow.
5. **Deleting is irreversible in practice.** Few teams keep a copy before they delete. Once a certificate and its key are gone, there is nothing to put back.
6. **The cost is uneven.** Keeping an expired certificate costs nothing today. Removing the wrong one costs an incident. So people leave them.

At scale, stale entries can make inventory and ownership review harder, while renewal and cleanup work compete for operator attention.

---

## What I set out to do

Three goals, in this order:

1. **See everything.** Get a trustworthy inventory of what is in the stores and what depends on it.
2. **Reduce risk before touching anything.** The intended design checks dependencies and requires a verified backup; current static-review findings mean these controls are not yet sufficient for production archival.
3. **Provide a restore path.** The repository includes a restore script, but restore behavior and private-key permissions require non-production Windows validation.

---

## The approach

```mermaid
flowchart TD
    A[Thumbprint input: file, CSV, or pipeline] --> B[Normalize and de-duplicate]
    B --> C[Index eligible certificate stores]
    C --> D[Check prior manifests and removal records]
    D --> E{Previously archived and backup verifies?}
    E -- Yes --> E1[AlreadyArchived: no change]
    E -- Backup missing or changed --> E2[BackupProblem: stop and investigate]
    E -- No prior archive --> F[Run dependency checks: HTTP.sys, IIS, registry, roles, config paths]
    F --> G{Any dependency found?}
    G -- Yes --> G1[Blocked: leave certificate in place]
    G -- No --> H{Any required check failed or scan gap recorded?}
    H -- Yes --> H1[Review incomplete scan: do not archive]
    H -- No --> I{Eligibility rules pass?}
    I -- No --> I1[Blocked or not eligible: leave in place]
    I -- Yes --> J{Archive mode enabled?}
    J -- No: report-only --> J1[Report candidate: not proof of non-use]
    J -- Yes: archive mode --> K[Export backup]
    K --> L{Backup reopens and verifies?}
    L -- No --> L1[Backup problem: certificate should remain]
    L -- Yes --> M[Write manifest and hash]
    M --> N[Remove certificate]
    N --> O{Removal and history record both complete?}
    O -- Yes --> O1[Archived: review results and retain backup]
    O -- No --> O2[Error or ambiguous state: inspect store and backup before retry]

    classDef warning fill:#fff3cd,stroke:#9a6700,color:#222;
    class H1,O2,E2 warning;
```

**Important:** The diagram shows the intended review-safe decision path. The current implementation does not reliably stop archival for every `ScanGaps.csv` entry, and an error after removal has no automatic rollback. Do not use `-Archive` in production until those paths are fixed and tested on non-production Windows hosts.

### 1. Inventory first, with report-only as the default

The script runs in report mode unless `-Archive` is passed. The first pass across any group of servers changes nothing. It produces a CSV showing, for each thumbprint, whether it was found, where, when it expired, whether it has a private key, and why it was or was not considered safe.

The intended workflow gives operators a report to review before any removal is considered. The report is only as complete as the dependency checks and accessible paths for that run.

### 2. Thumbprint in, decision out

The input is a list of thumbprints, one per line or in a CSV. The implementation indexes stores and matches dependency results against the input list. Runtime depends on host size, permissions, and scan paths; benchmark in a non-production environment before setting deployment timeouts.

Input is cleaned before use. Spaces, colons and the invisible characters that come along when you copy from the certificate console are stripped, duplicates are dropped, and anything that is not a valid thumbprint is reported as such.

### 3. Safety rules

The intended eligibility rules are below. The current implementation has not been verified to enforce all of them in every failure mode; see [Validation status](#validation-status).

A certificate should be eligible only if all of these are true:

- It is in an eligible store (`My` or `WebHosting`). Other stores are not selected as archive candidates.
- It expired more than a set number of days ago (30 by default).
- It is not a CA certificate.
- If it has a private key, its extensions do not match the script's listed decryption/recovery indicators; this is a heuristic, not proof that the key is unnecessary.
- No reference to it was found in the locations the script actually scanned.
- Safety-critical checks completed without unresolved gaps; the current implementation needs remediation to guarantee this condition.

The last rule matters most. A top-level failed dependency check is recorded and blocks candidates, but some unreadable registry subtrees and unscanned configuration locations are recorded only in `ScanGaps.csv`; they do not currently block archival. Review every gap manually and do not treat a zero exit code as proof of a complete scan.

### 4. Where the script looks for dependencies

The implementation attempts checks for:

- HTTP.sys SSL bindings
- IIS and NPS configuration files
- Selected registry trees for services, Remote Desktop, WinRM, SQL Server, and installed software, including some binary values
- AD FS and Exchange assignments when service probes indicate those roles
- Files with selected configuration/script extensions under configured scan paths

These are not a complete inventory of all possible certificate consumers. See the limitations and validation plan.

Anything it could not read, such as an access-denied folder, a junction or an oversized file, is written to a separate `ScanGaps.csv` so the gaps are visible instead of silent.

### 5. Intended backup and archive sequence

The implementation attempts the following sequence for an eligible candidate:

1. Export it. Certificates with a private key go to a `.pfx`, and the others to a `.cer`.
2. Open the backup again and confirm the thumbprint matches and the key is present.
3. Write a manifest entry with the backup's SHA-256 hash.
4. Remove the certificate from the store.
5. Check that it is gone, and record the removal.

Export or backup-verification failures before removal leave the certificate in place. A failure after removal (including verification or writing `removed.csv`) is reported as an error but has no automatic rollback; inspect the certificate store and backup before retrying. A non-exportable key is intended to remain in place.

For a private-key backup, the script generates a random per-run password and stores an encrypted form in the manifest using a public recovery certificate. The matching private key is expected to remain controlled by the recovery team. Validate key custody, ACLs, and recovery procedures independently; the script warns rather than stops if ACL hardening fails.

### 6. Rerun behavior (requires interruption testing)

The script reads earlier manifests and removal records. The intended statuses include:

| Status | Meaning |
|---|---|
| `AlreadyArchived` | Removed earlier, backup checked again, nothing to do |
| `NotFound` | Not on this server and never archived here |
| `Reappeared` | Archived earlier but present again, so someone restored it. It is left alone |
| `BackupProblem` | Archived earlier but the backup is missing or changed. This is the only rerun case that raises an error |

`Reappeared` protects certificates when a confirmed removal was recorded in `removed.csv`. An interruption between removal and that record can leave ambiguous history; do not rely on this protection until interruption handling is tested and corrected.

### 7. Rolling it out at scale

The launcher runs under SCCM, an Intune Win32 app or a GPO startup script. It restarts itself in 64-bit PowerShell when the deployment tool starts a 32-bit host, writes a log, and returns the exit code. On exit code 0 after an archive run, it sets a registry value holding the hash of the thumbprint list for detection. This means the run completed, not that every thumbprint was archived or every scan location was read; blocked entries and scan gaps can still exist. Changing the list changes the hash, so the next deployment runs again.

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

### Results and evidence

The environment described had more than 2,500 servers in scope. Quantified outcomes (thumbprints evaluated, archived, blocked, restores, and incidents) are not published here; no result should be inferred from the size of the estate. Add figures only when they are verified and approved for public release, with a clear time period and denominator.

---

## Validation status

This repository has been reviewed statically, but the archive and restore paths have **not been validated in this review on Windows**. A detailed [validation plan](docs/VALIDATION.md) is available. Before production use, resolve and test at least these issues:

- Registry subtree errors and skipped or unreadable configuration locations can populate `ScanGaps.csv` without blocking archival. An absent scan root or role-detection probe can also bypass a check.
- A failure after certificate removal can leave the certificate absent even when the row reports `Error`; there is no automatic rollback.
- A process interruption after removal but before `removed.csv` is written can undermine later `Reappeared` detection.
- The deployment detection hash records completion of a run, not that every certificate was archived or every dependency location was checked.

A safe release needs Windows integration tests for scan failures, post-removal failures, interruption/retry, archive/restore, and private-key permissions. Do not infer a clean bill of health from a report-only run or the exit code alone.

## What this does not solve

I would rather say this up front than have someone find it later.

- **Detection is by thumbprint.** An application that picks a certificate by subject name or friendly name will not show up as a dependency.
- **Dependencies outside the machine are invisible.** Load balancers, appliances, databases on other hosts and cloud services that hold a copy of the same certificate are not checked.
- **Running as SYSTEM has limits.** User certificate stores and user registry hives belong to SYSTEM, not to the people who use the server. AD FS and Exchange servers may need a manual run under an account with the right role.
- **Private key permissions are not restored.** After a restore, any special access, such as for an app pool identity, has to be set again.
- **"Safe" means no evidence of use.** It does not mean proof of non-use. The grace period, the owner review and the backups exist for that reason.

---

## Lessons

- Make the safe path the easy one. Report-only defaults and verified backups matter, but they do not substitute for complete dependency scans and failure-path tests.
- Let every relevant scan failure stop removal. Recording gaps is useful; until those gaps block archival, an operator must review them and avoid `-Archive`.
- Make reruns boring only after interruption cases are tested. The current removal record has a window in which a completed removal may not be recorded.
- Visibility comes before cleanup. Once teams could see their own certificates, ownership questions that had been avoided for years started getting answered.

---

## Using the scripts

Report only:

```powershell
.\src\Invoke-CertArchive.ps1 -InputFile .\thumbprints.txt
```

Archive (shown for reference; **not recommended for production until the validation issues above are resolved and tested**):

```powershell
.\src\Invoke-CertArchive.ps1 -InputFile .\thumbprints.txt -Archive -RecoveryCertPath .\CertArchiveRecovery.cer
```

Restore (preview first):

```powershell
.\src\Restore-ArchivedCert.ps1 -ManifestPath "<run folder>\Backups\manifest.csv" -Thumbprint <thumbprint> -WhatIf
```

Requirements: Windows PowerShell 5.1, an elevated 64-bit session for `-Archive`. See [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) for packaging and rollout.

**Current recommendation:** use report-only mode for controlled evaluation and review `Results.csv` plus `ScanGaps.csv`. Do not use `-Archive` in production until the [known validation gaps](#validation-status) are fixed and the full cycle is tested on disposable certificates in a non-production Windows environment.

---

## Author

Shakil Md. Rezwanul Bari, Cybersecurity Engineer | Questions and improvements are welcome through issues and pull requests.
