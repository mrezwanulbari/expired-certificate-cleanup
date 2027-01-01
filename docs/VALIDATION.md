# Validation plan

This document separates static observations from required runtime evidence. No certificate archival or restore commands were executed as part of this review.

## Static findings to resolve

1. **Incomplete scans:** `Search-RegistryTree` adds subtree failures to `ScanGaps`, while `Search-ConfigFiles` records unreadable directories, reparse points, oversized files, and unreadable files there too. Candidate blocking checks `$FailedChecks`, not `$ScanGaps`; therefore a reported gap can coexist with `SafeToArchive`.
2. **Post-removal failure:** `Backup-AndRemoveCertificate` removes the certificate before confirming absence and appending `removed.csv`. Exceptions after the removal call can produce `Error` without automatic rollback.
3. **Interrupted history:** `manifest.csv` is written before removal and `removed.csv` after it. A process exit between those events leaves history that cannot reliably distinguish a completed removal followed by a later restore.
4. **Detection semantics:** `Deploy-CertArchive.ps1` writes `LastSuccessfulListSha256` when the child returns code 0. The main script can return 0 despite `ScanGaps` and blocked entries, so the registry value is not proof of full scan or complete remediation.
5. **Permission hardening:** `Protect-Folder` warns when `icacls` fails but does not stop archive processing. Operators must verify ACLs independently until this behavior is made fail-closed and tested.

## Required remediation before production archival

- Define which scan gaps are safety-critical and make each such gap block archival for affected candidates (or the entire run); report an explicit nonzero status.
- Make archive state transitions durable and recoverable. Define behavior for failures after removal and interruptions between backup, removal, verification, and history recording. Do not rely on a best-effort rollback without testing its failure modes.
- Ensure permission-hardening failure blocks private-key backup/archive operations.
- Make deployment detection semantics explicit: distinguish “input processed” from “all requested work completed safely,” and expose scan gaps/blocked counts to deployment tooling.
- Reconcile user-store coverage, role-probe failures, and missing scan roots with documented claims.

## Non-production test matrix

Use disposable certificates and isolated Windows hosts/stores. Do not point tests at production stores.

| Scenario | Expected outcome to define and verify |
|---|---|
| Report-only with valid, expired synthetic certificate | No store changes; report explains candidate decision |
| Dependency match in each supported source | Candidate blocked with source evidence |
| Access denied to registry subtree or config directory | Explicit gap and nonzero/blocked outcome; no unsafe archival |
| Missing configured scan path or role detection error | Explicitly reported; does not silently count as a completed check |
| Oversized config file or junction/reparse point | Explicit gap; safety policy enforced |
| Export fails or private key is non-exportable | Certificate remains; no misleading manifest/removal record |
| Backup hash or reopen verification fails | Certificate remains; clear failure status |
| Removal succeeds, verification fails | Deterministic recovery state and operator instructions; test store/backup state |
| Removal succeeds, removal-log write fails | Rerun recognizes ambiguous state and does not silently re-archive |
| Process interruption at each transition | Rerun/restore remains safe and idempotent |
| Restore with altered backup hash | Refuse import and log failure |
| Restore success with private key | Verify key is present and intended permissions are reapplied |
| ACL hardening fails | Archive is refused; no sensitive backup is written to an unprotected location |
| Deployment child exits 0 with blocked/gap statuses | Detection result accurately reflects incomplete work |

## Release evidence

Before adding a passing test badge or claiming production readiness, record the exact PowerShell/Windows versions, test command, test output, fixtures used, and remaining limitations. A successful report-only run is not an archive/restore integration test.
