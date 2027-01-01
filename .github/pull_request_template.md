## Summary

What does this change do, and why?

## Validation performed

- [ ] Static review only
- [ ] Pester/unit tests (list command and result)
- [ ] Non-production Windows integration test (describe disposable setup)
- [ ] Documentation/link checks

Do not claim tests were run unless they actually were. Never test against production certificate stores.

## Safety and failure behavior

- [ ] Report-only mode remains non-destructive
- [ ] Incomplete scans cannot silently yield a safe-to-archive decision
- [ ] Failures before/after removal and interrupted runs are addressed
- [ ] Restore and rerun behavior is considered

## Sensitive-data check

- [ ] No private keys, PFX/CER files, recovery material, real thumbprints, manifests, or sensitive logs are included
- [ ] Documentation claims match observed implementation and test evidence
