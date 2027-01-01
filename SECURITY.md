# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private reporting instead:
**Security tab > Report a vulnerability** on this repository.

Include the script and version, what you did, what you expected, and what happened. I will acknowledge a report as soon as I can and credit you in the changelog if you want that.

## Handling backups

This tool exports certificates and, for certificates that have one, the private key.

- Backups are intended to be restricted to Administrators and SYSTEM. The script currently warns if `icacls` fails but continues; verify folder ACLs independently before storing sensitive backups, and do not loosen them.
- Private key backups are `.pfx` files protected by a random password. The password is stored only in encrypted form, under your recovery certificate.
- Keep the private half of the recovery certificate in your team vault. Never put it in the deployment package or in this repository.
- Copy run folders off the server for safekeeping. Later runs use them to recognize what was already archived.
- Never commit real thumbprint lists, `manifest.csv`, `Results.csv` or any certificate file. Review staged changes before every push; `.gitignore` is a safeguard, not a secret scanner.

## Scope

The scripts can remove certificates from Windows certificate stores. Do not enable archival in production until the [known validation gaps](README.md#validation-status) are resolved and tested. Run report-only mode first, review scan gaps, and test the full archive and restore cycle on a non-production server. The license provides the software without warranty.

## Supported versions

No supported release or security-fix commitment is asserted here. Check the repository's releases and commit history before adopting the tool.
