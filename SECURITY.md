# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private reporting instead:
**Security tab > Report a vulnerability** on this repository.

Include the script and version, what you did, what you expected, and what happened. I will acknowledge a report as soon as I can and credit you in the changelog if you want that.

## Handling backups

This tool exports certificates and, for certificates that have one, the private key.

- Backups are written to a folder restricted to Administrators and SYSTEM. Do not loosen that.
- Private key backups are `.pfx` files protected by a random password. The password is stored only in encrypted form, under your recovery certificate.
- Keep the private half of the recovery certificate in your team vault. Never put it in the deployment package or in this repository.
- Copy run folders off the server for safekeeping. Later runs use them to recognize what was already archived.
- Never commit real thumbprint lists, `manifest.csv`, `Results.csv` or any certificate file. The `.gitignore` blocks the common ones, but check before you push.

## Scope

The scripts delete certificates from Windows certificate stores. Run them in report-only mode first and test the full archive and restore cycle on a non-production server. The license provides the software without warranty.

## Supported versions

Only the latest release receives fixes.
