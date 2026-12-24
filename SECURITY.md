# Security Policy

## Supported Versions

Security fixes are maintained on the active development branch (`master`) and the latest stable release branch:

| Version | Supported |
| ------- | --------- |
| `master` (2.19 dev) | Yes |
| `v2.18` (2.18, latest stable) | Yes |
| `< 2.18` | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues or public IRC channels.**

Use GitHub's private vulnerability reporting form to submit a report confidentially to the maintainers:

- **Private Security Advisory:** https://github.com/glftpd/glftpd/security/advisories/new

Please include as much of the following as possible to help us reproduce and assess the issue:

- Affected glFTPd version, release tag, or commit SHA
- Operating system, architecture, and build configuration
- Relevant `glftpd.conf` options (sanitized of any private site details)
- Step-by-step reproduction instructions or a minimal proof of concept
- Observed impact and any suggested remediation

We will acknowledge receipt as promptly as possible, coordinate a fix and regression test in private, and credit reporters in the release notes/advisory unless anonymity is requested.
