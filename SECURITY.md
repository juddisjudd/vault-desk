# Security Policy

## Reporting a vulnerability

Do not open a public GitHub issue for security reports.

Use GitHub's private vulnerability reporting instead: go to the **Security** tab and click **Report a vulnerability**, or open [a new private security advisory](https://github.com/juddisjudd/vault-desk/security/advisories/new).

Include enough detail to reproduce the issue:

- The VaultDesk version and operating system
- Steps to reproduce it, or a small proof of concept
- What an attacker could read or do

## Supported versions

VaultDesk is pre-1.0. Only the latest release receives security fixes.

## Disclosure process

1. I will confirm receipt of your report through the private advisory.
2. Once confirmed, I will work on a fix in a private branch.
3. I will publish a release with the fix before making the advisory public.
4. Let me know if you want credit in the advisory and release notes.

## Scope

Security reports cover VaultDesk itself: encryption, key handling, credential storage, memory wiping, local IPC (SSH agent, passkeys, single instance), autotype, and the updater.

These are outside scope:

- Attackers who already have administrator access to the machine (see the security defaults in [README.md](README.md))
- Server-side vulnerabilities in Vaultwarden or Bitwarden (report those to the respective upstream project)
