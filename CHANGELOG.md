# Changelog

## Unreleased

Found by running Bastion on clean Ubuntu 24.04, Debian 12/13 and Rocky Linux 9 systems.

- SSH checks are *inconclusive* when an sshd drop-in can't be read (non-root run on Ubuntu cloud
  images), instead of passing from the readable files alone.
- `--only` accepts ID prefixes (`FILE`, `KRN`, `SVC`, …) and rejects unknown names (exit 2); before,
  `--only FILE,KRN` audited nothing and scored 100/100. Unwritable `--out` is a clean error.
- SVC-003 ignores commented-out apt lines and lets the last value win, like apt.
- SVC-002 reads fail2ban files in fail2ban's order (`jail.local` overrides `jail.d/*.conf`).
- SVC-004 checks the live mount table on a running system, not only `/etc/fstab`.
- FILE-004/FILE-005: a scan cut short by the file limit is no longer reported as a pass.
- ACC-003 catches `NOPASSWD:SETENV: ALL` and similar tag combinations.
- SSH-006 no longer fails RHEL 9's default crypto policy (full HMAC-SHA1); follows the CIS weak-MAC list.
- Python 3.9 support (RHEL/Rocky/Alma 9 system Python); README install steps work with PEP 668.

## 0.1.0

- First release: 26 read-only checks in 6 areas (SSH, accounts, files, kernel, network, updates).
- Score and grade, console / JSON / HTML report, fully commented-out fix script.
- `--root` audits an offline file tree; `--only` and `--fail-under` for CI.
- Docker before/after demo and live audit of the GitHub runner in CI.
