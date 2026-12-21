<h1 align="center">🏰 Bastion</h1>

<p align="center">
  <b>Read-only Linux server hardening audit.</b><br>
  Finds the mistakes that get VPSes broken into – and tells you exactly how to fix them. Changes nothing.
</p>

<p align="center">
  <a href="https://github.com/cagri-yalcin/bastion/actions/workflows/tests.yml"><img alt="Tests" src="https://img.shields.io/github/actions/workflow/status/cagri-yalcin/bastion/tests.yml?branch=main&label=tests&logo=github"></a>
  <a href="https://github.com/cagri-yalcin/bastion/actions/workflows/demo.yml"><img alt="Demo" src="https://img.shields.io/github/actions/workflow/status/cagri-yalcin/bastion/demo.yml?branch=main&label=before%2Fafter%20demo&logo=docker"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white">
  <img alt="Dependencies" src="https://img.shields.io/badge/dependencies-none-success">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-blue">
</p>

---

```text
$ docker run --rm bastion-weak        # a badly configured Ubuntu 24.04 server, see demo/
bastion 0.1.0 - Ubuntu 24.04.5 LTS (c12e87fcca16)

[FAIL] high     FILE-001  /etc/shadow is readable by root only
                   /etc/shadow mode 0644, owner uid 0 – allows more than 0640
[FAIL] high     FILE-005  No unexpected SUID programs
                   0 shell/interpreter and 1 unknown SUID program(s): /usr/local/bin/find-root
[FAIL] high     SSH-001   Root cannot log in over SSH
                   PermitRootLogin yes (/etc/ssh/sshd_config.d/50-cloud-init.conf:1) – root can log in directly
[FAIL] high     SSH-002   SSH password login is disabled
                   PasswordAuthentication yes (/etc/ssh/sshd_config.d/50-cloud-init.conf:2)
[FAIL] high     SVC-001   A host firewall is enabled
                   No enabled ufw, firewalld, nftables or iptables service found
[FAIL] medium   ACC-003   sudo does not grant passwordless root to everything
                   1 rule(s) with NOPASSWD: ALL
...
Score: 34/100 (grade F) - 15 fail, 11 pass, 0 inconclusive, 0 not applicable
```

Every result points at the exact file and line. The SSH findings come from a cloud-init drop-in, not from
`sshd_config` itself: Bastion reads SSH configuration the way `sshd` does – `Include` order, "first value wins",
`Match` blocks – so a drop-in that quietly re-enables password logins is caught even when the main file says
`no`. That is a real-world trap a simple `grep` misses.

## Why

Most compromised Linux servers are not hacked with zero-days. They have password SSH logins, no firewall,
a forgotten `NOPASSWD: ALL` sudo rule or months of missing updates. Bastion checks for exactly those
mistakes in seconds, explains **why** each one matters, and writes the fix – for a human to review.

| | |
|---|---|
| 🔍 **26 checks, 6 areas** | SSH, accounts & sudo, file permissions, kernel parameters, firewall & services, automatic updates |
| 🧾 **Evidence for every result** | The exact file and line (`/etc/ssh/sshd_config.d/50-cloud-init.conf:1`), or the source of a value: running kernel, config file or kernel default |
| 🎯 **Four honest states** | pass / fail / inconclusive / not applicable. No SSH server → SSH checks are *not applicable*, not "passed". Can't read `/etc/shadow` → *inconclusive*, not "passed". A crashing check is never a pass |
| 🛡️ **Read-only by design** | Bastion never writes to, runs commands on or changes the audited host (proven by a test) |
| 🧰 **Fix script, safely** | `fixes.sh` is generated with **every line commented out** – you uncomment what you have reviewed |
| 💿 **Offline audits** | `--root /mnt/image` audits a mounted disk image or a copied file tree |
| 🚦 **CI-ready** | `--fail-under 80` makes a pipeline fail when the score drops |
| 📦 **Zero dependencies** | Python 3.9+ standard library only (works with the system Python of Ubuntu 22.04+, Debian 12+ and RHEL/Rocky/Alma 9). Copy one folder to a server and run it |

<p align="center"><img src="docs/assets/report.png" alt="Bastion HTML report" width="85%"></p>

## Quick start

```bash
git clone https://github.com/cagri-yalcin/bastion && cd bastion
sudo PYTHONPATH=src python3 -m bastion --out report     # full audit needs root (reads /etc/shadow, sudoers)
```

`report/` then contains `report.json`, `report.html` and `fixes.sh`.

Run without root, Bastion still works, but checks it cannot decide are reported as *inconclusive*, never as
passed: `/etc/shadow`, the sudoers files, and every SSH check when a drop-in such as Ubuntu's
`50-cloud-init.conf` (mode 0600) cannot be read.

To install it as a command: Ubuntu 23.04+ and Debian 12+ refuse a plain `pip install .` into the system
Python (PEP 668, "externally-managed-environment"), so use a virtual environment:

```bash
python3 -m venv ~/.venvs/bastion && ~/.venvs/bastion/bin/pip install .
sudo ~/.venvs/bastion/bin/bastion --out report
```

(`pipx install .` works too, if pipx is installed.)

| Option | |
|---|---|
| `--out DIR` | write JSON, HTML and the fix script |
| `-v` | also list passed checks |
| `--only SSH,FILE-001` | run some checks only: check IDs, ID prefixes (`SSH`, `ACC`, `FILE`, `KRN`, `SVC`) or categories; an unknown name is an error |
| `--root DIR` | audit an offline file tree instead of the running system |
| `--fail-under N` | exit code 1 if the score is below N |

Exit codes: `0` audit done, `1` score below `--fail-under`, `2` usage error (bad `--root`, `--only` or `--out`).

## Before / after – on real Ubuntu 24.04

[`demo/`](demo) contains two Docker images of the same Ubuntu 24.04 server: one with typical mistakes, one with
Bastion's suggestions applied. The [**demo** workflow](https://github.com/cagri-yalcin/bastion/actions/workflows/demo.yml)
builds both on every push, audits them, fails if the hardened one is not clearly better, and also audits the
GitHub runner VM itself. Reports are downloadable as an artifact. First run:

```text
weak server:      34/100  grade F  (15 failed)
hardened server:  96/100  grade A  (2 failed)

fixed (13): ACC-003, ACC-004, FILE-001, FILE-005, KRN-005, SSH-001, SSH-002, SSH-004, SSH-005, SVC-001, SVC-002, SVC-003, SVC-004
still failing (2): KRN-002, KRN-003
new failures (0): -
```

The two remaining findings are kernel values: inside a container they belong to the host kernel / Docker
runtime, not to the image – exactly what the evidence says (`(running kernel)`).

```bash
docker build -f demo/Dockerfile.weak -t bastion-weak .
docker run --rm bastion-weak

docker build -f demo/Dockerfile.hardened -t bastion-hardened .
docker run --rm --tmpfs /tmp:rw,nosuid,nodev,noexec bastion-hardened   # /tmp is checked in the live mount table
```

## Checks

| ID | Check | Severity |
|---|---|---|
| SSH-001 | Root cannot log in over SSH | high |
| SSH-002 | SSH password login is disabled (with a PAM keyboard-interactive note) | high |
| SSH-003 | Empty SSH passwords are refused | critical |
| SSH-004 | MaxAuthTries ≤ 4 | low |
| SSH-005 | X11 forwarding is off | low |
| SSH-006 | No weak ciphers / MACs / key exchange configured | medium |
| ACC-001 | Only root has UID 0 | critical |
| ACC-002 | No account has an empty password | critical |
| ACC-003 | No `NOPASSWD: ALL` sudo rule | medium |
| ACC-004 | Passwords expire within a year | low |
| ACC-005 | System accounts have a nologin shell | low |
| FILE-001 | `/etc/shadow` readable by root only | high |
| FILE-002 | `/etc/passwd`, `/etc/group` not writable by others | high |
| FILE-003 | `sshd_config` not writable by others | medium |
| FILE-004 | No world-writable files in `/etc` | medium |
| FILE-005 | No unexpected SUID programs (shells/interpreters flagged, see GTFOBins) | high |
| KRN-001 | ASLR fully on | medium |
| KRN-002 | SUID programs cannot dump core | low |
| KRN-003 | ICMP redirects not accepted or sent | low |
| KRN-004 | TCP SYN cookies on | low |
| KRN-005 | IP forwarding off (Docker hosts get a note) | low |
| SVC-001 | A host firewall is enabled (ufw, firewalld, nftables with drop policy, iptables) | high |
| SVC-002 | fail2ban protects SSH | medium |
| SVC-003 | Security updates install automatically (apt or dnf) | medium |
| SVC-004 | `/tmp` mounted `noexec,nosuid` | low |
| SVC-005 | No telnet / rsh / tftp / FTP / inetd enabled | high |

**Score:** 100 minus 15 (critical), 8 (high), 4 (medium), 2 (low) per failed check. Inconclusive and
not-applicable results do not change the score. A score is a guide, not a certification.

## How it works

```mermaid
flowchart LR
    A[SystemView<br/>read-only, root-confined] --> B[26 checks]
    B --> C[Result<br/>pass · fail · inconclusive · n/a<br/>evidence · fix]
    C --> D[Score & grade]
    D --> E[Console]
    D --> F[JSON]
    D --> G[HTML · CSP, no JS]
    D --> H[fixes.sh · all commented]
```

All file access goes through `SystemView`, which resolves every path under `--root` and refuses symlinks
that point outside it. Data from the audited host is HTML-escaped in the report, which carries a CSP that
forbids scripts.

## Tests

68 tests on fake file systems built in temporary folders – including a cloud-init drop-in that overrides
`sshd_config`, `Match` blocks, include loops, sysctl override order, symlinks leaving the root, XSS in the
host name and a check that the audit leaves every file byte-for-byte unchanged. They run on Linux
(Python 3.9–3.13) and Windows on every push; on Windows, permission checks report *inconclusive* instead of
guessing.

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]' && .venv/bin/pytest
```

## AI usage

Developed with assistance from Claude (Anthropic). I defined the scope and test scenarios and verified the
results on real systems.

## Türkçe özet

**Bastion**, Linux sunucuları saldırıya açık hâle getiren yaygın yapılandırma hatalarını bulan, **hiçbir şeyi
değiştirmeyen** bir denetim aracıdır. 26 kontrol yapar: SSH ayarları, kullanıcı ve sudo kuralları, dosya izinleri,
çekirdek parametreleri, güvenlik duvarı ve otomatik güncellemeler. Her bulguda kanıt (dosya ve satır), neden
önemli olduğu ve çözüm komutu yer alır. Çözüm betiği tüm satırları yorum satırı olarak üretilir; ne
uygulanacağına insan karar verir. SSH ayarlarını sshd'nin okuduğu sırayla okur; örneğin ana dosyada
kapatılmış parola girişini bir cloud-init dosyasının geri açtığını yakalar. Bağımlılığı yoktur, 68 testi
Linux ve Windows'ta her push'ta çalışır, Docker ile "zayıf / sıkılaştırılmış" Ubuntu sunucu karşılaştırması
GitHub Actions'ta otomatik yapılır.

## Author

**Çağrı Yalçın** — cybersecurity (purple team) · Python ·
[GitHub](https://github.com/cagri-yalcin) ·
[LinkedIn](https://www.linkedin.com/in/cagri-yalcin/) ·
[Freelancer](https://www.freelancer.com/u/cagriyalcin05)

MIT licensed. Only audit systems you own or are allowed to audit.
