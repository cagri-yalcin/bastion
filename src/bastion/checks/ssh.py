# Module: OpenSSH server configuration checks
# Author: cagri-yalcin
#
# sshd uses the FIRST value it reads for most keywords, and "Include" pulls
# files in at the point where it appears (Ubuntu/Debian include
# /etc/ssh/sshd_config.d/*.conf at the very top). We reproduce that order, so a
# drop-in like 50-cloud-init.conf that says "PasswordAuthentication yes" is
# correctly seen as winning over a later "no" in the main file.
# Settings inside "Match" blocks only apply to some users, so we stop there.

from __future__ import annotations

import shlex

from bastion.checks import check
from bastion.model import Check, Result, Severity, Status
from bastion.system import SystemView, Unreadable

SSHD = "/etc/ssh/sshd_config"
CIS = "CIS Distribution Independent Linux Benchmark – 5.2 SSH Server Configuration"
MANPAGE = "https://man.openbsd.org/sshd_config"

# OpenSSH defaults (8.x / 9.x) for the keywords we check.
DEFAULTS = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "kbdinteractiveauthentication": "yes",
    "permitemptypasswords": "no",
    "maxauthtries": "6",
    "x11forwarding": "no",
}

WEAK_CIPHERS = ("3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc", "cast128-cbc", "arcfour")
# As in the CIS benchmark this check cites: truncated SHA-1 (hmac-sha1-96) and 64-bit UMAC are weak.
# Full HMAC-SHA1 is not - HMAC does not rely on SHA-1's collision resistance - and it is part of
# OpenSSH's own default list and RHEL 9's DEFAULT crypto policy, so flagging it failed every stock
# RHEL/Rocky/Alma 9 server.
WEAK_MACS = ("hmac-md5", "hmac-sha1-96", "umac-64@openssh.com", "umac-64-etm@openssh.com", "hmac-ripemd160")
WEAK_KEX = ("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1")


class SshdConfig:
    def __init__(self, values: dict[str, tuple[str, str]], files: list[str], errors: list[str]):
        self.values = values  # keyword -> (value, "file:line")
        self.files = files
        self.errors = errors

    def get(self, key: str) -> tuple[str, str]:
        key = key.lower()
        if key in self.values:
            return self.values[key]
        return DEFAULTS.get(key, ""), "OpenSSH default"


def load(system: SystemView, path: str = SSHD, _depth: int = 0, _acc=None) -> SshdConfig | None:
    first = _acc is None
    acc = _acc or SshdConfig({}, [], [])
    try:
        text = system.read(path)
    except Unreadable as exc:
        acc.errors.append(str(exc))
        return acc
    if text is None:
        return None if first else acc
    acc.files.append(path)
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.replace("=", " ", 1).split(None, 1)
        key = parts[0].lower()
        value = parts[1].strip() if len(parts) > 1 else ""
        if key == "match":
            break
        if key == "include" and _depth < 5:
            for pattern in shlex.split(value):
                if not pattern.startswith("/"):
                    pattern = "/etc/ssh/" + pattern
                for inc in system.glob(pattern):
                    load(system, inc, _depth + 1, acc)
            continue
        acc.values.setdefault(key, (value, f"{path}:{number}"))
    return acc


def _ssh(system: SystemView, info: Check):
    """Return (config, early_result). early_result is set when the check can't run."""
    cfg = load(system)
    if cfg is None:
        return None, Result(info, Status.NOT_APPLICABLE, "No OpenSSH server configuration (/etc/ssh/sshd_config) found.")
    if cfg.errors:
        # An unreadable drop-in (Ubuntu cloud images ship 50-cloud-init.conf as 0600) can hold the value
        # that wins. Answering from the readable files only would turn "can't tell" into a false pass.
        return None, Result(info, Status.INCONCLUSIVE, "; ".join(cfg.errors))
    return cfg, None


def _setting(system, info, key, good, fix, why_bad=""):
    cfg, early = _ssh(system, info)
    if early:
        return early
    value, where = cfg.get(key)
    shown = f"{key_label(key)} {value} ({where})"
    if value.lower() in good:
        return Result(info, Status.PASS, shown)
    return Result(info, Status.FAIL, shown + (f" – {why_bad}" if why_bad else ""), fix=fix)


def key_label(key: str) -> str:
    return {
        "permitrootlogin": "PermitRootLogin",
        "passwordauthentication": "PasswordAuthentication",
        "permitemptypasswords": "PermitEmptyPasswords",
        "maxauthtries": "MaxAuthTries",
        "x11forwarding": "X11Forwarding",
    }.get(key, key)


def _sshd_fix(line: str) -> str:
    return (f"# A drop-in read FIRST wins (needs 'Include /etc/ssh/sshd_config.d/*.conf' at the top of\n"
            f"# sshd_config; without it, change the line in sshd_config itself):\n"
            f"echo '{line}' | sudo tee -a /etc/ssh/sshd_config.d/00-bastion.conf\n"
            f"sudo sshd -t && sudo systemctl reload ssh   # 'sshd' on RHEL/Fedora")


@check("SSH-001", "Root cannot log in over SSH", "SSH", Severity.HIGH,
       "Direct root login gives an attacker who guesses or steals one credential full control, and hides who did what.",
       (CIS, MANPAGE))
def root_login(system: SystemView, info: Check) -> Result:
    return _setting(system, info, "permitrootlogin", {"no"}, _sshd_fix("PermitRootLogin no"),
                    "root can log in directly (keys only if prohibit-password)")


@check("SSH-002", "SSH password login is disabled", "SSH", Severity.HIGH,
       "Password logins can be brute-forced; SSH keys cannot be guessed. Most SSH break-ins are password guessing.",
       (CIS, MANPAGE))
def password_auth(system: SystemView, info: Check) -> Result:
    res = _setting(system, info, "passwordauthentication", {"no"},
                   _sshd_fix("PasswordAuthentication no") + "\n# Make sure YOUR key works in a second session first!")
    if res.status is Status.PASS:
        kbd, where = load(system).get("kbdinteractiveauthentication")
        if kbd.lower() == "yes" and _uses_pam(system):
            res.details.append(f"Note: KbdInteractiveAuthentication {kbd} ({where}) with UsePAM can still allow "
                               "password prompts via PAM.")
    return res


def _uses_pam(system: SystemView) -> bool:
    return load(system).get("usepam")[0].lower() == "yes"


@check("SSH-003", "Empty SSH passwords are refused", "SSH", Severity.CRITICAL,
       "An account without a password could be logged into by anyone who knows the user name.", (CIS, MANPAGE))
def empty_passwords(system: SystemView, info: Check) -> Result:
    return _setting(system, info, "permitemptypasswords", {"no"}, _sshd_fix("PermitEmptyPasswords no"))


@check("SSH-004", "SSH limits authentication attempts", "SSH", Severity.LOW,
       "A low MaxAuthTries slows down guessing and makes attacks show up sooner in the logs.", (CIS, MANPAGE))
def max_auth_tries(system: SystemView, info: Check) -> Result:
    cfg, early = _ssh(system, info)
    if early:
        return early
    value, where = cfg.get("maxauthtries")
    shown = f"MaxAuthTries {value} ({where})"
    try:
        ok = int(value) <= 4
    except ValueError:
        return Result(info, Status.INCONCLUSIVE, shown + " – not a number")
    return Result(info, Status.PASS if ok else Status.FAIL, shown, fix="" if ok else _sshd_fix("MaxAuthTries 4"))


@check("SSH-005", "SSH X11 forwarding is off", "SSH", Severity.LOW,
       "X11 forwarding exposes the client's display to the server; servers rarely need it.", (CIS, MANPAGE))
def x11(system: SystemView, info: Check) -> Result:
    return _setting(system, info, "x11forwarding", {"no"}, _sshd_fix("X11Forwarding no"))


@check("SSH-006", "No weak SSH ciphers, MACs or key exchange", "SSH", Severity.MEDIUM,
       "CBC ciphers, MD5/SHA-1 MACs and SHA-1 key exchange have known weaknesses. Modern OpenSSH defaults are "
       "safe, so this only fails when a weak algorithm is configured on purpose.",
       (CIS, "https://www.ssh-audit.com/hardening_guides.html"))
def weak_crypto(system: SystemView, info: Check) -> Result:
    cfg, early = _ssh(system, info)
    if early:
        return early
    weak = []
    for key, bad in (("ciphers", WEAK_CIPHERS), ("macs", WEAK_MACS), ("kexalgorithms", WEAK_KEX)):
        if key not in cfg.values:
            continue
        value, where = cfg.values[key]
        if value.startswith("-"):
            continue  # "-alg" removes algorithms from the default list
        algs = [a.lstrip("+^") for a in value.split(",")]
        hits = [a for a in algs if a in bad or a.startswith(bad) or (key == "macs" and a.startswith("hmac-md5"))]
        if hits:
            weak.append(f"{key}: {', '.join(hits)} ({where})")
    if not weak:
        return Result(info, Status.PASS, "No weak algorithm configured (OpenSSH defaults or strong explicit list).")
    fix = ("# Remove the weak names from the Ciphers / MACs / KexAlgorithms lines\n"
           "sudo sshd -T | grep -E '^(ciphers|macs|kexalgorithms) '   # see what is in effect")
    if any("/etc/crypto-policies/" in w for w in weak):
        fix += ("\n# RHEL/Fedora: these lines come from the system crypto policy - change the policy,\n"
                "# don't edit the generated file:  sudo update-crypto-policies --show")
    return Result(info, Status.FAIL, "; ".join(weak), details=weak, fix=fix)
