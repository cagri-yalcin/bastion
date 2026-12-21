# Module: account, sudo and password policy checks
# Author: cagri-yalcin

from __future__ import annotations

import re

from bastion.checks import check
from bastion.model import Check, Result, Severity, Status
from bastion.system import SystemView, Unreadable

CIS = "CIS Distribution Independent Linux Benchmark – 5/6 Access, Authentication, User Accounts"
NOLOGIN = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false", "/bin/sync",
           "/sbin/shutdown", "/sbin/halt", "/usr/sbin/shutdown", "/usr/sbin/halt", "")


def passwd_entries(system: SystemView) -> list[list[str]] | None:
    text = system.read("/etc/passwd")
    if text is None:
        return None
    rows = []
    for line in text.splitlines():
        if line.strip() and not line.startswith("#"):
            parts = line.split(":")
            if len(parts) >= 7:
                rows.append(parts)
    return rows


@check("ACC-001", "Only root has UID 0", "Accounts", Severity.CRITICAL,
       "Any account with UID 0 is a full root account, whatever its name. Extra UID 0 accounts are a classic backdoor.",
       (CIS,))
def uid0(system: SystemView, info: Check) -> Result:
    try:
        rows = passwd_entries(system)
    except Unreadable as exc:
        return Result(info, Status.INCONCLUSIVE, str(exc))
    if rows is None:
        return Result(info, Status.INCONCLUSIVE, "/etc/passwd not found")
    extra = [r[0] for r in rows if r[2] == "0" and r[0] != "root"]
    if not extra:
        return Result(info, Status.PASS, "root is the only UID 0 account")
    return Result(info, Status.FAIL, f"Other UID 0 account(s): {', '.join(extra)}", details=extra,
                  fix="# Investigate first - this can be an intrusion. Then remove or renumber:\n"
                      + "\n".join(f"sudo usermod -u <new-uid> {u}   # or: sudo userdel {u}" for u in extra))


@check("ACC-002", "No account has an empty password", "Accounts", Severity.CRITICAL,
       "An empty password field lets anyone log in as that user on any service that accepts passwords.", (CIS,))
def empty_password(system: SystemView, info: Check) -> Result:
    try:
        text = system.read("/etc/shadow")
    except Unreadable as exc:
        return Result(info, Status.INCONCLUSIVE, str(exc))
    if text is None:
        return Result(info, Status.INCONCLUSIVE, "/etc/shadow not found")
    empty = [line.split(":")[0] for line in text.splitlines() if line.count(":") >= 2 and line.split(":")[1] == ""]
    if not empty:
        return Result(info, Status.PASS, "Every account has a password hash or is locked")
    return Result(info, Status.FAIL, f"Empty password: {', '.join(empty)}", details=empty,
                  fix="\n".join(f"sudo passwd -l {u}   # lock it, or set a password: sudo passwd {u}" for u in empty))


# NOPASSWD may be followed by other tags before the command: "NOPASSWD: SETENV: ALL"
SUDO_NOPASSWD_ALL = re.compile(r"NOPASSWD\s*:(\s*[A-Z_]+\s*:)*\s*ALL\s*$", re.I)


@check("ACC-003", "sudo does not grant passwordless root to everything", "Accounts", Severity.MEDIUM,
       "'NOPASSWD: ALL' means anyone who gets that user's session (stolen SSH key, web shell as that user) "
       "becomes root without knowing any password.", (CIS,))
def sudo_nopasswd(system: SystemView, info: Check) -> Result:
    files = ["/etc/sudoers"] + system.glob("/etc/sudoers.d/*")
    hits, unreadable, seen = [], [], 0
    for path in files:
        try:
            text = system.read(path)
        except Unreadable:
            unreadable.append(path)
            continue
        if text is None:
            continue
        seen += 1
        for n, line in enumerate(text.splitlines(), 1):
            line = line.split("#", 1)[0].strip()
            if line and SUDO_NOPASSWD_ALL.search(line):
                hits.append(f"{path}:{n}: {line}")
    if hits:
        return Result(info, Status.FAIL, f"{len(hits)} rule(s) with NOPASSWD: ALL", details=hits,
                      fix="sudo visudo -f <file>   # remove NOPASSWD, or limit it to specific commands")
    if unreadable and not seen:
        return Result(info, Status.INCONCLUSIVE, "sudoers files not readable (run as root)")
    if not seen:
        return Result(info, Status.NOT_APPLICABLE, "sudo is not configured on this host")
    note = f" ({len(unreadable)} file(s) unreadable)" if unreadable else ""
    return Result(info, Status.PASS, f"No 'NOPASSWD: ALL' rule in {seen} sudoers file(s){note}")


@check("ACC-004", "Passwords expire within a year", "Accounts", Severity.LOW,
       "A maximum password age limits how long a leaked password stays useful. Mainly relevant when "
       "password logins are allowed.", (CIS,))
def pass_max_days(system: SystemView, info: Check) -> Result:
    try:
        text = system.read("/etc/login.defs")
    except Unreadable as exc:
        return Result(info, Status.INCONCLUSIVE, str(exc))
    if text is None:
        return Result(info, Status.NOT_APPLICABLE, "/etc/login.defs not found")
    m = re.search(r"^\s*PASS_MAX_DAYS\s+(\d+)", text, re.M)
    value = int(m.group(1)) if m else 99999
    shown = f"PASS_MAX_DAYS {value}" + ("" if m else " (not set)")
    if value <= 365:
        return Result(info, Status.PASS, shown)
    return Result(info, Status.FAIL, shown,
                  fix="sudo sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   365/' /etc/login.defs\n"
                      "# applies to new accounts; existing ones: sudo chage --maxdays 365 <user>")


@check("ACC-005", "System accounts cannot log in", "Accounts", Severity.LOW,
       "Service accounts (UID below 1000) should have a nologin shell, so a compromised service password or "
       "key cannot be used for an interactive login.", (CIS,))
def system_shells(system: SystemView, info: Check) -> Result:
    try:
        rows = passwd_entries(system)
    except Unreadable as exc:
        return Result(info, Status.INCONCLUSIVE, str(exc))
    if rows is None:
        return Result(info, Status.INCONCLUSIVE, "/etc/passwd not found")
    bad = [f"{r[0]} ({r[6]})" for r in rows
           if r[2].isdigit() and 0 < int(r[2]) < 1000 and r[6].strip() not in NOLOGIN]
    if not bad:
        return Result(info, Status.PASS, "All system accounts use a nologin shell")
    return Result(info, Status.FAIL, f"{len(bad)} system account(s) with a login shell: {', '.join(bad[:5])}"
                  + (" ..." if len(bad) > 5 else ""), details=bad,
                  fix="\n".join(f"sudo usermod -s /usr/sbin/nologin {b.split(' ')[0]}" for b in bad))
