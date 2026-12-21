# Module: file permission checks
# Author: cagri-yalcin

from __future__ import annotations

from bastion.checks import check
from bastion.model import Check, Result, Severity, Status
from bastion.system import SystemView

CIS = "CIS Distribution Independent Linux Benchmark – 6.1 System File Permissions"

# SUID binaries that ship with common distributions. Anything else gets a look.
KNOWN_SUID = {
    "chage", "chfn", "chsh", "crontab", "expiry", "fusermount", "fusermount3", "gpasswd", "mount", "newgidmap",
    "newgrp", "newuidmap", "passwd", "pkexec", "ping", "ping6", "su", "sudo", "sudoedit", "umount", "unix_chkpwd",
    "at", "staprun", "Xorg", "Xorg.wrap", "dbus-daemon-launch-helper", "ssh-keysign", "polkit-agent-helper-1",
    "chromium-sandbox", "snap-confine", "pam_timestamp_check", "userhelper", "mount.nfs", "mount.cifs",
    "vmware-user-suid-wrapper", "ntfs-3g", "doas",
}
SUID_SCAN_LIMIT = 200000  # per folder; /usr/lib on a server with a few kernels easily has 50 000+ files
SUID_DIRS = ("/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/lib", "/usr/libexec")
# Binaries that give a root shell when SUID (GTFOBins) - always critical-looking.
GTFO = {"bash", "sh", "dash", "zsh", "find", "vim", "vi", "nano", "python", "python3", "perl", "less", "more",
        "cp", "env", "awk", "nmap", "tar", "busybox"}


NO_PERMS = "File permissions cannot be read on this file system (Windows copy); audit on Linux for this check."


def _perm_check(system, info, path, max_perms, owner_root=True):
    if not system.posix_perms:
        return Result(info, Status.INCONCLUSIVE, NO_PERMS)
    st = system.info(path)
    if st is None:
        return Result(info, Status.NOT_APPLICABLE if path != "/etc/passwd" else Status.INCONCLUSIVE,
                      f"{path} not found")
    extra = st.perms & ~max_perms
    owner_ok = st.uid == 0 or not owner_root or not system.check_owner
    shown = f"{path} mode {st.perms:04o}" + (f", owner uid {st.uid}" if system.check_owner else "")
    if not extra and owner_ok:
        return Result(info, Status.PASS, shown)
    why = []
    if extra:
        why.append(f"allows more than {max_perms:04o}")
    if not owner_ok:
        why.append("not owned by root")
    return Result(info, Status.FAIL, f"{shown} – {', '.join(why)}",
                  fix=f"sudo chown root {path}\nsudo chmod {max_perms:o} {path}")


@check("FILE-001", "/etc/shadow is readable by root only", "Files", Severity.HIGH,
       "/etc/shadow holds the password hashes. If others can read it, the hashes can be cracked offline.", (CIS,))
def shadow(system: SystemView, info: Check) -> Result:
    return _perm_check(system, info, "/etc/shadow", 0o640)


@check("FILE-002", "/etc/passwd and /etc/group are not writable by others", "Files", Severity.HIGH,
       "Write access to /etc/passwd or /etc/group lets a user add a UID 0 account or join the sudo group.", (CIS,))
def passwd(system: SystemView, info: Check) -> Result:
    results = [_perm_check(system, info, p, 0o644) for p in ("/etc/passwd", "/etc/group")]
    bad = [r for r in results if r.status is Status.FAIL]
    if bad:
        return Result(info, Status.FAIL, "; ".join(r.evidence for r in bad), fix="\n".join(r.fix for r in bad))
    if any(r.status is Status.INCONCLUSIVE for r in results):
        return Result(info, Status.INCONCLUSIVE, "; ".join(r.evidence for r in results))
    return Result(info, Status.PASS, "; ".join(r.evidence for r in results))


@check("FILE-003", "SSH server config is not writable by others", "Files", Severity.MEDIUM,
       "Whoever can edit sshd_config can allow root login or add their own authorized keys file.", (CIS,))
def sshd_perms(system: SystemView, info: Check) -> Result:
    return _perm_check(system, info, "/etc/ssh/sshd_config", 0o644)


@check("FILE-004", "No world-writable files in /etc", "Files", Severity.MEDIUM,
       "Configuration in /etc is trusted by root-owned services; a world-writable file there is an easy "
       "privilege escalation.", (CIS,))
def world_writable_etc(system: SystemView, info: Check) -> Result:
    if not system.posix_perms:
        return Result(info, Status.INCONCLUSIVE, NO_PERMS)
    if not system.exists("/etc"):
        return Result(info, Status.INCONCLUSIVE, "/etc not found")
    stats: dict = {}
    hits = [p for p, st in system.walk("/etc", stats=stats) if st.world_writable]
    if not hits and stats.get("truncated"):
        return Result(info, Status.INCONCLUSIVE, "Scan of /etc stopped at the file limit; none found so far")
    if not hits:
        return Result(info, Status.PASS, "No world-writable regular files under /etc")
    return Result(info, Status.FAIL, f"{len(hits)} world-writable file(s): {', '.join(hits[:5])}"
                  + (" ..." if len(hits) > 5 else ""), details=hits,
                  fix="\n".join(f"sudo chmod o-w {p}" for p in hits[:50]))


@check("FILE-005", "No unexpected SUID programs", "Files", Severity.HIGH,
       "A SUID root program runs as root for every user. An unusual one - especially a shell, editor or "
       "interpreter - is a well-known way to become root (see GTFOBins).",
       (CIS, "https://gtfobins.github.io/"))
def unexpected_suid(system: SystemView, info: Check) -> Result:
    if not system.posix_perms:
        return Result(info, Status.INCONCLUSIVE, NO_PERMS)
    dirs = [d for d in SUID_DIRS if system.exists(d) and not (system.info(d) and not system.info(d).is_dir)]
    if not dirs:
        return Result(info, Status.INCONCLUSIVE, "No binary directories found to scan")
    found, unknown, dangerous = 0, [], []
    seen_names = set()
    stats: dict = {}
    for d in dirs:
        for path, st in system.walk(d, max_files=SUID_SCAN_LIMIT, stats=stats):
            if not st.suid:
                continue
            found += 1
            name = path.rsplit("/", 1)[-1]
            if name in GTFO:
                dangerous.append(path)
            elif name not in KNOWN_SUID and path not in seen_names:
                unknown.append(path)
            seen_names.add(path)
    partial = (f"scan stopped after {SUID_SCAN_LIMIT} files in a folder; the rest was not checked"
               if stats.get("truncated") else "")
    if not dangerous and not unknown:
        if partial:  # a SUID file in the unscanned part would be missed
            return Result(info, Status.INCONCLUSIVE, f"{found} standard SUID program(s) found, but the {partial}")
        return Result(info, Status.PASS, f"{found} SUID program(s), all on the list of standard ones")
    details = [f"DANGEROUS: {p}" for p in dangerous] + unknown + ([f"Note: {partial}"] if partial else [])
    return Result(info, Status.FAIL,
                  f"{len(dangerous)} shell/interpreter and {len(unknown)} unknown SUID program(s): "
                  + ", ".join((dangerous + unknown)[:5]), details=details,
                  fix="# Check where each one came from (dpkg -S <file> / rpm -qf <file>), then:\n"
                      + "\n".join(f"sudo chmod u-s {p}" for p in (dangerous + unknown)[:50]))
