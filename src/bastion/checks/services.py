# Module: firewall, brute-force protection, updates and legacy service checks
# Author: cagri-yalcin
#
# Whether a systemd unit is enabled is read from the symlinks systemd itself
# creates in /etc/systemd/system/*.wants/ - no command is executed.

from __future__ import annotations

import re

from bastion.checks import check
from bastion.checks.ssh import load as load_sshd
from bastion.model import Check, Result, Severity, Status
from bastion.system import SystemView, Unreadable

CIS = "CIS Distribution Independent Linux Benchmark – 3.5 Firewall / 1.9 Updates / 2.2 Services"


def enabled_units(system: SystemView) -> set[str]:
    units = set()
    for link in system.glob("/etc/systemd/system/*.wants/*"):
        units.add(link.rsplit("/", 1)[-1])
    return units


def _read(system, path):
    try:
        return system.read(path)
    except Unreadable:
        return None


@check("SVC-001", "A host firewall is enabled", "Network", Severity.HIGH,
       "Without a firewall every listening service - including ones started by mistake, like a database "
       "bound to 0.0.0.0 - is reachable from the network.", (CIS,))
def firewall(system: SystemView, info: Check) -> Result:
    units = enabled_units(system)
    found = []
    ufw = _read(system, "/etc/ufw/ufw.conf")
    if ufw and re.search(r"^\s*ENABLED\s*=\s*yes", ufw, re.M):
        found.append("ufw (ENABLED=yes)")
    if "firewalld.service" in units:
        found.append("firewalld (enabled)")
    if "nftables.service" in units:
        nft = _read(system, "/etc/nftables.conf") or _read(system, "/etc/sysconfig/nftables.conf") or ""
        if re.search(r"policy\s+drop", nft):
            found.append("nftables (enabled, default-drop policy)")
        else:
            found.append("nftables (enabled, but no 'policy drop' found)")
    if any(u in units for u in ("iptables.service", "netfilter-persistent.service")):
        found.append("iptables rules restored at boot")
    if found and not all("no 'policy drop'" in f for f in found):
        return Result(info, Status.PASS, ", ".join(found))
    evidence = ", ".join(found) if found else "No enabled ufw, firewalld, nftables or iptables service found"
    return Result(info, Status.FAIL, evidence,
                  fix="# Debian/Ubuntu (allow SSH FIRST so you don't lock yourself out):\n"
                      "sudo ufw allow OpenSSH && sudo ufw default deny incoming && sudo ufw enable\n"
                      "# RHEL/Fedora:\nsudo systemctl enable --now firewalld")


@check("SVC-002", "SSH brute-force protection (fail2ban) is on", "Network", Severity.MEDIUM,
       "fail2ban bans addresses that keep failing to log in, which stops password guessing and keeps logs readable.",
       ("https://github.com/fail2ban/fail2ban",))
def fail2ban(system: SystemView, info: Check) -> Result:
    if load_sshd(system) is None:
        return Result(info, Status.NOT_APPLICABLE, "No SSH server configured")
    if not system.exists("/etc/fail2ban"):
        return Result(info, Status.FAIL, "fail2ban is not installed",
                      fix="sudo apt install fail2ban   # or: sudo dnf install fail2ban\n"
                          "printf '[sshd]\\nenabled = true\\n' | sudo tee /etc/fail2ban/jail.d/sshd.local\n"
                          "sudo systemctl enable --now fail2ban")
    # fail2ban's own order; later files override earlier ones:
    # jail.conf, jail.d/*.conf, jail.local, jail.d/*.local (each folder in name order)
    files = (["/etc/fail2ban/jail.conf"] + system.glob("/etc/fail2ban/jail.d/*.conf")
             + ["/etc/fail2ban/jail.local"] + system.glob("/etc/fail2ban/jail.d/*.local"))
    enabled, where = False, ""
    for path in files:
        text = _read(system, path)
        if not text:
            continue
        section = None
        for n, line in enumerate(text.splitlines(), 1):
            line = line.split("#", 1)[0].strip()
            if m := re.match(r"^\[(.+)\]$", line):
                section = m.group(1).strip()
            elif section == "sshd" and (m := re.match(r"^enabled\s*=\s*(\S+)", line, re.I)):
                enabled, where = m.group(1).lower() in ("true", "yes", "1"), f"{path}:{n}"
    service = "fail2ban.service" in enabled_units(system)
    if enabled and service:
        return Result(info, Status.PASS, f"sshd jail enabled ({where}), service enabled")
    why = []
    if not enabled:
        why.append("sshd jail not enabled")
    if not service:
        why.append("fail2ban service not enabled at boot")
    return Result(info, Status.FAIL, "; ".join(why),
                  fix="printf '[sshd]\\nenabled = true\\n' | sudo tee /etc/fail2ban/jail.d/sshd.local\n"
                      "sudo systemctl enable --now fail2ban")


APT_COMMENT = re.compile(r"/\*.*?\*/", re.S)


def apt_setting(system: SystemView, key: str) -> tuple[str | None, str]:
    """Value of an apt option from /etc/apt/apt.conf.d, as apt reads it: files in name order,
    // and # comments ignored, the LAST value wins. (None, "") if it is not set."""
    value, where = None, ""
    pattern = re.compile(r"^\s*" + re.escape(key) + r'\s+"([^"]*)"', re.I)
    for path in system.glob("/etc/apt/apt.conf.d/*"):
        text = APT_COMMENT.sub(lambda m: "\n" * m.group(0).count("\n"), _read(system, path) or "")
        for n, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith(("//", "#")):
                continue
            if m := pattern.match(line):
                value, where = m.group(1), f"{path}:{n}"
    return value, where


@check("SVC-003", "Security updates install automatically", "Updates", Severity.MEDIUM,
       "Most real-world compromises use known, already-patched vulnerabilities. Automatic security updates "
       "close that window without anyone having to remember.", (CIS,))
def auto_updates(system: SystemView, info: Check) -> Result:
    if system.exists("/etc/apt"):
        value, where = apt_setting(system, "APT::Periodic::Unattended-Upgrade")
        on = value is not None and value.strip() not in ("", "0")
        installed = system.exists("/etc/apt/apt.conf.d/50unattended-upgrades")
        if on and installed:
            return Result(info, Status.PASS, f'unattended-upgrades enabled (APT::Periodic::Unattended-Upgrade '
                                             f'"{value}", {where})')
        evidence = ("unattended-upgrades not enabled" if value is None else
                    f'APT::Periodic::Unattended-Upgrade "{value}" ({where})')
        if on and not installed:
            evidence += " – but unattended-upgrades is not installed"
        return Result(info, Status.FAIL, evidence,
                      fix="sudo apt install unattended-upgrades\n"
                          "sudo dpkg-reconfigure -plow unattended-upgrades")
    if system.exists("/etc/dnf"):
        if "dnf-automatic.timer" in enabled_units(system) or "dnf-automatic-install.timer" in enabled_units(system):
            return Result(info, Status.PASS, "dnf-automatic timer enabled")
        return Result(info, Status.FAIL, "dnf-automatic timer not enabled",
                      fix="sudo dnf install dnf-automatic\nsudo systemctl enable --now dnf-automatic-install.timer")
    return Result(info, Status.NOT_APPLICABLE, "Neither apt nor dnf found (unsupported package manager)")


def _live_mount(system: SystemView, target: str):
    """(fstype, options) of target in the running kernel's mount table, () if it is not a mount
    point, None if this is an offline audit or the table can't be read."""
    if not system.is_live:
        return None
    table = _read(system, "/proc/self/mounts")
    if not table:
        return None
    found = ()
    for line in table.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[1] == target:
            found = (parts[2], parts[3])  # the last mount on a path is the one in effect
    return found


@check("SVC-004", "/tmp is mounted noexec and nosuid", "Files", Severity.LOW,
       "Attackers often download tools to /tmp because everyone can write there. noexec/nosuid stops "
       "programs from being run from it directly.", (CIS,))
def tmp_mount(system: SystemView, info: Check) -> Result:
    fstab = _read(system, "/etc/fstab") or ""
    live = _live_mount(system, "/tmp")
    if live is not None:
        # On the running system the kernel's mount table is the truth: an fstab line that was
        # added but never mounted (no reboot yet) protects nothing.
        if not live:
            rows = (line.split("#", 1)[0].split() for line in fstab.splitlines())
            planned = any(len(row) >= 2 and row[1] == "/tmp" for row in rows)
            note = (" – /etc/fstab has a /tmp line, but it is not mounted yet (reboot or 'sudo mount /tmp')"
                    if planned else "")
            return Result(info, Status.FAIL, "/tmp is not a separate mount (running system)" + note,
                          fix="echo 'tmpfs /tmp tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0' | sudo tee -a /etc/fstab\n"
                              "sudo mount /tmp   # test carefully: some installers need exec in /tmp")
        fstype, opts = live
        missing = [o for o in ("noexec", "nosuid") if o not in opts.split(",")]
        shown = f"/tmp mounted ({fstype}) with {opts} (running system)"
        if not missing:
            return Result(info, Status.PASS, shown)
        return Result(info, Status.FAIL, f"{shown} – missing {', '.join(missing)}",
                      fix=f"# add {','.join(missing)} to the /tmp line in /etc/fstab (or Options= of tmp.mount:\n"
                          f"# sudo systemctl edit tmp.mount), then:\nsudo mount -o remount /tmp")
    for line in fstab.splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) >= 4 and parts[1] == "/tmp":
            opts = parts[3].split(",")
            missing = [o for o in ("noexec", "nosuid") if o not in opts]
            if not missing:
                return Result(info, Status.PASS, f"/tmp mounted with {parts[3]} (/etc/fstab)")
            return Result(info, Status.FAIL, f"/tmp options {parts[3]} – missing {', '.join(missing)}",
                          fix=f"# add {','.join(missing)} to the /tmp line in /etc/fstab, then:\nsudo mount -o remount /tmp")
    if "tmp.mount" in enabled_units(system):
        return Result(info, Status.INCONCLUSIVE, "/tmp is a systemd tmp.mount; check its Options= line")
    return Result(info, Status.FAIL, "/tmp is not a separate mount (no /tmp line in /etc/fstab)",
                  fix="echo 'tmpfs /tmp tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0' | sudo tee -a /etc/fstab\n"
                      "sudo mount /tmp   # test carefully: some installers need exec in /tmp")


LEGACY = ("telnet.socket", "telnetd.service", "rsh.socket", "rlogin.socket", "rexec.socket",
          "tftp.socket", "tftpd.service", "inetd.service", "xinetd.service", "vsftpd.service", "proftpd.service")


@check("SVC-005", "No clear-text legacy services are enabled", "Network", Severity.HIGH,
       "telnet, rsh, rlogin, tftp and plain FTP send passwords and data unencrypted.", (CIS,))
def legacy(system: SystemView, info: Check) -> Result:
    if not system.exists("/etc/systemd/system"):
        return Result(info, Status.INCONCLUSIVE, "Not a systemd host; enabled services could not be determined")
    hits = sorted(u for u in enabled_units(system) if u in LEGACY)
    if not hits:
        return Result(info, Status.PASS, "No telnet/rsh/rlogin/tftp/FTP/inetd unit enabled")
    return Result(info, Status.FAIL, f"Enabled: {', '.join(hits)}", details=hits,
                  fix="\n".join(f"sudo systemctl disable --now {u}" for u in hits))
