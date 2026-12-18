# Module: kernel (sysctl) checks
# Author: cagri-yalcin
#
# Where a value comes from, in order:
#   1. /proc/sys/...           the running value (live audit)
#   2. sysctl configuration    the value set at boot (offline audit)
#   3. the kernel default      stated as such in the evidence
# sysctl.d files are applied in file-name order and the LAST value wins.

from __future__ import annotations

import os

from bastion.checks import check
from bastion.model import Check, Result, Severity, Status
from bastion.system import SystemView, Unreadable

CIS = "CIS Distribution Independent Linux Benchmark – 1.5 / 3.x Kernel and Network Parameters"
SYSCTL_DIRS = ("/usr/lib/sysctl.d", "/lib/sysctl.d", "/run/sysctl.d", "/etc/sysctl.d")
KERNEL_DEFAULTS = {
    "net.ipv4.ip_forward": "0",
    "net.ipv4.conf.all.accept_redirects": "1",
    "net.ipv4.conf.all.send_redirects": "1",
    "net.ipv4.tcp_syncookies": "1",
    "kernel.randomize_va_space": "2",
    "fs.suid_dumpable": "0",
    "net.ipv4.conf.all.rp_filter": "0",
}


def configured(system: SystemView) -> dict[str, tuple[str, str]]:
    files: dict[str, str] = {}
    for d in SYSCTL_DIRS:  # later directories override earlier ones with the same file name
        for path in system.glob(d + "/*.conf"):
            files[os.path.basename(path)] = path
    ordered = [files[name] for name in sorted(files)] + ["/etc/sysctl.conf"]
    values: dict[str, tuple[str, str]] = {}
    for path in ordered:
        try:
            text = system.read(path)
        except Unreadable:
            continue
        for n, line in enumerate((text or "").splitlines(), 1):
            line = line.strip()
            if not line or line[0] in "#;" or "=" not in line:
                continue
            key, value = (x.strip() for x in line.lstrip("-").split("=", 1))
            values[key.replace("/", ".")] = (value, f"{path}:{n}")
    return values


def sysctl(system: SystemView, key: str) -> tuple[str, str]:
    proc = "/proc/sys/" + key.replace(".", "/")
    try:
        live = system.read(proc)
    except Unreadable:
        live = None
    if live is not None and live.strip():
        return live.strip(), "running kernel"
    conf = configured(system)
    if key in conf:
        return conf[key][0], conf[key][1]
    return KERNEL_DEFAULTS.get(key, "?"), "kernel default"


def _sysctl_check(system, info, wanted: dict[str, str]):
    bad, shown = [], []
    for key, want in wanted.items():
        value, source = sysctl(system, key)
        shown.append(f"{key} = {value} ({source})")
        if value != want:
            bad.append((key, want))
    if not bad:
        return Result(info, Status.PASS, "; ".join(shown))
    fix = "\n".join(f"echo '{k} = {v}' | sudo tee -a /etc/sysctl.d/99-bastion.conf" for k, v in bad)
    return Result(info, Status.FAIL, "; ".join(shown), fix=fix + "\nsudo sysctl --system")


@check("KRN-001", "Address space layout randomisation is fully on", "Kernel", Severity.MEDIUM,
       "ASLR (randomize_va_space = 2) makes memory-corruption exploits much harder to write reliably.", (CIS,))
def aslr(system: SystemView, info: Check) -> Result:
    return _sysctl_check(system, info, {"kernel.randomize_va_space": "2"})


@check("KRN-002", "SUID programs cannot dump core", "Kernel", Severity.LOW,
       "Core dumps of privileged programs can contain password hashes and keys.", (CIS,))
def suid_dumpable(system: SystemView, info: Check) -> Result:
    return _sysctl_check(system, info, {"fs.suid_dumpable": "0"})


@check("KRN-003", "ICMP redirects are not accepted or sent", "Kernel", Severity.LOW,
       "Accepting redirects lets a host on the same network re-route this server's traffic through itself "
       "(man-in-the-middle). A server that is not a router should not send them either.", (CIS,))
def redirects(system: SystemView, info: Check) -> Result:
    return _sysctl_check(system, info, {"net.ipv4.conf.all.accept_redirects": "0",
                                        "net.ipv4.conf.all.send_redirects": "0"})


@check("KRN-004", "TCP SYN cookies are on", "Kernel", Severity.LOW,
       "SYN cookies keep the server answering during a SYN flood.", (CIS,))
def syncookies(system: SystemView, info: Check) -> Result:
    return _sysctl_check(system, info, {"net.ipv4.tcp_syncookies": "1"})


@check("KRN-005", "IP forwarding is off", "Kernel", Severity.LOW,
       "A server that forwards packets can be used as a router into other networks. Hosts that run Docker "
       "or act as a VPN/router need it - then this result can be accepted.", (CIS,))
def ip_forward(system: SystemView, info: Check) -> Result:
    res = _sysctl_check(system, info, {"net.ipv4.ip_forward": "0"})
    if res.status is Status.FAIL and system.exists("/etc/docker"):
        res.details.append("Docker is installed: it needs IP forwarding. Accept this finding if the host runs containers.")
    return res
