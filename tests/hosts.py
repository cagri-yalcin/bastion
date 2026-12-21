"""Build small fake Linux file systems for tests. Nothing here touches the real host."""

from __future__ import annotations

import os
from pathlib import Path

PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
sshd:x:105:65534::/run/sshd:/usr/sbin/nologin
cagri:x:1000:1000:Cagri:/home/cagri:/bin/bash
"""
SHADOW = """root:*:19700:0:99999:7:::
daemon:*:19700:0:99999:7:::
www-data:*:19700:0:99999:7:::
sshd:!:19700::::::
cagri:$y$j9T$abc$def:19700:0:365:7:::
"""
OS_RELEASE = 'PRETTY_NAME="Ubuntu 24.04.1 LTS"\nID=ubuntu\n'

HARDENED = {
    "/etc/os-release": OS_RELEASE,
    "/etc/hostname": "web-01\n",
    "/etc/passwd": PASSWD,
    "/etc/group": "root:x:0:\nsudo:x:27:cagri\n",
    "/etc/shadow": SHADOW,
    "/etc/login.defs": "PASS_MAX_DAYS\t365\nPASS_MIN_DAYS\t1\n",
    "/etc/sudoers": "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n",
    "/etc/ssh/sshd_config": ("Include /etc/ssh/sshd_config.d/*.conf\nPort 22\nUsePAM yes\n"
                             "KbdInteractiveAuthentication no\nSubsystem sftp /usr/lib/openssh/sftp-server\n"),
    "/etc/ssh/sshd_config.d/00-hardening.conf": ("PermitRootLogin no\nPasswordAuthentication no\n"
                                                 "MaxAuthTries 3\nX11Forwarding no\n"),
    "/etc/sysctl.d/99-hardening.conf": ("net.ipv4.conf.all.accept_redirects = 0\n"
                                        "net.ipv4.conf.all.send_redirects = 0\n"),
    "/etc/ufw/ufw.conf": "ENABLED=yes\nLOGLEVEL=low\n",
    "/etc/fail2ban/jail.conf": "[DEFAULT]\nbantime = 10m\n[sshd]\nport = ssh\n",
    "/etc/fail2ban/jail.d/sshd.local": "[sshd]\nenabled = true\n",
    "/etc/apt/apt.conf.d/20auto-upgrades": ('APT::Periodic::Update-Package-Lists "1";\n'
                                            'APT::Periodic::Unattended-Upgrade "1";\n'),
    "/etc/apt/apt.conf.d/50unattended-upgrades": "// security origins\n",
    "/etc/fstab": "UUID=abcd / ext4 defaults 0 1\ntmpfs /tmp tmpfs defaults,nosuid,nodev,noexec 0 0\n",
}
HARDENED_UNITS = ["multi-user.target.wants/ufw.service", "multi-user.target.wants/fail2ban.service",
                  "multi-user.target.wants/ssh.service"]
HARDENED_SUID = ["/usr/bin/passwd", "/usr/bin/sudo", "/usr/bin/su", "/usr/bin/mount"]

WEAK = {
    **HARDENED,
    # cloud-init style drop-in that silently re-enables passwords (read first, so it wins)
    "/etc/ssh/sshd_config.d/50-cloud-init.conf": "PasswordAuthentication yes\n",
    "/etc/ssh/sshd_config.d/00-hardening.conf": "",
    "/etc/ssh/sshd_config": ("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n"
                             "PasswordAuthentication no\nPermitEmptyPasswords yes\nMaxAuthTries 10\n"
                             "X11Forwarding yes\nCiphers aes256-ctr,aes128-cbc,3des-cbc\nMACs hmac-sha2-256,hmac-md5\n"),
    "/etc/passwd": PASSWD + "toor:x:0:0::/root:/bin/bash\nbackup:x:34:34:backup:/var/backups:/bin/sh\n",
    "/etc/shadow": SHADOW + "toor::19700:0:99999:7:::\nbackup:*:19700:0:99999:7:::\n",
    "/etc/login.defs": "PASS_MAX_DAYS\t99999\n",
    "/etc/sudoers.d/deploy": "deploy ALL=(ALL) NOPASSWD: ALL\n",
    "/etc/sysctl.d/99-hardening.conf": "",
    "/etc/sysctl.conf": "net.ipv4.ip_forward=1\nkernel.randomize_va_space = 0\nfs.suid_dumpable = 2\n",
    "/etc/ufw/ufw.conf": "ENABLED=no\n",
    "/etc/fail2ban/jail.d/sshd.local": "[sshd]\nenabled = false\n",
    "/etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Unattended-Upgrade "0";\n',
    "/etc/fstab": "UUID=abcd / ext4 defaults 0 1\n",
    "/etc/cron.d/backup": "0 3 * * * root /opt/backup.sh\n",
}
WEAK_UNITS = ["multi-user.target.wants/ssh.service", "sockets.target.wants/telnet.socket",
              "multi-user.target.wants/vsftpd.service"]
WEAK_SUID = HARDENED_SUID + ["/usr/bin/find", "/usr/local/bin/backup-helper"]


def build(root: Path, files: dict[str, str], units=(), suid=(), modes: dict[str, int] | None = None) -> Path:
    for path, text in files.items():
        full = root / path.lstrip("/")
        full.parent.mkdir(parents=True, exist_ok=True)
        with open(full, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.chmod(full, 0o644)
    for unit in units:  # systemd marks enabled units with a link; a file is enough for us
        full = root / "etc/systemd/system" / unit
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text("", encoding="utf-8")
    for path in suid:
        full = root / path.lstrip("/")
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_bytes(b"\x7fELF")
        os.chmod(full, 0o4755)
    for path, mode in {"/etc/shadow": 0o640, **(modes or {})}.items():
        os.chmod(root / path.lstrip("/"), mode)
    return root


def hardened(root: Path) -> Path:
    return build(root, HARDENED, HARDENED_UNITS, HARDENED_SUID)


def weak(root: Path) -> Path:
    return build(root, WEAK, WEAK_UNITS, WEAK_SUID,
                 modes={"/etc/shadow": 0o644, "/etc/passwd": 0o666, "/etc/cron.d/backup": 0o666})
