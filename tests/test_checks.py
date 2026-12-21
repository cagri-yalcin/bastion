"""Focused tests per check: edge cases and false-positive control."""

import os

import pytest

import hosts
from bastion.checks import all_checks
from bastion.checks.kernel import sysctl
from bastion.checks.ssh import load
from bastion.model import Status
from bastion.system import SystemView, Unreadable

POSIX = pytest.mark.skipif(os.name == "nt", reason="Unix permission bits are not available on Windows")


def run(root, cid, posix=None):
    for info, fn in all_checks():
        if info.id == cid:
            return fn(SystemView(root, posix_perms=posix))
    raise KeyError(cid)


def host(tmp_path, **override):
    files = {**hosts.HARDENED, **{k: v for k, v in override.items() if v is not None}}
    for k, v in override.items():
        if v is None:
            files.pop(k, None)
    return hosts.build(tmp_path / "h", files, hosts.HARDENED_UNITS, hosts.HARDENED_SUID)


# --- SSH -----------------------------------------------------------------------------

def test_first_value_wins_like_sshd(tmp_path):
    root = host(tmp_path, **{"/etc/ssh/sshd_config": "PermitRootLogin no\nPermitRootLogin yes\n"})
    assert run(root, "SSH-001").status is Status.PASS


def test_dropin_overrides_main_file(tmp_path):
    root = host(tmp_path, **{"/etc/ssh/sshd_config.d/10-cloud.conf": "PasswordAuthentication yes\n"})
    r = run(root, "SSH-002")
    # 00-hardening.conf (no) is read before 10-cloud.conf (yes): first wins -> PASS
    assert r.status is Status.PASS
    root2 = host(tmp_path / "2", **{"/etc/ssh/sshd_config.d/00-hardening.conf": "PermitRootLogin no\n",
                                    "/etc/ssh/sshd_config.d/10-cloud.conf": "PasswordAuthentication yes\n"})
    r2 = run(root2, "SSH-002")
    assert r2.status is Status.FAIL and "10-cloud.conf:1" in r2.evidence


def test_match_block_is_not_global(tmp_path):
    root = host(tmp_path, **{"/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n"
                                                     "Match User backup\n  PasswordAuthentication yes\n"})
    assert run(root, "SSH-002").status is Status.PASS


def test_openssh_defaults_are_used(tmp_path):
    root = host(tmp_path, **{"/etc/ssh/sshd_config": "Port 22\n", "/etc/ssh/sshd_config.d/00-hardening.conf": None})
    r = run(root, "SSH-002")
    assert r.status is Status.FAIL and "OpenSSH default" in r.evidence  # default is yes
    assert run(root, "SSH-005").status is Status.PASS  # default X11Forwarding no
    assert run(root, "SSH-003").status is Status.PASS


def test_root_login_prohibit_password_fails(tmp_path):
    root = host(tmp_path, **{"/etc/ssh/sshd_config.d/00-hardening.conf": "PermitRootLogin prohibit-password\n"})
    assert run(root, "SSH-001").status is Status.FAIL


def test_kbd_interactive_note(tmp_path):
    root = host(tmp_path, **{"/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nUsePAM yes\n"})
    r = run(root, "SSH-002")
    assert r.status is Status.PASS and any("KbdInteractive" in d for d in r.details)


def test_equals_syntax_and_comments(tmp_path):
    root = host(tmp_path, **{"/etc/ssh/sshd_config.d/00-hardening.conf": "# PermitRootLogin yes\nPermitRootLogin=no\n"})
    assert run(root, "SSH-001").status is Status.PASS


def test_maxauthtries_not_a_number(tmp_path):
    root = host(tmp_path, **{"/etc/ssh/sshd_config.d/00-hardening.conf": "MaxAuthTries lots\n"})
    assert run(root, "SSH-004").status is Status.INCONCLUSIVE


def test_weak_crypto_removal_syntax_is_fine(tmp_path):
    root = host(tmp_path, **{"/etc/ssh/sshd_config.d/00-hardening.conf": "Ciphers -aes128-cbc\nMACs hmac-sha2-512-etm@openssh.com\n"})
    assert run(root, "SSH-006").status is Status.PASS


RHEL9_POLICY = ("Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-ctr,aes128-gcm@openssh.com,"
                "aes128-ctr\nMACs hmac-sha2-256-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-128-etm@openssh.com,"
                "hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha1,umac-128@openssh.com,hmac-sha2-512\n"
                "KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,"
                "diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512\n")


def test_rhel9_default_crypto_policy_is_not_weak(tmp_path):
    root = host(tmp_path, **{
        "/etc/ssh/sshd_config.d/50-redhat.conf": "Include /etc/crypto-policies/back-ends/opensshserver.config\n",
        "/etc/crypto-policies/back-ends/opensshserver.config": RHEL9_POLICY})
    assert run(root, "SSH-006").status is Status.PASS


@pytest.mark.parametrize("macs", ["hmac-sha1-96", "umac-64-etm@openssh.com", "hmac-md5-etm@openssh.com"])
def test_weak_macs_still_fail(tmp_path, macs):
    root = host(tmp_path, **{"/etc/ssh/sshd_config.d/10-macs.conf": f"MACs hmac-sha2-256,{macs}\n"})
    assert run(root, "SSH-006").status is Status.FAIL


def test_include_loop_terminates(tmp_path):
    root = host(tmp_path, **{"/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config\nPermitRootLogin no\n"})
    assert load(SystemView(root)) is not None


def test_unreadable_dropin_is_inconclusive_not_pass(tmp_path, monkeypatch):
    # Non-root run on an Ubuntu cloud image: 50-cloud-init.conf is 0600 and re-enables passwords,
    # the readable main file says "no". The visible files must not produce a pass.
    root = host(tmp_path, **{"/etc/ssh/sshd_config.d/50-cloud-init.conf": "PasswordAuthentication yes\n",
                             "/etc/ssh/sshd_config.d/00-hardening.conf": None,
                             "/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n"
                                                     "PasswordAuthentication no\nPermitRootLogin no\n"})
    real_read = SystemView.read

    def read(self, path):
        if path.endswith("50-cloud-init.conf"):
            raise Unreadable(f"{path}: permission denied (run as root for a full audit)")
        return real_read(self, path)

    monkeypatch.setattr(SystemView, "read", read)
    for cid in ("SSH-001", "SSH-002", "SSH-006"):
        r = run(root, cid)
        assert r.status is Status.INCONCLUSIVE and "50-cloud-init.conf" in r.evidence, (cid, r)


def test_no_ssh_server_is_not_applicable(tmp_path):
    root = host(tmp_path, **{"/etc/ssh/sshd_config": None, "/etc/ssh/sshd_config.d/00-hardening.conf": None})
    for cid in ("SSH-001", "SSH-006", "SVC-002"):
        assert run(root, cid).status is Status.NOT_APPLICABLE


# --- accounts -------------------------------------------------------------------------

def test_locked_accounts_are_not_empty_passwords(tmp_path):
    root = host(tmp_path, **{"/etc/shadow": "root:!:1::::::\nbin:*:1::::::\nx:!!:1::::::\n"})
    assert run(root, "ACC-002").status is Status.PASS


@POSIX
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root can read everything")
def test_unreadable_shadow_is_inconclusive(tmp_path):
    root = host(tmp_path)
    os.chmod(root / "etc/shadow", 0)
    try:
        r = run(root, "ACC-002")
    finally:
        os.chmod(root / "etc/shadow", 0o640)
    assert r.status is Status.INCONCLUSIVE and "root" in r.evidence


@pytest.mark.parametrize("rule", ["deploy ALL=(ALL) NOPASSWD:SETENV: ALL",
                                  "deploy ALL=(ALL) NOPASSWD: NOEXEC: ALL",
                                  "%ops ALL=(ALL:ALL) SETENV: NOPASSWD:ALL"])
def test_nopasswd_all_with_other_tags_fails(tmp_path, rule):
    root = host(tmp_path, **{"/etc/sudoers.d/deploy": rule + "\n"})
    assert run(root, "ACC-003").status is Status.FAIL


def test_nopasswd_for_one_command_is_ok(tmp_path):
    root = host(tmp_path, **{"/etc/sudoers.d/backup": "backup ALL=(root) NOPASSWD: /usr/bin/rsync\n"})
    assert run(root, "ACC-003").status is Status.PASS


def test_commented_nopasswd_is_ignored(tmp_path):
    root = host(tmp_path, **{"/etc/sudoers.d/old": "# deploy ALL=(ALL) NOPASSWD: ALL\n"})
    assert run(root, "ACC-003").status is Status.PASS


def test_no_sudo_is_not_applicable(tmp_path):
    root = host(tmp_path, **{"/etc/sudoers": None})
    assert run(root, "ACC-003").status is Status.NOT_APPLICABLE


def test_pass_max_days_missing_means_never(tmp_path):
    root = host(tmp_path, **{"/etc/login.defs": "UMASK 022\n"})
    r = run(root, "ACC-004")
    assert r.status is Status.FAIL and "not set" in r.evidence


# --- files ----------------------------------------------------------------------------

@POSIX
def test_shadow_000_is_fine(tmp_path):
    root = host(tmp_path)
    os.chmod(root / "etc/shadow", 0)
    assert run(root, "FILE-001").status is Status.PASS


@POSIX
def test_known_suid_only_passes_and_gtfo_flagged(tmp_path):
    root = host(tmp_path)
    assert run(root, "FILE-005").status is Status.PASS
    p = root / "usr/bin/python3"
    p.write_bytes(b"x")
    os.chmod(p, 0o4755)
    r = run(root, "FILE-005")
    assert r.status is Status.FAIL and "DANGEROUS: /usr/bin/python3" in r.details


# --- kernel ---------------------------------------------------------------------------

@POSIX  # SUID bits only exist on Linux; on Windows FILE-005 is inconclusive before it scans
def test_suid_scan_that_hits_the_limit_is_not_a_pass(tmp_path, monkeypatch):
    import bastion.checks.files as files
    root = host(tmp_path)
    for i in range(5):
        (root / f"usr/bin/tool{i}").write_text("")
    monkeypatch.setattr(files, "SUID_SCAN_LIMIT", 3)
    r = run(root, "FILE-005")
    assert r.status is Status.INCONCLUSIVE and "not checked" in r.evidence


def test_sysctl_source_order(tmp_path):
    root = host(tmp_path, **{"/usr/lib/sysctl.d/10-a.conf": "kernel.randomize_va_space = 0\n",
                             "/etc/sysctl.d/10-a.conf": "kernel.randomize_va_space = 1\n",
                             "/etc/sysctl.d/20-b.conf": "kernel.randomize_va_space = 2\n"})
    # /etc/sysctl.d/10-a.conf replaces /usr/lib/sysctl.d/10-a.conf; 20-b is applied after it
    assert sysctl(SystemView(root), "kernel.randomize_va_space")[0] == "2"


def test_running_value_beats_config(tmp_path):
    root = host(tmp_path, **{"/proc/sys/kernel/randomize_va_space": "0\n"})
    r = run(root, "KRN-001")
    assert r.status is Status.FAIL and "running kernel" in r.evidence


def test_kernel_default_is_labelled(tmp_path):
    root = host(tmp_path)
    assert "kernel default" in run(root, "KRN-004").evidence


def test_docker_host_gets_ip_forward_note(tmp_path):
    root = host(tmp_path, **{"/etc/sysctl.conf": "net.ipv4.ip_forward = 1\n", "/etc/docker/daemon.json": "{}"})
    r = run(root, "KRN-005")
    assert r.status is Status.FAIL and any("Docker" in d for d in r.details)


# --- services -------------------------------------------------------------------------

def test_firewalld_counts(tmp_path):
    root = host(tmp_path, **{"/etc/ufw/ufw.conf": None})
    (root / "etc/systemd/system/multi-user.target.wants/firewalld.service").write_text("")
    assert run(root, "SVC-001").status is Status.PASS


def test_nftables_without_drop_policy_fails(tmp_path):
    root = host(tmp_path, **{"/etc/ufw/ufw.conf": None, "/etc/nftables.conf": "table inet filter {}\n"})
    (root / "etc/systemd/system/multi-user.target.wants/nftables.service").write_text("")
    r = run(root, "SVC-001")
    assert r.status is Status.FAIL and "policy drop" in r.evidence


def test_fail2ban_local_overrides_conf(tmp_path):
    root = host(tmp_path, **{"/etc/fail2ban/jail.d/sshd.local": None,
                             "/etc/fail2ban/jail.local": "[sshd]\nenabled = true\n"})
    assert run(root, "SVC-002").status is Status.PASS


@pytest.mark.parametrize("conf, expect", [
    ('// APT::Periodic::Unattended-Upgrade "1";\n', Status.FAIL),            # commented out
    ('/* APT::Periodic::Unattended-Upgrade "1"; */\n', Status.FAIL),
    ('APT::Periodic::Unattended-Upgrade "1";\n', Status.PASS),
])
def test_apt_comments_are_ignored(tmp_path, conf, expect):
    root = host(tmp_path, **{"/etc/apt/apt.conf.d/20auto-upgrades": conf})
    assert run(root, "SVC-003").status is expect


def test_apt_last_file_wins(tmp_path):
    root = host(tmp_path, **{"/etc/apt/apt.conf.d/99-off": 'APT::Periodic::Unattended-Upgrade "0";\n'})
    r = run(root, "SVC-003")
    assert r.status is Status.FAIL and "99-off" in r.evidence


def test_fail2ban_jail_local_beats_jail_d_conf(tmp_path):
    # fail2ban reads jail.d/*.conf BEFORE jail.local, so jail.local has the last word
    root = host(tmp_path, **{"/etc/fail2ban/jail.d/sshd.local": None,
                             "/etc/fail2ban/jail.d/custom.conf": "[sshd]\nenabled = true\n",
                             "/etc/fail2ban/jail.local": "[sshd]\nenabled = false\n"})
    r = run(root, "SVC-002")
    assert r.status is Status.FAIL and "not enabled" in r.evidence


def test_fail2ban_debian_default_is_read_in_name_order(tmp_path):
    root = host(tmp_path, **{"/etc/fail2ban/jail.d/sshd.local": None,
                             "/etc/fail2ban/jail.d/00-off.conf": "[sshd]\nenabled = false\n",
                             "/etc/fail2ban/jail.d/defaults-debian.conf": "[sshd]\nenabled = true\n"})
    assert run(root, "SVC-002").status is Status.PASS


def test_dnf_host(tmp_path):
    root = host(tmp_path, **{"/etc/apt/apt.conf.d/20auto-upgrades": None,
                             "/etc/apt/apt.conf.d/50unattended-upgrades": None})
    import shutil
    shutil.rmtree(root / "etc/apt", ignore_errors=True)
    (root / "etc/dnf").mkdir()
    assert run(root, "SVC-003").status is Status.FAIL
    (root / "etc/systemd/system/timers.target.wants").mkdir()
    (root / "etc/systemd/system/timers.target.wants/dnf-automatic-install.timer").write_text("")
    assert run(root, "SVC-003").status is Status.PASS


def test_tmp_missing_noexec(tmp_path):
    root = host(tmp_path, **{"/etc/fstab": "tmpfs /tmp tmpfs defaults,nosuid 0 0\n"})
    r = run(root, "SVC-004")
    assert r.status is Status.FAIL and "noexec" in r.evidence


@pytest.mark.parametrize("mounts, expect, text", [
    ("/dev/sda1 / ext4 rw 0 0\n", Status.FAIL, "not mounted yet"),          # fstab edited, no reboot
    ("tmpfs /tmp tmpfs rw,nosuid,nodev,size=50% 0 0\n", Status.FAIL, "missing noexec"),  # Debian 13 tmp.mount
    ("tmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0\n", Status.PASS, "running system"),
])
def test_live_tmp_uses_kernel_mount_table(tmp_path, monkeypatch, mounts, expect, text):
    root = host(tmp_path, **{"/proc/self/mounts": mounts})  # hardened fstab has a noexec /tmp line
    monkeypatch.setattr(SystemView, "is_live", property(lambda self: True))
    r = run(root, "SVC-004")
    assert r.status is expect and text in r.evidence, r


@POSIX
def test_owner_is_checked_only_on_live_system(tmp_path):
    root = host(tmp_path)
    system = SystemView(root)
    assert system.check_owner is False  # offline copy: owner is whoever copied it
    system.check_owner = True
    if os.stat(root / "etc/shadow").st_uid != 0:
        from bastion.checks.files import shadow
        from bastion.checks import all_checks as _ac
        info = next(c for c, _ in _ac() if c.id == "FILE-001")
        r = shadow(system, info)
        assert r.status is Status.FAIL and "not owned by root" in r.evidence
