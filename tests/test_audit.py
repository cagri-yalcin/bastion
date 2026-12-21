import json
import os
import sys

import pytest

import hosts
from bastion.audit import grade, run_audit, score
from bastion.checks import all_checks
from bastion.cli import main
from bastion.model import Result, Severity, Status
from bastion.report import render_html, write_fixes
from bastion.system import SystemView

POSIX = pytest.mark.skipif(os.name == "nt", reason="Unix permission bits are not available on Windows")


def statuses(report):
    return {r["id"]: r["status"] for r in report["results"]}


@pytest.fixture
def hardened(tmp_path):
    return hosts.hardened(tmp_path / "hardened")


@pytest.fixture
def weak(tmp_path):
    return hosts.weak(tmp_path / "weak")


# --- registry --------------------------------------------------------------------

def test_registry_ids_unique_and_complete():
    ids = [c.id for c, _ in all_checks()]
    assert len(ids) == len(set(ids)) == 26
    for c, _ in all_checks():
        assert c.rationale and c.title and c.category


# --- whole-host behaviour ----------------------------------------------------------

@POSIX
def test_hardened_host_scores_100(hardened):
    report = run_audit(SystemView(hardened))
    failed = [r for r in report["results"] if r["status"] != "pass"]
    assert failed == [], failed
    assert report["score"] == 100 and report["grade"] == "A"
    assert report["host"]["os"] == "Ubuntu 24.04.1 LTS" and report["host"]["hostname"] == "web-01"


@POSIX
def test_weak_host_fails_everything_planted(weak):
    st = statuses(run_audit(SystemView(weak)))
    planted = ["ACC-001", "ACC-002", "ACC-003", "ACC-004", "ACC-005", "SSH-001", "SSH-002", "SSH-003", "SSH-004",
               "SSH-005", "SSH-006", "FILE-001", "FILE-002", "FILE-004", "FILE-005", "KRN-001", "KRN-002",
               "KRN-003", "KRN-005", "SVC-001", "SVC-002", "SVC-003", "SVC-004", "SVC-005"]
    assert [i for i in planted if st[i] != "fail"] == []


@POSIX
def test_weak_host_score_is_zero_and_fails_are_sorted(weak):
    report = run_audit(SystemView(weak))
    assert report["score"] == 0 and report["grade"] == "F"
    order = [r["severity"] for r in report["results"] if r["status"] == "fail"]
    rank = [s.value for s in Severity]
    assert order == sorted(order, key=rank.index)


def test_audit_is_read_only(weak):
    before = {p: (p.stat().st_mode, p.read_bytes()) for p in weak.rglob("*") if p.is_file()}
    run_audit(SystemView(weak))
    after = {p: (p.stat().st_mode, p.read_bytes()) for p in weak.rglob("*") if p.is_file()}
    assert before == after


def test_empty_root_gives_no_false_passes(tmp_path):
    report = run_audit(SystemView(tmp_path, posix_perms=True))
    st = statuses(report)
    assert st["ACC-001"] == "inconclusive" and st["ACC-002"] == "inconclusive"
    assert st["SSH-001"] == "not_applicable"
    assert report["summary"]["pass"] <= 6  # only kernel defaults / absent legacy services may pass


def test_broken_check_becomes_inconclusive(monkeypatch, hardened):
    import bastion.audit as audit

    info, _ = all_checks()[0]

    def boom(system):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(audit, "all_checks", lambda: [(info, boom)])
    [r] = run_audit(SystemView(hardened))["results"]
    assert r["status"] == "inconclusive" and "kaboom" in r["evidence"]


def test_windows_copy_never_fails_on_permissions(weak):
    st = statuses(run_audit(SystemView(weak, posix_perms=False)))
    for cid in ("FILE-001", "FILE-002", "FILE-003", "FILE-004", "FILE-005"):
        assert st[cid] == "inconclusive"


def test_symlink_outside_root_is_not_followed(tmp_path):
    secret = tmp_path / "outside.txt"
    secret.write_text("root::0:0::/root:/bin/bash\n")
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    try:
        os.symlink(secret, root / "etc" / "passwd")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not supported")
    assert SystemView(root).read("/etc/passwd") is None


# --- score ---------------------------------------------------------------------------

def test_score_and_grades():
    from bastion.model import Check
    info = Check("T-1", "t", "Test", Severity.CRITICAL, "r")
    assert score([]) == 100
    assert score([Result(info, Status.FAIL, "x")]) == 100 - 15
    assert score([Result(info, Status.PASS, "x"), Result(info, Status.INCONCLUSIVE, "x")]) == 100
    assert [grade(p) for p in (100, 90, 89, 75, 60, 40, 39)] == ["A", "A", "B", "B", "C", "D", "F"]


# --- reports -------------------------------------------------------------------------

@POSIX
def test_cli_writes_reports(weak, tmp_path, capsys):
    out = tmp_path / "out"
    assert main(["--root", str(weak), "--out", str(out)]) == 0
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert data["score"] == 0 and data["summary"]["fail"] == 24
    assert (out / "report.html").read_text(encoding="utf-8").startswith("<!doctype html>")
    console = capsys.readouterr().out
    assert "Score: 0/100 (grade F)" in console and "[FAIL] critical ACC-001" in console


def test_fix_script_is_fully_commented(weak, tmp_path):
    path = write_fixes(run_audit(SystemView(weak)), tmp_path / "fixes.sh")
    lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    active = [l for l in lines if not l.startswith("#")]
    assert active == ["set -euo pipefail"]
    assert any("sudo passwd -l toor" in l for l in lines)


def test_html_escapes_host_data(tmp_path):
    root = hosts.build(tmp_path / "x", {**hosts.HARDENED, "/etc/hostname": "<script>alert(1)</script>\n",
                                        "/etc/passwd": hosts.PASSWD + "<img src=x>:x:0:0::/:/bin/sh\n"})
    html = render_html(run_audit(SystemView(root)))
    assert "<script>alert" not in html and "<img src=x>" not in html
    assert "&lt;script&gt;" in html
    assert "default-src 'none'" in html


def test_only_filter(hardened, capsys):
    main(["--root", str(hardened), "--only", "ssh", "-v"])
    out = capsys.readouterr().out
    assert "SSH-001" in out and "ACC-001" not in out and "KRN-001" not in out


@pytest.mark.parametrize("spec, expect", [
    ("FILE,KRN", {"FILE-001", "FILE-005", "KRN-001", "KRN-005"}),  # README IDs are prefixes, not categories
    ("svc-001,acc", {"SVC-001", "ACC-001", "ACC-005"}),
    ("Network", {"SVC-001", "SVC-002", "SVC-005"}),
])
def test_only_accepts_id_prefixes(hardened, capsys, spec, expect):
    assert main(["--root", str(hardened), "--only", spec, "-v"]) == 0
    out = capsys.readouterr().out
    assert all(cid in out for cid in expect), out
    assert "0 fail, 0 pass" not in out


def test_only_unknown_token_is_an_error_not_a_perfect_score(hardened, capsys):
    assert main(["--root", str(hardened), "--only", "SVC-001,nonsense", "--fail-under", "90"]) == 2
    assert "nonsense" in capsys.readouterr().err
    assert main(["--root", str(hardened), "--only", ","]) == 2


def test_unwritable_out_is_a_clean_error(hardened, tmp_path, capsys):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    assert main(["--root", str(hardened), "--out", str(blocker / "sub")]) == 2
    assert "cannot write reports" in capsys.readouterr().err


def test_fail_under_exit_code(weak, hardened):
    assert main(["--root", str(weak), "--fail-under", "50"]) == 1
    assert main(["--root", str(hardened), "--fail-under", "50", "--only", "SSH"]) == 0
    assert main(["--root", str(weak), "--fail-under", "101"]) == 2


def test_bad_root(tmp_path, capsys):
    assert main(["--root", str(tmp_path / "missing")]) == 2
