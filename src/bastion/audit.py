# Module: run every check and compute the score
# Author: cagri-yalcin

from __future__ import annotations

import platform
import re
from datetime import datetime, timezone

from bastion import __version__
from bastion.checks import all_checks
from bastion.model import WEIGHT, Result, SEVERITY_ORDER, Status
from bastion.system import SystemView, Unreadable


def host_facts(system: SystemView) -> dict:
    facts = {"root": str(system.root) if not system.is_live else "/", "live": system.is_live}
    try:
        osr = system.read("/etc/os-release") or ""
    except Unreadable:
        osr = ""
    m = re.search(r'^PRETTY_NAME="?([^"\n]+)"?', osr, re.M)
    facts["os"] = m.group(1) if m else "unknown"
    try:
        facts["hostname"] = (system.read("/etc/hostname") or "").strip() or "unknown"
    except Unreadable:
        facts["hostname"] = "unknown"
    if system.is_live:
        facts["kernel"] = platform.release()
    return facts


def run_audit(system: SystemView, only: set[str] | None = None) -> dict:
    results: list[Result] = []
    for info, fn in all_checks():
        if only and info.id not in only and info.category.lower() not in only:
            continue
        try:
            res = fn(system)
        except Exception as exc:  # a broken check must never look like a pass
            res = Result(info, Status.INCONCLUSIVE, f"check error: {type(exc).__name__}: {exc}")
        results.append(res)
    return build_report(results, system)


def score(results: list[Result]) -> int:
    lost = sum(WEIGHT[r.check.severity] for r in results if r.status is Status.FAIL)
    return max(0, 100 - lost)


def grade(points: int) -> str:
    return "A" if points >= 90 else "B" if points >= 75 else "C" if points >= 60 else "D" if points >= 40 else "F"


def build_report(results: list[Result], system: SystemView) -> dict:
    order = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    results = sorted(results, key=lambda r: (r.status is not Status.FAIL, order[r.check.severity], r.check.id))
    counts = {s.value: sum(1 for r in results if r.status is s) for s in Status}
    points = score(results)
    return {
        "schema_version": "1.0",
        "tool": {"name": "bastion", "version": __version__},
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "host": host_facts(system),
        "score": points,
        "grade": grade(points),
        "summary": {**counts, "checks": len(results),
                    "fail_by_severity": {s.value: sum(1 for r in results if r.status is Status.FAIL
                                                      and r.check.severity is s) for s in SEVERITY_ORDER}},
        "results": [r.to_dict() for r in results],
        "note": ("Read-only audit: Bastion did not change anything. Review every suggested fix before "
                 "applying it; a score is a guide, not a certification."),
    }
