# Module: command line
# Author: cagri-yalcin

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from bastion import __version__
from bastion.audit import run_audit
from bastion.checks import all_checks
from bastion.report import format_console, write_fixes, write_html, write_json
from bastion.system import SystemView

EXIT_OK = 0
EXIT_FAILURES = 1  # only with --fail-under
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bastion",
        description="Read-only Linux server hardening audit. Changes nothing on the host.",
    )
    p.add_argument("--root", default="/", help="Audit a mounted disk image or copied file tree instead of / "
                                               "(default: the running system)")
    p.add_argument("--out", help="Write report.json, report.html and fixes.sh to this folder")
    p.add_argument("--only", help="Comma-separated check IDs, ID prefixes or categories (e.g. SSH,FILE-001,SVC)")
    p.add_argument("--fail-under", type=int, metavar="SCORE",
                   help="Exit with code 1 if the score is below SCORE (for CI pipelines)")
    p.add_argument("-v", "--verbose", action="store_true", help="Also list passed checks")
    p.add_argument("--version", action="version", version=f"bastion {__version__}")
    return p


def select_checks(spec: str) -> tuple[set[str], list[str]]:
    """Check IDs selected by --only, and the tokens that matched nothing.

    A token can be a check ID (SSH-001), an ID prefix (SSH, FILE, SVC) or a category (Network),
    in any case. An unknown token is an error: silently auditing nothing would score 100/100.
    """
    selected, unknown = set(), []
    for token in (t.strip() for t in spec.split(",")):
        if not token:
            continue
        t = token.upper()
        hits = {c.id for c, _ in all_checks()
                if c.id == t or c.id.split("-", 1)[0] == t or c.category.upper() == t}
        if hits:
            selected |= hits
        else:
            unknown.append(token)
    if not selected and not unknown:
        unknown.append(repr(spec))
    return selected, unknown


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    root = Path(args.root)
    if not root.is_dir():
        print(f"bastion: --root {args.root!r} is not a directory", file=sys.stderr)
        return EXIT_USAGE
    if args.fail_under is not None and not 0 <= args.fail_under <= 100:
        print("bastion: --fail-under must be between 0 and 100", file=sys.stderr)
        return EXIT_USAGE
    only = None
    if args.only:
        only, unknown = select_checks(args.only)
        if unknown:
            print(f"bastion: --only: unknown check or category {', '.join(unknown)} "
                  f"(use check IDs like SSH-001, ID prefixes like SSH, FILE, SVC, or categories like Network)",
                  file=sys.stderr)
            return EXIT_USAGE

    system = SystemView(root)
    report = run_audit(system, only)
    report["host"]["root_user"] = (not system.is_live) or (hasattr(os, "geteuid") and os.geteuid() == 0)
    print(format_console(report, verbose=args.verbose))

    if args.out:
        out = Path(args.out)
        try:
            print(f"\n[report] {write_json(report, out / 'report.json')}")
            print(f"[report] {write_html(report, out / 'report.html')}")
            print(f"[fixes]  {write_fixes(report, out / 'fixes.sh')}  (all lines commented out - review first)")
        except OSError as exc:
            print(f"bastion: cannot write reports to {args.out!r}: {exc.strerror or exc}", file=sys.stderr)
            return EXIT_USAGE

    if args.fail_under is not None and report["score"] < args.fail_under:
        print(f"\n[ci] score {report['score']} is below {args.fail_under}", file=sys.stderr)
        return EXIT_FAILURES
    return EXIT_OK
