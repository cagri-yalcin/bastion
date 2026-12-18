"""Check registry. Each module registers (Check, function) pairs with @check."""

from __future__ import annotations

from typing import Callable

from bastion.model import Check, Result, Severity
from bastion.system import SystemView

CheckFn = Callable[[SystemView], Result]
REGISTRY: list[tuple[Check, CheckFn]] = []


def check(id: str, title: str, category: str, severity: Severity, rationale: str, references=()):
    info = Check(id, title, category, severity, rationale, tuple(references))

    def register(fn: Callable[[SystemView, Check], Result]) -> Callable:
        if any(c.id == id for c, _ in REGISTRY):
            raise ValueError(f"duplicate check id {id}")
        REGISTRY.append((info, lambda system, _fn=fn, _info=info: _fn(system, _info)))
        return fn

    return register


def all_checks() -> list[tuple[Check, CheckFn]]:
    # Import modules for their side effect of registering checks.
    from bastion.checks import accounts, files, kernel, services, ssh  # noqa: F401

    return list(REGISTRY)
