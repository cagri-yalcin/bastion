# Module: result model
# Author: cagri-yalcin
#
# One Result = one check against one host. Four states, on purpose:
#   PASS            the control is in place
#   FAIL            the control is missing or weak
#   NOT_APPLICABLE  the check ran and decided it does not apply here
#                   (e.g. SSH checks on a host without an SSH server)
#   INCONCLUSIVE    the check could not decide (file unreadable, needs root)
# A check that crashes is reported as INCONCLUSIVE, never as PASS.

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Status(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    NOT_APPLICABLE = "not_applicable"
    INCONCLUSIVE = "inconclusive"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# Points a failed check removes from the 100-point score.
WEIGHT = {Severity.CRITICAL: 15, Severity.HIGH: 8, Severity.MEDIUM: 4, Severity.LOW: 2, Severity.INFO: 0}
SEVERITY_ORDER = list(Severity)


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    category: str
    severity: Severity
    rationale: str  # why this control matters
    references: tuple[str, ...] = ()


@dataclass
class Result:
    check: Check
    status: Status
    evidence: str  # what was observed, short and factual
    fix: str = ""  # shell commands to review and apply by hand
    details: list[str] = field(default_factory=list)

    @property
    def severity(self) -> Severity:
        return self.check.severity if self.status is Status.FAIL else Severity.INFO

    def to_dict(self) -> dict:
        data = asdict(self.check)
        data["severity"] = self.check.severity.value
        data["references"] = list(self.check.references)
        data.update(status=self.status.value, evidence=self.evidence, fix=self.fix, details=self.details)
        return data
