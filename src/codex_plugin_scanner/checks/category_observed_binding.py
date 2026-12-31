"""Validate native category outcomes against already-captured finite observations."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from importlib.resources import files

from ..models import CheckResult, Finding, Severity
from .category_native import CheckContract, NativeCategoryValidationError


@dataclass(frozen=True, slots=True)
class FindingBinding:
    rule: str
    path: str | None
    description: str
    title: str
    remediation: str | None


@dataclass(frozen=True, slots=True)
class CheckBinding:
    findings: tuple[FindingBinding, ...] = ()
    message: str = ""
    applicable: bool = True
    completed: bool = True


def require_observed_checks(checks: Sequence[CheckResult], expected: Sequence[CheckBinding]) -> None:
    """Tighten the generic score contract with exact ordered observed finding identities.

    The selected runtime remains responsible for scoring. This checks the
    returned outcome and locations against the request's already-known facts.
    """
    if len(checks) != len(expected):
        raise NativeCategoryValidationError("Invalid native scanner observed category result.")
    for check, binding in zip(checks, expected, strict=True):
        actual = tuple(
            FindingBinding(finding.rule_id, finding.file_path, finding.description, finding.title, finding.remediation)
            for finding in check.findings
        )
        if (
            check.passed != (not binding.findings)
            or check.applicable != binding.applicable
            or check.completed != binding.completed
            or check.message != binding.message
            or actual != binding.findings
        ):
            raise NativeCategoryValidationError("Invalid native scanner observed category result.")


def read_category_rubric(filename: str, digest: str, display_name: str) -> object:
    """Load the exact packaged rubric with normalized checkout line endings."""
    resource = files("codex_plugin_scanner").joinpath(f"guard/contracts/data/scanner/{filename}")
    with resource.open("rb") as stream:
        raw = stream.read(16_385).replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"Packaged {display_name} rubric digest mismatch.")
    return json.loads(raw)


def materialize_observed_check(contract: CheckContract, expected: CheckBinding, category: str) -> CheckResult:
    """Materialize the finding-based compatibility check from observed rows."""
    findings = tuple(
        Finding(
            row.rule,
            Severity(contract.rules[row.rule]),
            category,
            row.title,
            row.description,
            row.remediation,
            row.path,
        )
        for row in expected.findings
    )
    maximum = contract.max_points if expected.applicable else 0
    return CheckResult(
        contract.name,
        not findings,
        maximum if not findings else 0,
        maximum,
        expected.message,
        findings,
        applicable=expected.applicable,
        completed=expected.completed,
    )
