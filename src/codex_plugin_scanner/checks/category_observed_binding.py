"""Validate native category outcomes against already-captured finite observations."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from ..models import CheckResult
from .category_native import NativeCategoryValidationError


@dataclass(frozen=True, slots=True)
class FindingBinding:
    rule: str
    path: str | None
    description: str
    title: str
    remediation: str | None
    line_number: int | None = None


@dataclass(frozen=True, slots=True)
class CheckBinding:
    findings: tuple[FindingBinding, ...] = ()
    message: str = ""
    applicable: bool = True
    completed: bool = True
    passed: bool | None = None


def require_observed_checks(checks: Sequence[CheckResult], expected: Sequence[CheckBinding]) -> None:
    """Tighten the generic score contract with exact ordered observed finding identities.

    The selected runtime remains responsible for scoring. This checks the
    returned outcome and locations against the request's already-known facts.
    """
    if len(checks) != len(expected):
        raise NativeCategoryValidationError("Invalid native scanner observed category result.")
    for check, binding in zip(checks, expected, strict=True):
        actual = tuple(
            FindingBinding(
                finding.rule_id,
                finding.file_path,
                finding.description,
                finding.title,
                finding.remediation,
                finding.line_number,
            )
            for finding in check.findings
        )
        if (
            check.passed != (not binding.findings if binding.passed is None else binding.passed)
            or check.applicable != binding.applicable
            or check.completed != binding.completed
            or check.message != binding.message
            or actual != binding.findings
        ):
            raise NativeCategoryValidationError("Invalid native scanner observed category result.")
