"""Validate native category outcomes against already-captured finite observations."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TypeVar

from ..models import CheckResult
from .category_native import CheckContract, NativeCategoryValidationError, run_native_category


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


ObservationT = TypeVar("ObservationT")


def project_observed_category(
    category: str,
    read: Callable[[], tuple[ObservationT, ...]],
    *,
    wire: Callable[[tuple[ObservationT, ...]], tuple[dict[str, object], tuple[str, ...]]],
    materialize: Callable[[ObservationT], CheckResult],
    binding: Callable[[ObservationT], tuple[CheckContract, CheckBinding]],
    observation_name: str | None = None,
) -> tuple[CheckResult, ...]:
    """Project one complete category from its captured, locally bound observations."""
    captured: list[tuple[ObservationT, ...]] = []

    def prepare() -> tuple[dict[str, object], tuple[str, ...]]:
        if captured:
            name = category if observation_name is None else observation_name
            raise NativeCategoryValidationError(f"Repeated {name} category observation.")
        observations = read()
        captured.append(observations)
        return wire(observations)

    def compatibility() -> tuple[CheckResult, ...]:
        return tuple(materialize(row) for row in (captured[0] if captured else read()))

    def contracts() -> tuple[CheckContract, ...]:
        return tuple(binding(row)[0] for row in captured[0])

    result = run_native_category(
        category,
        prepare,
        compatibility,
        contracts,
        allow_captured_fallback=True,
        require_dispatch_for_bounded_request=True,
    )
    if captured:
        require_observed_checks(result, tuple(binding(row)[1] for row in captured[0]))
    return result
