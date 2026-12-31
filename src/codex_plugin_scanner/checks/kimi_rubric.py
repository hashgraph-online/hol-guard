"""Canonical Kimi report rubric and exact local binding for selected native results."""

from __future__ import annotations

import re
from functools import lru_cache
from typing import TypedDict, cast

from ..models import CheckResult
from .category_native import CheckContract
from .category_observed_binding import CheckBinding, FindingBinding, materialize_observed_check, read_category_rubric
from .kimi_observations import Observation

RUBRIC_SHA = "5fb9d4ae9c12ee7ef0e0ee4504d5e310ea2301443f02c51c47cb4374c1f50ea6"


class Rubric(TypedDict):
    schema: str
    checks: dict[str, tuple[str, int, str, str, str]]
    issues: dict[str, tuple[str, str, str, str, str, int]]


@lru_cache(maxsize=1)
def rubric() -> Rubric:
    return cast(Rubric, read_category_rubric("kimi-category.v1.json", RUBRIC_SHA, "Kimi"))


def _render(text: str, args: tuple[str, ...]) -> str:
    return re.sub(r"\{([0-9]+)\}", lambda match: args[int(match[1])], text)


def binding(observation: Observation) -> tuple[CheckContract, CheckBinding]:
    table = rubric()
    name, points, absent, passed, failed = table["checks"][observation.check]
    findings: list[FindingBinding] = []
    rules: dict[str, str] = {}
    for issue in observation.issues:
        rule, severity, title, description, remediation, _arity = table["issues"][issue.kind]
        args = issue.arguments
        findings.append(
            FindingBinding(
                rule,
                observation.label,
                _render(description, args),
                _render(title, args),
                _render(remediation, args),
            )
        )
        rules[rule] = severity
    if not observation.applicable:
        message = absent
    elif not findings:
        message = passed
    elif observation.issues[0].kind == "manifest-invalid":
        message = "Kimi manifest could not be parsed: " + observation.issues[0].arguments[0] + "."
    elif observation.issues[0].kind == "mcp-servers-invalid":
        message = findings[0].description
    else:
        message = failed.format(count=len(findings))
    return CheckContract(name, points, rules, applicable=observation.applicable), CheckBinding(
        tuple(findings), message, applicable=observation.applicable
    )


def materialize(observation: Observation) -> CheckResult:
    contract, expected = binding(observation)
    return materialize_observed_check(contract, expected, "kimi")


def wire(
    observations: tuple[Observation, ...],
) -> tuple[dict[str, object], tuple[str, ...]]:
    labels: dict[str, int] = {}

    def slot(value: str) -> int:
        return labels.setdefault(value, len(labels))

    rows = [
        {
            "check": obs.check,
            "label": slot(obs.label),
            "applicable": obs.applicable,
            "issues": [
                {
                    "kind": issue.kind,
                    "arguments": [slot(arg) for arg in issue.arguments],
                }
                for issue in obs.issues
            ],
        }
        for obs in observations
    ]
    return {"rubric_sha256": RUBRIC_SHA, "checks": rows}, tuple(labels)
