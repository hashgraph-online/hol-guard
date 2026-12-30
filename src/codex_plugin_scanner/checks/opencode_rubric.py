"""Canonical static OpenCode display rubric for prior compatibility and bound validation."""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from importlib.resources import files
from typing import TypedDict, cast

from ..models import CheckResult, Finding, Severity
from .category_native import CheckContract
from .category_observed_binding import CheckBinding, FindingBinding
from .opencode_observations import Observation

RUBRIC_SHA = "853d9962da5fe66e6453f59f595585b07f4ac9931c4f535935c04dc5698c3538"


class Rubric(TypedDict):
    schema: str
    checks: dict[str, tuple[str, int, str, str, str]]
    issues: dict[str, tuple[str, str, str, str, str]]
    reasons: dict[str, str]


@lru_cache(maxsize=1)
def rubric() -> Rubric:
    resource = files("codex_plugin_scanner").joinpath("guard/contracts/data/scanner/opencode-category.v1.json")
    with resource.open("rb") as stream:
        raw = stream.read(16_385).replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != RUBRIC_SHA:
        raise ValueError("Packaged OpenCode rubric digest mismatch.")
    return cast(Rubric, json.loads(raw))


def binding(observation: Observation) -> tuple[CheckContract, CheckBinding]:
    table = rubric()
    name, points, none, passed, failed = table["checks"][observation.check]
    findings = []
    rules: dict[str, str] = {}
    for issue in observation.issues:
        rule, severity, title, description, remediation = table["issues"][issue.kind]
        text = description.format(
            path=issue.path,
            value=issue.value,
            reason=table["reasons"][issue.reason] if issue.reason is not None else None,
        )
        findings.append(FindingBinding(rule, issue.path, text, title, remediation))
        rules[rule] = severity
    applicable = observation.check == "config" or observation.state != "none"
    if observation.state == "none":
        message = none
    elif observation.state == "pass":
        message = passed.format(label=observation.label)
    elif observation.check == "config" and len(findings) == 1:
        message = findings[0].description
    else:
        message = failed.format(count=len(findings))
    return CheckContract(name, points, rules, applicable=applicable), CheckBinding(
        tuple(findings),
        message,
        applicable=applicable,
    )


def materialize(observation: Observation) -> CheckResult:
    contract, expected = binding(observation)
    findings = tuple(
        Finding(
            rule_id=row.rule,
            severity=Severity(contract.rules[row.rule]),
            category="opencode",
            title=row.title,
            description=row.description,
            remediation=row.remediation,
            file_path=row.path,
        )
        for row in expected.findings
    )
    maximum = contract.max_points if expected.applicable else 0
    return CheckResult(
        name=contract.name,
        passed=not findings,
        points=maximum if not findings else 0,
        max_points=maximum,
        message=expected.message,
        applicable=expected.applicable,
        completed=expected.completed,
        findings=findings,
    )


def wire(observations: tuple[Observation, ...]) -> tuple[dict[str, object], tuple[str, ...]]:
    labels: dict[str, int] = {}

    def slot(label: str | None) -> int | None:
        return None if label is None else labels.setdefault(label, len(labels))

    rows = [
        {
            "check": row.check,
            "state": row.state,
            "label": slot(row.label),
            "issues": [
                {"kind": issue.kind, "path": slot(issue.path), "value": slot(issue.value), "reason": issue.reason}
                for issue in row.issues
            ],
        }
        for row in observations
    ]
    return {"rubric_sha256": RUBRIC_SHA, "checks": rows}, tuple(labels)
