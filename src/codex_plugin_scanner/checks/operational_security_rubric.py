"""Canonical operational security result rubric and observation binding."""

from functools import lru_cache
from typing import TypedDict, cast

from ..models import CheckResult
from .category_hygiene_rubric import materialize_observed_check, read_category_rubric
from .category_native import CheckContract
from .category_observed_binding import CheckBinding, FindingBinding
from .operational_security_observations import Observation

RUBRIC_SHA = "ab99e9fd6b719c9a131fc5639cc9d88cf1934c329b7ad07d9e01e1554d66c139"


class Rubric(TypedDict):
    schema: str
    checks: dict[str, dict[str, tuple[str, int, bool, bool, bool, str]]]
    issues: dict[str, tuple[str, str, str, str, str]]
    npm_events: list[str]


@lru_cache(maxsize=1)
def rubric() -> Rubric:
    return cast(Rubric, read_category_rubric("operational-security.v1.json", RUBRIC_SHA, "Operational security"))


def binding(row: Observation) -> tuple[CheckContract, CheckBinding]:
    table = rubric()
    name, points, passed, applicable, completed, message = table["checks"][row.check][row.state]
    findings = []
    rules: dict[str, str] = {}
    for issue in row.issues:
        rule, severity, title, description, remediation = table["issues"][issue.kind]
        events = ", ".join((issue.reference or "").split(","))
        lifecycle = f"package.json declares these npm install lifecycle scripts: {events}."
        findings.append(
            FindingBinding(
                rule,
                issue.path,
                description.format(path=issue.path, reference=issue.reference, events=lifecycle),
                title,
                remediation,
                issue.line,
            )
        )
        rules[rule] = severity
    details = (
        ", ".join(f"{issue.path}:{issue.reference}" for issue in row.issues[:3])
        if row.check == "actions"
        else ", ".join(issue.path for issue in row.issues)
    )
    if row.check == "npm-install" and row.state == "observed":
        passed = completed = row.completed
        message = (
            " ".join(item.description for item in findings) or "No npm install lifecycle hooks found."
            if completed
            else "Some npm install lifecycle declarations could not be inspected."
        )
    else:
        message = message.format(issues=details)
    return CheckContract(
        name,
        points,
        rules,
        completed=completed,
        applicable=applicable,
        expected_passed=passed,
        expected_lines=tuple(item.line_number for item in findings),
    ), CheckBinding(tuple(findings), message, applicable=applicable, completed=completed, passed=passed)


def materialize(row: Observation) -> CheckResult:
    contract, expected = binding(row)
    return materialize_observed_check(contract, expected, "operational-security")


def wire(observations: tuple[Observation, ...]) -> tuple[dict[str, object], tuple[str, ...]]:
    labels: dict[str, int] = {}

    def slot(label: str | None) -> int | None:
        return None if label is None else labels.setdefault(label, len(labels))

    rows = [
        {
            "check": row.check,
            "state": row.state,
            "completed": row.completed,
            "issues": [
                {
                    "kind": issue.kind,
                    "path": slot(issue.path),
                    "reference": slot(issue.reference) if issue.kind == "unpinned" else None,
                    "events": (issue.reference or "").split(",") if issue.kind == "lifecycle" else [],
                    "line": issue.line,
                }
                for issue in row.issues
            ],
        }
        for row in observations
    ]
    return {"rubric_sha256": RUBRIC_SHA, "checks": rows}, tuple(labels)
