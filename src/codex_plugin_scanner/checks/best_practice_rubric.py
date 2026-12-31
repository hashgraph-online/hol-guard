"""Shared canonical best-practices rubric and local reply binding."""

from functools import lru_cache
from typing import TypedDict, cast

from ..models import CheckResult
from .best_practice_observations import Issue, Observation
from .category_hygiene_rubric import materialize_observed_check, read_category_rubric
from .category_native import CheckContract
from .category_observed_binding import CheckBinding, FindingBinding

RUBRIC_SHA = "f34808700d0166142613b0cc6c005943855a56dd42fed9b763fcd87581aff56a"


class Rubric(TypedDict):
    schema: str
    checks: dict[str, dict[str, tuple[str, int, bool, bool, bool, str, str | None]]]
    issues: dict[str, tuple[str, str, str, str, str | None]]
    reasons: list[str]


@lru_cache(maxsize=1)
def rubric() -> Rubric:
    return cast(Rubric, read_category_rubric("best-practices.v1.json", RUBRIC_SHA, "Best practices"))


def issues_for(observation: Observation, rule: str | None) -> tuple[Issue, ...]:
    path = rubric()["issues"][rule][4] if rule else None
    return (Issue(path),) if path is not None else observation.issues


def binding(observation: Observation) -> tuple[CheckContract, CheckBinding]:
    table = rubric()
    name, points, passed, applicable, complete, message, rule = table["checks"][observation.check][observation.state]
    issues = issues_for(observation, rule)
    findings = []
    rules: dict[str, str] = {}
    if rule:
        severity, title, description, remediation, _ = table["issues"][rule]
        rules[rule] = severity
        findings = [
            FindingBinding(rule, row.path, description.format(path=row.path, reason=row.reason), title, remediation)
            for row in issues
        ]
    if observation.check == "frontmatter" and observation.state == "invalid":
        complete = not any(row.reason == "file could not be read" for row in issues)
        detail = ", ".join(f"{row.path} ({row.reason})" for row in issues)
    else:
        detail = ", ".join(row.path for row in issues)
    message = message.format(label=observation.label, issues=detail)
    return CheckContract(
        name, points, rules, completed=complete, applicable=applicable, expected_passed=passed
    ), CheckBinding(tuple(findings), message, applicable=applicable, completed=complete, passed=passed)


def materialize(observation: Observation) -> CheckResult:
    contract, expected = binding(observation)
    return materialize_observed_check(contract, expected, "best-practices")


def wire(observations: tuple[Observation, ...]) -> tuple[dict[str, object], tuple[str, ...]]:
    labels: dict[str, int] = {}

    def slot(label: str | None) -> int | None:
        return None if label is None else labels.setdefault(label, len(labels))

    table = rubric()
    rows = [
        {
            "check": row.check,
            "state": row.state,
            "label": slot(row.label),
            "issues": [
                {"path": slot(issue.path), "reason": issue.reason}
                for issue in issues_for(row, table["checks"][row.check][row.state][-1])
            ],
        }
        for row in observations
    ]
    return {"rubric_sha256": RUBRIC_SHA, "checks": rows}, tuple(labels)
