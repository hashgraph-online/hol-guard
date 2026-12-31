"""Shared compatibility rendering for the Codex hygiene rubrics."""

from __future__ import annotations

import hashlib
import json
from importlib.resources import files

from ..models import CheckResult, Finding, Severity
from .category_native import CheckContract
from .category_observed_binding import CheckBinding


def read_category_rubric(filename: str, digest: str, display_name: str) -> object:
    """Load the exact packaged rubric with normalized checkout line endings."""
    resource = files("codex_plugin_scanner").joinpath(f"guard/contracts/data/scanner/{filename}")
    with resource.open("rb") as stream:
        raw = stream.read(16_385).replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"Packaged {display_name} rubric digest mismatch.")
    return json.loads(raw)


def label_slot(labels: dict[str, int], label: str | None) -> int | None:
    """Assign an opaque slot, preserving first observation order and absent labels."""
    return None if label is None else labels.setdefault(label, len(labels))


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
            row.line_number,
        )
        for row in expected.findings
    )
    maximum = contract.max_points if expected.applicable else 0
    passed = not findings if expected.passed is None else expected.passed
    return CheckResult(
        contract.name,
        passed,
        maximum if passed else 0,
        maximum,
        expected.message,
        findings,
        applicable=expected.applicable,
        completed=expected.completed,
    )
