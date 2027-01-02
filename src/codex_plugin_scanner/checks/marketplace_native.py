"""Local observations for the native whole Marketplace scoring category."""

from __future__ import annotations

import json
from pathlib import Path
from typing import cast

from ..marketplace_support import (
    MarketplaceContext,
    load_marketplace_context,
    marketplace_label,
    validate_marketplace_path_requirements,
)
from ..models import CheckResult
from .category_native import CheckContract, NativeCategoryValidationError
from .category_page import run_paged_category
from .marketplace_chunked import project_chunked

_MAX_ROWS = 8192

_NAMES = ("marketplace.json valid", "Policy fields present", "Marketplace sources are safe")
_RULES = (
    {
        "MARKETPLACE_JSON_INVALID": "medium",
        "MARKETPLACE_NAME_MISSING": "low",
        "MARKETPLACE_PLUGINS_MISSING": "medium",
        "MARKETPLACE_ENTRY_INVALID": "medium",
        "MARKETPLACE_SOURCE_MISSING": "medium",
        "MARKETPLACE_SOURCE_INVALID": "medium",
        "MARKETPLACE_POLICY_MISSING": "medium",
    },
    {"MARKETPLACE_POLICY_FIELDS_MISSING": "medium"},
    {"MARKETPLACE_UNSAFE_SOURCE": "medium"},
)
_ISSUE_CODES = {
    'missing "source.source"': "missing_source",
    '"source.source" is unsafe': "unsafe_source",
    'missing "source.path"': "missing_path",
    '"source.path" must start with "./"': "not_dot_relative",
    '"source.path" escapes the repository root': "escapes_root",
}


class _InputLimitError(Exception):
    """The native operation cannot carry this observation in its bounded frame."""


def _plugins(context: MarketplaceContext) -> list[object] | None:
    raw = context.payload.get("plugins")
    if not isinstance(raw, list):
        return None
    rows = cast(list[object], raw)
    return rows


def _json_row(row: object) -> dict[str, object]:
    if not isinstance(row, dict):
        return {"kind": "not_object"}
    source = row.get("source")
    if not isinstance(source, dict):
        source_kind = "not_object"
    elif source.get("source") != "local" or not isinstance(source.get("path"), str):
        source_kind = "invalid"
    else:
        source_kind = "valid"
    policy = row.get("policy")
    return {"kind": "object", "source": source_kind, "policy_present": isinstance(policy, dict) and bool(policy)}


def _policy_row(row: object) -> dict[str, object]:
    if not isinstance(row, dict):
        return {"kind": "not_object"}
    raw_policy = row.get("policy")
    policy = raw_policy if isinstance(raw_policy, dict) else {}
    return {
        "kind": "object",
        "installation": bool(policy.get("installation")),
        "authentication": bool(policy.get("authentication")),
        "category": bool(row.get("category")),
    }


def _json_failure(name_valid: bool, rows: list[dict[str, object]] | None) -> str | None:
    """Bind the selected reply to the finite first-failure shape, not its prose."""
    if not name_valid:
        return "MARKETPLACE_NAME_MISSING"
    if rows is None:
        return "MARKETPLACE_PLUGINS_MISSING"
    for row in rows:
        if row["kind"] == "not_object":
            return "MARKETPLACE_ENTRY_INVALID"
        if row["source"] == "not_object":
            return "MARKETPLACE_SOURCE_MISSING"
        if row["source"] == "invalid":
            return "MARKETPLACE_SOURCE_INVALID"
        if not row["policy_present"]:
            return "MARKETPLACE_POLICY_MISSING"
    return None


class _Snapshot:
    """Capture each independent historical read, including its own exception.

    Each read belongs to its original check; no fallback reopens sources.
    """

    def __init__(self, root: Path) -> None:
        self.root = root
        self.loaded: dict[int, MarketplaceContext | None | Exception] = {}
        self.labels: dict[int, str] = {}
        self.facts: dict[str, dict[str, object]] = {}
        self.invalid_value: str | None = None
        self.expected_findings: list[list[tuple[str, str | None]]] = [[], [], []]

    def load(self, index: int, root: Path) -> MarketplaceContext | None:
        if index not in self.loaded:
            try:
                self.loaded[index] = load_marketplace_context(root)
            except Exception as error:
                self.loaded[index] = error
        observed = self.loaded[index]
        if isinstance(observed, Exception):
            raise observed
        return observed

    def json_observation(self) -> dict[str, object]:
        try:
            context = self.load(0, self.root)
        except json.JSONDecodeError:
            self.labels[0] = "marketplace.json"
            self.expected_findings[0] = [("MARKETPLACE_JSON_INVALID", None)]
            return {"status": "invalid_json"}
        except ValueError as error:
            self.labels[0] = "marketplace.json"
            self.invalid_value = str(error)
            self.expected_findings[0] = [("MARKETPLACE_JSON_INVALID", self.invalid_value)]
            return {"status": "invalid_value"}
        if context is None:
            return {"status": "absent"}
        # The first historical check resolves this label before any schema test.
        self.labels[0] = marketplace_label(context)
        rows = _plugins(context)
        name = context.payload.get("name")
        name_valid = isinstance(name, str) and bool(name)
        plugins = None if rows is None else [_json_row(row) for row in rows]
        rule = _json_failure(name_valid, plugins)
        if rule is not None:
            self.expected_findings[0] = [(rule, None)]
        return {"status": "present", "name_valid": name_valid, "plugins": plugins}

    def policy_observation(self) -> dict[str, object]:
        try:
            context = self.load(1, self.root)
        except json.JSONDecodeError:
            return {"status": "invalid_json"}
        except (OSError, ValueError):
            context = None
        if context is None:
            return {"status": "absent"}
        rows = [_policy_row(row) for row in _plugins(context) or []]
        # Preserve the old lazy label failure boundary before observing sources.
        for index, row in enumerate(rows):
            if row["kind"] == "not_object":
                issues = [f"plugin[{index}]: not an object"]
            else:
                issues = [
                    f"plugin[{index}]: missing {label}"
                    for key, label in (
                        ("installation", "policy.installation"),
                        ("authentication", "policy.authentication"),
                        ("category", "category"),
                    )
                    if not row[key]
                ]
            self.expected_findings[1].extend(("MARKETPLACE_POLICY_FIELDS_MISSING", issue) for issue in issues)
        if self.expected_findings[1]:
            self.labels[1] = marketplace_label(context)
        return {"status": "present", "plugins": rows}

    def source_observation(self) -> dict[str, object]:
        try:
            context = self.load(2, self.root)
        except ValueError:
            context = None
        if context is None:
            return {"status": "absent"}
        issues: list[str | None] = []
        for index, row in enumerate(_plugins(context) or []):
            if not isinstance(row, dict):
                issue = "invalid-entry"
                issues.append("invalid_entry")
            else:
                issue = validate_marketplace_path_requirements(context, row)
                if issue is None:
                    issues.append(None)
                elif issue in _ISSUE_CODES:
                    issues.append(_ISSUE_CODES[issue])
                else:
                    # Never synthesize an observation for an unknown local outcome.
                    raise _InputLimitError
            if issue is not None:
                description = (
                    f'The marketplace source "plugin[{index}]={issue}" is absolute '
                    "or resolves outside the plugin directory."
                )
                self.expected_findings[2].append(("MARKETPLACE_UNSAFE_SOURCE", description))
        if self.expected_findings[2]:
            self.labels[2] = marketplace_label(context)
        return {"status": "present", "issues": issues}

    def request(self) -> tuple[dict[str, object], tuple[str, ...]]:
        try:
            observations = (self.json_observation(), self.policy_observation(), self.source_observation())
        except _InputLimitError as error:
            raise NativeCategoryValidationError("Marketplace observation exceeds native transport bounds.") from error
        self.facts = dict(zip(("json", "policy", "sources"), observations, strict=True))
        slots: list[str] = []
        locations = []
        for index in range(len(observations)):
            if index in self.labels:
                locations.append(len(slots))
                slots.append(self.labels[index])
            else:
                locations.append(None)
        error_slot = None
        if self.invalid_value is not None:
            error_slot = len(slots)
            slots.append(self.invalid_value)
        return {**self.facts, "locations": locations, "error": error_slot}, tuple(slots)

    def contracts(self) -> tuple[CheckContract, ...]:
        return tuple(
            CheckContract(name, 5, rules, applicable=self.facts[key]["status"] != "absent")
            for name, rules, key in zip(_NAMES, _RULES, ("json", "policy", "sources"), strict=True)
        )


def native_marketplace_checks(root: Path) -> tuple[CheckResult, ...]:
    snapshot = _Snapshot(root)
    facts, slots = snapshot.request()
    # A captured absence is not a scoring fallback: no marketplace exists.
    # Preserve the original zero-work non-applicable result.
    if all(observation["status"] == "absent" for observation in snapshot.facts.values()):
        return tuple(
            CheckResult(
                name=name,
                passed=True,
                points=0,
                max_points=0,
                message="No marketplace.json found, check not applicable",
                applicable=False,
            )
            for name in _NAMES
        )
    sections = (("json", "plugins"), ("policy", "plugins"), ("sources", "issues"))
    oversized = any(
        isinstance(rows := snapshot.facts[section].get(field), list) and len(rows) > _MAX_ROWS
        for section, field in sections
    )
    checks = (
        project_chunked(facts, slots, snapshot.contracts())
        if oversized
        else run_paged_category("marketplace", facts, slots, snapshot.contracts())
    )
    if snapshot.facts:
        for index, check in enumerate(checks):
            expected = snapshot.expected_findings[index]
            if (
                len(check.findings) != len(expected)
                or check.passed != (not expected)
                or any(
                    finding.file_path != snapshot.labels.get(index)
                    or finding.rule_id != rule
                    or (description is not None and finding.description != description)
                    for finding, (rule, description) in zip(check.findings, expected, strict=True)
                )
            ):
                raise NativeCategoryValidationError("Invalid native marketplace observed outcome.")
        if snapshot.invalid_value is not None and (
            checks[0].message != snapshot.invalid_value
            or len(checks[0].findings) != 1
            or checks[0].findings[0].rule_id != "MARKETPLACE_JSON_INVALID"
            or checks[0].findings[0].description != snapshot.invalid_value
        ):
            raise NativeCategoryValidationError("Invalid native marketplace error projection.")
    return checks
