"""Local observations for the native whole Marketplace scoring category."""

from __future__ import annotations

import json
from pathlib import Path
from typing import cast

from ..marketplace_support import MarketplaceContext
from ..models import CheckResult
from . import marketplace as legacy
from .category_native import CheckContract, NativeCategoryValidationError, run_native_category

_MAX_ROWS = 4096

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
    """The native operation cannot carry this legacy-compatible input."""


def _plugins(context: MarketplaceContext) -> list[object] | None:
    raw = context.payload.get("plugins")
    if not isinstance(raw, list):
        return None
    rows = cast(list[object], raw)
    if len(rows) > _MAX_ROWS:
        raise _InputLimitError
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

    A pre-dispatch limit/absence may reuse captured observations in the old
    implementation without reopening sources or repeating path validation.
    """

    def __init__(self, root: Path) -> None:
        self.root = root
        self.loaded: dict[int, MarketplaceContext | None | Exception] = {}
        self.labels: dict[int, str] = {}
        self.facts: dict[str, dict[str, object]] = {}
        self.path_issues: list[str | None] = []
        self.invalid_value: str | None = None
        self.expected_findings: list[list[tuple[str, str | None]]] = [[], [], []]

    def load(self, index: int, root: Path) -> MarketplaceContext | None:
        if index not in self.loaded:
            try:
                self.loaded[index] = legacy.load_marketplace_context(root)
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
        self.labels[0] = legacy.marketplace_label(context)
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
            self.labels[1] = legacy.marketplace_label(context)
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
                issue = legacy.validate_marketplace_path_requirements(context, row)
                self.path_issues.append(issue)
                if issue is None:
                    issues.append(None)
                elif issue in _ISSUE_CODES:
                    issues.append(_ISSUE_CODES[issue])
                else:
                    # Preserve an unrecognized local observer result via the captured old path.
                    raise _InputLimitError
            if issue is not None:
                description = (
                    f'The marketplace source "plugin[{index}]={issue}" is absolute '
                    "or resolves outside the plugin directory."
                )
                self.expected_findings[2].append(("MARKETPLACE_UNSAFE_SOURCE", description))
        if self.expected_findings[2]:
            self.labels[2] = legacy.marketplace_label(context)
        return {"status": "present", "issues": issues}

    def request(self) -> tuple[dict[str, object], tuple[str, ...]] | None:
        try:
            observations = (self.json_observation(), self.policy_observation(), self.source_observation())
        except _InputLimitError:
            return None
        self.facts = dict(zip(("json", "policy", "sources"), observations, strict=True))
        # Three captured absences have a fixed zero-work result. Do not dispatch
        # a category operation that could turn this ordinary absence into a timeout.
        if self.all_absent():
            return None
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

    def all_absent(self) -> bool:
        return bool(self.facts) and all(observation["status"] == "absent" for observation in self.facts.values())

    def contracts(self) -> tuple[CheckContract, ...]:
        return tuple(
            CheckContract(name, 5, rules, applicable=self.facts[key]["status"] != "absent")
            for name, rules, key in zip(_NAMES, _RULES, ("json", "policy", "sources"), strict=True)
        )

    def legacy_checks(self) -> tuple[CheckResult, ...]:
        if self.all_absent():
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
        if not self.loaded:
            return legacy._legacy_run_marketplace_checks(self.root)
        captured = iter(self.path_issues)
        missing = object()

        def path_issue(context: MarketplaceContext, row: dict[str, object]) -> str | None:
            previous = next(captured, missing)
            if previous is missing:
                return legacy.validate_marketplace_path_requirements(context, row)
            return cast(str | None, previous)

        return (
            legacy.check_marketplace_json(self.root, _loader=lambda root: self.load(0, root)),
            legacy.check_policy_fields(self.root, _loader=lambda root: self.load(1, root)),
            legacy.check_sources_safe(self.root, _loader=lambda root: self.load(2, root), _validator=path_issue),
        )


def native_marketplace_checks(root: Path) -> tuple[CheckResult, ...]:
    snapshot = _Snapshot(root)
    checks = run_native_category(
        "marketplace", snapshot.request, snapshot.legacy_checks, snapshot.contracts, allow_captured_fallback=True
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
