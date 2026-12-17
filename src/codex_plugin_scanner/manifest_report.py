"""Keep untrusted manifest prose out of package identities and validation reports."""

from __future__ import annotations

import re
from dataclasses import replace

from .models import CheckResult

_NAME = re.compile(r"(?:(?:@[\w-]+|[\w-]+(?:\.[\w-]+)+)/)?\w[\w.-]*")
_VERSION = re.compile(r"[vV]?\d[0-9A-Za-z._+-]*|[A-Za-z][A-Za-z0-9_-]{0,31}")
_PRIVATE = re.compile(
    r"(?:\Alocalhost|\.(?:localhost|local|internal|lan|corp|home|arpa|onion))\.?(?:/|\Z)"
    + r"|\A(?:\d+\.){3}\d+(?:/|\Z)|(?:\A|[./@+-])(?:gh[pousr]_|github_pat_|sk-|AKIA|xox[baprs]-)",
    re.IGNORECASE,
)


def report_name(value: str | None) -> str | None:
    if not value or len(value) > 128 or not _NAME.fullmatch(value) or _PRIVATE.search(value):
        return None
    return value


def report_version(value: str | None) -> str | None:
    if not value or len(value) > 128 or not _VERSION.fullmatch(value) or _PRIVATE.search(value):
        return None
    return value


_MESSAGES = {
    "PLUGIN_JSON_BAD_SEMVER": "The manifest version does not follow semver (expected X.Y.Z).",
    "PLUGIN_JSON_BAD_NAME": "The plugin name should use kebab-case.",
    "PLUGIN_JSON_UNSAFE_PATH": "A declared skills or apps path is absolute or leaves the plugin directory.",
}


def manifest_report_checks(checks: tuple[CheckResult, ...]) -> tuple[CheckResult, ...]:
    """Apply the same publication rules to native and fallback check results."""
    results: list[CheckResult] = []
    for check in checks:
        messages = [_MESSAGES[f.rule_id] for f in check.findings if f.rule_id in _MESSAGES]
        if messages:
            findings = tuple(
                replace(finding, description=_MESSAGES[finding.rule_id]) if finding.rule_id in _MESSAGES else finding
                for finding in check.findings
            )
            check = replace(check, message=messages[0], findings=findings)
        elif check.passed and check.name in {"Name is kebab-case", "Version follows semver"}:
            check = replace(check, message=check.name + ".")
        results.append(check)
    return tuple(results)
