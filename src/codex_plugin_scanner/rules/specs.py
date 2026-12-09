"""Rule specification models used by lint and scan policy layers."""

from __future__ import annotations

from dataclasses import dataclass

from codex_plugin_scanner.models import Severity


@dataclass(frozen=True, slots=True)
class RuleSpec:
    """Static metadata for a scanner rule."""

    rule_id: str
    category: str
    default_severity: Severity
    weight: int
    docs_slug: str
    description: str
    remediation: str
    docs_url: str
    fixable: bool = False
    profiles: tuple[str, ...] = ("default", "public-marketplace", "strict-security")
    safe_example: str = "Apply the remediation, then rerun the scanner on the same revision."
    dangerous_example: str = "Keep the reported condition enabled without reviewing its impact."
