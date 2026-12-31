"""Plugin Scanner types and data classes."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from .trust_models import TrustReport


class RequiredScanEvidenceUnavailableError(RuntimeError):
    """A required scan verdict is unavailable; do not project a completed scan."""


class Severity(str, Enum):
    """Severity levels for actionable findings."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


class FindingReviewGap(str, Enum):
    """A specific check that could not verify a finding."""

    GIT_CALLERS = "git-callers"
    GIT_BINDINGS = "git-bindings"
    GIT_ENVIRONMENT = "git-environment"
    CREDENTIAL_DESTINATION = "credential-destination"


@dataclass(frozen=True, slots=True)
class Finding:
    """A structured finding emitted by a check or external scanner."""

    rule_id: str
    severity: Severity
    category: str
    title: str
    description: str
    remediation: str | None = None
    file_path: str | None = None
    line_number: int | None = None
    source: str = "native"
    review_gap: FindingReviewGap | None = None


@dataclass(frozen=True, slots=True)
class CheckResult:
    """Result of an individual check."""

    name: str
    passed: bool
    points: int
    max_points: int
    message: str
    findings: tuple[Finding, ...] = ()
    applicable: bool = True
    completed: bool = True


@dataclass(frozen=True, slots=True)
class CategoryResult:
    """A category containing multiple checks."""

    name: str
    checks: tuple[CheckResult, ...]


@dataclass(frozen=True, slots=True)
class IntegrationResult:
    """Status of an optional scanning integration."""

    name: str
    status: str
    message: str
    findings_count: int = 0
    metadata: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Third-party adapters can omit status or return malformed metadata.
        # Preserve readable findings and make the gap explicit on every surface.
        if not isinstance(self.status, str) or not self.status.strip():
            object.__setattr__(self, "status", "unknown")
        if not isinstance(self.metadata, dict):
            object.__setattr__(self, "metadata", {"input_coverage": "incomplete"})
            return
        fields = dict(self.metadata)
        if "analyzer_gaps" in fields and not isinstance(fields["analyzer_gaps"], str):
            fields["analyzer_gaps"] = "unknown"
        if "input_coverage" in fields:
            value = fields["input_coverage"]
            if not isinstance(value, str) or value.strip().lower() not in {"complete", "incomplete", "skipped"}:
                fields["input_coverage"] = "incomplete"
        if "applicability" in fields and not isinstance(fields["applicability"], str):
            fields.pop("applicability")
            fields["input_coverage"] = "incomplete"
        if self.status.strip().lower() == "not_applicable" and (
            self.findings_count or fields.get("applicability", "not_applicable") != "not_applicable"
        ):
            fields["input_coverage"] = "incomplete"
        if self.status.strip().lower() == "skipped" and self.findings_count:
            fields["input_coverage"] = "incomplete"
        object.__setattr__(self, "metadata", fields)


@dataclass(frozen=True, slots=True, order=True)
class DependencyDeclaration:
    """Public shape of one declared dependency, without an identity or requirement."""

    ecosystem: str
    scopes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class PackageSummary:
    """Detected package summary for reporting."""

    ecosystem: str
    package_kind: str
    root_path: str
    manifest_path: str | None = None
    name: str | None = None
    version: str | None = None
    components: tuple[str, ...] = ()
    declared_capabilities: tuple[str, ...] = ()
    marketplace_manifest_path: str | None = None
    marketplace_entry_name: str | None = None
    dependencies: tuple[DependencyDeclaration, ...] = ()
    dependencies_incomplete: bool = False
    dependency_sources: tuple[str, ...] | None = None
    host_format: dict[str, str | None] | None = None


@dataclass(frozen=True, slots=True)
class ScanOptions:
    """Runtime options that change scanner behavior."""

    cisco_skill_scan: str = "auto"
    cisco_mcp_scan: str = "auto"
    cisco_policy: str = "balanced"
    ecosystem: str = "auto"
    include_trust: bool = True


@dataclass(frozen=True, slots=True)
class ScanSkipTarget:
    """A marketplace entry that was not scanned as a local plugin target."""

    name: str
    reason: str
    source_path: str | None = None


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Full result of scanning a plugin directory."""

    score: int
    grade: str
    categories: tuple[CategoryResult, ...]
    timestamp: str
    plugin_dir: str
    findings: tuple[Finding, ...] = ()
    severity_counts: dict[str, int] = field(default_factory=dict)
    integrations: tuple[IntegrationResult, ...] = ()
    scope: str = "plugin"
    plugin_name: str | None = None
    plugin_results: tuple[ScanResult, ...] = ()
    skipped_targets: tuple[ScanSkipTarget, ...] = ()
    marketplace_file: str | None = None
    trust_report: TrustReport | None = None
    ecosystems: tuple[str, ...] = ()
    packages: tuple[PackageSummary, ...] = ()
    declared_capabilities: tuple[str, ...] = ()


def get_grade(score: int) -> str:
    """Convert a numeric score to a letter grade."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def severity_from_value(value: str | Severity) -> Severity:
    """Normalize external severity strings into the local enum."""

    if isinstance(value, Severity):
        return value
    normalized = value.strip().lower()
    try:
        return Severity(normalized)
    except ValueError:
        return Severity.INFO


def build_severity_counts(findings: tuple[Finding, ...]) -> dict[str, int]:
    """Count findings by severity."""

    counts = {severity.value: 0 for severity in Severity}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts


def max_severity(findings: tuple[Finding, ...]) -> Severity | None:
    """Return the most severe finding, if any."""

    if not findings:
        return None
    return max(findings, key=lambda finding: SEVERITY_ORDER[finding.severity]).severity


def should_fail_for_severity(result: ScanResult, threshold: str | None) -> bool:
    """Return True when the result contains a finding at or above the threshold."""

    if not threshold or threshold.lower() == "none":
        return False
    threshold_severity = severity_from_value(threshold)
    return any(SEVERITY_ORDER[finding.severity] >= SEVERITY_ORDER[threshold_severity] for finding in result.findings)


GRADE_LABELS: dict[str, str] = {
    "A": "Excellent",
    "B": "Good",
    "C": "Acceptable",
    "D": "Needs Improvement",
    "F": "Failing",
}
