"""Consumer-mode Guard contract generation.

The scanner runs here; the native runtime owns the ``guard-consumer.v2``
contract built from its result (the ``consumer_mode_contract`` kind).
"""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from ...checks.deepseek_harness import DSH_VALIDATION_UNAVAILABLE, dsh_validation_unavailable
from ...models import RequiredScanEvidenceUnavailableError, ScanOptions, ScanResult
from ...scanner import scan_plugin
from ..native_runner_authority import NativeRunnerAuthorityError, native_runner_authority

_UNAVAILABLE_MESSAGE = "Guard could not build the install-time scan contract. Check that the Guard daemon is running."
_CONTRACT_KEYS = (
    "schema_version",
    "generated_at",
    "install_target",
    "artifact_snapshot",
    "capability_manifest",
    "artifact_diff",
    "provenance_record",
    "trust_evidence_bundle",
    "policy_recommendation",
    "install_verdict",
    "abom_entry",
    "threat_intelligence",
    "scanner_context",
    "cisco_evidence",
)
_OPTIONAL_CONTRACT_KEYS = frozenset({"cisco_evidence", "scanner_context"})


def _scan_args(scan_result: ScanResult, options: ScanOptions | None) -> dict[str, object]:
    trust_report = scan_result.trust_report
    return {
        "score": scan_result.score,
        "declared_capabilities": list(scan_result.declared_capabilities),
        "cisco_policy": (options or ScanOptions()).cisco_policy,
        "grade": scan_result.grade,
        "timestamp": scan_result.timestamp,
        "plugin_dir": scan_result.plugin_dir,
        "scope": scan_result.scope,
        "ecosystems": list(scan_result.ecosystems),
        "packages": [asdict(package) for package in scan_result.packages],
        "category_names": [category.name for category in scan_result.categories],
        "findings": [{"title": finding.title, "severity": finding.severity.value} for finding in scan_result.findings],
        "severity_counts": scan_result.severity_counts,
        "integrations": [asdict(integration) for integration in scan_result.integrations],
        "trust_total": None if trust_report is None else trust_report.total,
    }


def build_consumer_mode_contract(
    target: Path,
    intended_harness: str | None = None,
    options: ScanOptions | None = None,
) -> dict[str, object]:
    """Build the stable consumer-mode payload for a local artifact."""

    return _contract_for_scan(target, scan_plugin(target, options=options), intended_harness, options)


def _display_paths(value: object, root: str, display: str) -> object:
    if isinstance(value, str):
        return value.replace(root, display)
    if isinstance(value, (list, tuple)):
        return [_display_paths(item, root, display) for item in value]
    if isinstance(value, dict):
        return {key: _display_paths(item, root, display) for key, item in value.items()}
    return value


def _contract_for_scan(
    target: Path,
    scan_result: ScanResult,
    intended_harness: str | None,
    options: ScanOptions | None,
    *,
    scanned_root: str | None = None,
) -> dict[str, object]:
    # The native projection receives scores and findings, not check
    # completion. Missing a required verdict is not a completed scan with
    # no findings. This also gates measured releases before snapshot binding.
    if dsh_validation_unavailable(scan_result):
        raise RequiredScanEvidenceUnavailableError(DSH_VALIDATION_UNAVAILABLE)
    scan = _scan_args(scan_result, options)
    if scanned_root:
        scan = {key: _display_paths(value, scanned_root, str(target)) for key, value in scan.items()}
    try:
        answer = native_runner_authority(
            "consumer_mode_contract",
            {
                "target": str(target),
                "target_name": target.name,
                "intended_harness": intended_harness,
                "scan": scan,
            },
        )
    except NativeRunnerAuthorityError as error:
        raise RuntimeError(_UNAVAILABLE_MESSAGE) from error
    contract = answer.get("contract")
    if not isinstance(contract, dict) or not _complete(contract):
        raise RuntimeError(_UNAVAILABLE_MESSAGE)
    return {key: contract[key] for key in _CONTRACT_KEYS if key in contract}


def _complete(contract: dict[str, object]) -> bool:
    """A contract without every required key, or without a verdict action, is refused."""

    if any(key not in contract for key in _CONTRACT_KEYS if key not in _OPTIONAL_CONTRACT_KEYS):
        return False
    verdict = contract["install_verdict"]
    return isinstance(verdict, dict) and isinstance(verdict.get("action"), str)
