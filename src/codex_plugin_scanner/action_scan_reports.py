"""Render shareable scan reports for GitHub Actions."""

from __future__ import annotations

import json
from contextlib import suppress
from dataclasses import replace
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from urllib.parse import quote

from .cli_ui import build_plain_text
from .models import Finding, ScanResult
from .release_diff import build_release_diff
from .reporting import build_json_payload, format_markdown, format_sarif

_DIRECTORY_FIELDS = frozenset({"pluginDir", "rootPath"})
_FILE_FIELDS = frozenset({"filePath", "manifestPath", "marketplaceFile", "sourcePath"})
_WITHHELD_LOCATION = "[outside scan]"
_SCAN_ROOT = PurePath(".")


def _report_location(value: str | None, root: PurePath) -> str | None:
    if not value:
        return None
    path = type(root)(value)
    if path.is_absolute():
        try:
            path = path.relative_to(root)
        except ValueError:
            return None
    elif PureWindowsPath(value).anchor:
        return None
    # A checkout-relative symlink name is useful evidence. The report does not
    # need to resolve it or disclose the target on the runner.
    if ".." in path.parts:
        return None
    return path.as_posix()


def _portable_fields(value: dict[str, object], root: PurePath) -> dict[str, object]:
    report: dict[str, object] = {}
    for key, item in value.items():
        if key == "universal":
            # Keep source-bound evidence and its hashes exactly as produced.
            report[key] = item
        elif key in _DIRECTORY_FIELDS and isinstance(item, str):
            report[key] = _report_location(item, root) or _WITHHELD_LOCATION
        elif key in _FILE_FIELDS and isinstance(item, str):
            report[key] = _report_location(item, root)
        elif key == "name" and item == value.get("pluginDir") and isinstance(item, str):
            location = _report_location(item, root)
            report[key] = Path(location).name if location and location != "." else "plugin"
        elif isinstance(item, dict):
            fields = _portable_fields(item, root)
            if key == "evidenceLocation" and not fields.get("filePath"):
                fields.pop("filePath", None)
            report[key] = fields
        elif isinstance(item, list):
            report[key] = [_portable_fields(entry, root) if isinstance(entry, dict) else entry for entry in item]
        else:
            report[key] = item
    return report


def _release_diff_input(report: dict[str, object], root: PurePath) -> dict[str, object]:
    universal = report.get("universal")
    if not isinstance(universal, dict) or not isinstance(universal.get("findings"), list):
        return report
    # Normalize a temporary copy of embedded findings for comparison so the
    # report keeps its original hashed evidence.
    embedded_findings = [
        _portable_fields(item, root) if isinstance(item, dict) else item for item in universal["findings"]
    ]
    return {**report, "universal": {**universal, "findings": embedded_findings}}


def build_action_scan_payload(
    result: ScanResult,
    *,
    profile: str,
    policy_pass: bool,
    raw_score: int,
    release_baseline: dict[str, object] | None = None,
) -> dict[str, object]:
    payload = build_json_payload(result, profile=profile, policy_pass=policy_pass, raw_score=raw_score)
    root = Path(result.plugin_dir)
    portable = _portable_fields(payload, root)
    if release_baseline is not None:
        previous_root = release_baseline.get("pluginDir")
        previous_root = previous_root if isinstance(previous_root, str) else "."
        windows_root = PureWindowsPath(previous_root)
        baseline_root = windows_root if windows_root.drive else PurePosixPath(previous_root)
        baseline = _portable_fields(release_baseline, baseline_root)
        portable["releaseDiff"] = build_release_diff(
            _release_diff_input(portable, root), _release_diff_input(baseline, baseline_root)
        )
    return portable


def _portable_findings(result: ScanResult, root: Path, prefix: PurePath = _SCAN_ROOT) -> tuple[Finding, ...]:
    findings = []
    for finding in result.findings:
        location = _report_location(finding.file_path, root)
        findings.append(replace(finding, file_path=(prefix / location).as_posix() if location else None))
    return tuple(findings)


def action_report_findings(result: ScanResult, workspace: str = "") -> tuple[Finding, ...]:
    root = Path(result.plugin_dir)
    prefix = _SCAN_ROOT
    if workspace:
        # Targets outside the checkout keep scan-relative locations.
        with suppress(OSError, RuntimeError, ValueError):
            checkout = Path(workspace).resolve()
            if checkout.parent != checkout:
                prefix = root.relative_to(checkout)
    return _portable_findings(result, root, prefix)


def _sarif_finding(finding: Finding) -> Finding:
    if not finding.file_path:
        return finding
    try:
        # POSIX decodes non-UTF-8 filename bytes using surrogateescape.
        uri = quote(finding.file_path, errors="surrogateescape")
    except UnicodeEncodeError:
        uri = None
    return replace(finding, file_path=uri)


def _portable_scan_result(result: ScanResult, root: Path) -> ScanResult:
    return replace(
        result,
        plugin_dir=_report_location(result.plugin_dir, root) or _WITHHELD_LOCATION,
        marketplace_file=_report_location(result.marketplace_file, root),
        findings=_portable_findings(result, root),
        plugin_results=tuple(_portable_scan_result(plugin, root) for plugin in result.plugin_results),
        skipped_targets=tuple(
            replace(target, source_path=_report_location(target.source_path, root)) for target in result.skipped_targets
        ),
    )


def render_action_scan_output(
    result: ScanResult,
    *,
    output_format: str,
    profile: str,
    policy_pass: bool,
    raw_score: int,
    release_baseline: dict[str, object] | None = None,
    workspace: str = "",
) -> str:
    if output_format == "json":
        return json.dumps(
            build_action_scan_payload(
                result,
                profile=profile,
                policy_pass=policy_pass,
                raw_score=raw_score,
                release_baseline=release_baseline,
            ),
            indent=2,
        )
    if output_format == "sarif":
        findings = tuple(_sarif_finding(finding) for finding in action_report_findings(result, workspace))
        return format_sarif(replace(result, findings=findings))
    portable = _portable_scan_result(result, Path(result.plugin_dir))
    if output_format == "markdown":
        return format_markdown(portable)
    return build_plain_text(portable)
