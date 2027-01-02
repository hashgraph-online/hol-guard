"""Render shareable scan reports for GitHub Actions."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from contextlib import suppress
from dataclasses import replace
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from urllib.parse import quote

from .action_report_native import NativeActionReportError, native_locations
from .artifact_graph import ArtifactGraphUnavailableError
from .cli_ui import build_plain_text
from .guard_coverage_bridge import COVERAGE_UNSET, CoverageInput, resolve_coverage_presentation
from .models import Finding, ScanResult
from .release_diff import build_release_diff
from .reporting import build_json_payload, format_markdown, format_sarif
from .rules.native_guidance import NativeRuleGuidanceError
from .safe_output import write_text_atomic_no_follow
from .sarif_projection import NativeSarifProjectionError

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


def _report_paths(value: dict[str, object]) -> Iterator[str]:
    for key, item in value.items():
        if key == "universal":
            continue
        if isinstance(item, str) and (
            key in _DIRECTORY_FIELDS or key in _FILE_FIELDS or (key == "name" and item == value.get("pluginDir"))
        ):
            yield item
        elif isinstance(item, dict):
            yield from _report_paths(item)
        elif isinstance(item, list):
            for entry in item:
                if isinstance(entry, dict):
                    yield from _report_paths(entry)


def _diff_findings(value: dict[str, object]) -> list[object]:
    universal = value.get("universal")
    findings = universal.get("findings") if isinstance(universal, dict) else None
    return findings if isinstance(findings, list) else []


def _report_lookup(value: dict[str, object], root: PurePath, *, with_diff: bool) -> Callable[[str | None], str | None]:
    def paths() -> Iterator[str]:
        yield from _report_paths(value)
        if with_diff:
            for item in _diff_findings(value):
                if isinstance(item, dict):
                    yield from _report_paths(item)

    locations = native_locations(paths(), root)
    if locations is None:
        return lambda path: _report_location(path, root)
    return lambda path: locations[path].relative


def _portable_fields(value: dict[str, object], lookup: Callable[[str | None], str | None]) -> dict[str, object]:
    report: dict[str, object] = {}
    for key, item in value.items():
        if key == "universal":
            # Keep source-bound evidence and its hashes exactly as produced.
            report[key] = item
        elif key in _DIRECTORY_FIELDS and isinstance(item, str):
            report[key] = lookup(item) or _WITHHELD_LOCATION
        elif key in _FILE_FIELDS and isinstance(item, str):
            report[key] = lookup(item)
        elif key == "name" and item == value.get("pluginDir") and isinstance(item, str):
            location = lookup(item)
            report[key] = Path(location).name if location and location != "." else "plugin"
        elif isinstance(item, dict):
            fields = _portable_fields(item, lookup)
            if key == "evidenceLocation" and not fields.get("filePath"):
                fields.pop("filePath", None)
            report[key] = fields
        elif isinstance(item, list):
            report[key] = [_portable_fields(entry, lookup) if isinstance(entry, dict) else entry for entry in item]
        else:
            report[key] = item
    return report


def _release_diff_input(report: dict[str, object], lookup: Callable[[str | None], str | None]) -> dict[str, object]:
    universal = report.get("universal")
    if not isinstance(universal, dict) or not isinstance(universal.get("findings"), list):
        return report
    # Normalize a temporary copy of embedded findings for comparison so the
    # report keeps its original hashed evidence.
    embedded_findings = [
        _portable_fields(item, lookup) if isinstance(item, dict) else item for item in universal["findings"]
    ]
    return {**report, "universal": {**universal, "findings": embedded_findings}}


def build_action_scan_payload(
    result: ScanResult,
    *,
    profile: str,
    policy_pass: bool,
    raw_score: int,
    release_baseline: dict[str, object] | None = None,
    coverage_presentation: CoverageInput = COVERAGE_UNSET,
    _project_public_guidance: bool = True,
) -> dict[str, object]:
    try:
        payload = build_json_payload(
            result,
            profile=profile,
            policy_pass=policy_pass,
            raw_score=raw_score,
            coverage_presentation=coverage_presentation,
            _project_public_guidance=_project_public_guidance,
        )
    except (NativeRuleGuidanceError, ArtifactGraphUnavailableError) as error:
        raise NativeActionReportError(str(error)) from None
    root = Path(result.plugin_dir)
    lookup = _report_lookup(payload, root, with_diff=release_baseline is not None)
    portable = _portable_fields(payload, lookup)
    if release_baseline is not None:
        previous_root = release_baseline.get("pluginDir")
        previous_root = previous_root if isinstance(previous_root, str) else "."
        windows_root = PureWindowsPath(previous_root)
        baseline_root = windows_root if windows_root.drive else PurePosixPath(previous_root)
        baseline_lookup = _report_lookup(release_baseline, baseline_root, with_diff=True)
        baseline = _portable_fields(release_baseline, baseline_lookup)
        portable["releaseDiff"] = build_release_diff(
            _release_diff_input(portable, lookup), _release_diff_input(baseline, baseline_lookup)
        )
    return portable


def _portable_findings(
    result: ScanResult, lookup: Callable[[str | None], str | None], prefix: PurePath = _SCAN_ROOT
) -> tuple[Finding, ...]:
    findings = []
    for finding in result.findings:
        location = lookup(finding.file_path)
        findings.append(replace(finding, file_path=(prefix / location).as_posix() if location else None))
    return tuple(findings)


def _workspace_prefix(root: Path, workspace: str) -> PurePath:
    prefix = _SCAN_ROOT
    if workspace:
        # Targets outside the checkout keep scan-relative locations.
        with suppress(OSError, RuntimeError, ValueError):
            checkout = Path(workspace).resolve()
            if checkout.parent != checkout:
                prefix = root.relative_to(checkout)
    return prefix


def action_report_findings(result: ScanResult, workspace: str = "") -> tuple[Finding, ...]:
    annotations, _ = _project_findings(result, workspace, annotations=True, sarif=False)
    return annotations


def _project_findings(
    result: ScanResult, workspace: str, *, annotations: bool, sarif: bool
) -> tuple[tuple[Finding, ...], tuple[Finding, ...]]:
    root = Path(result.plugin_dir)
    prefix = _workspace_prefix(root, workspace)
    paths = (finding.file_path for finding in result.findings)
    locations = native_locations(paths, root, uri_prefix=prefix.parts if sarif else (), include_uri=sarif)
    if locations is None:
        portable = _portable_findings(result, lambda path: _report_location(path, root), prefix)
        return portable if annotations else (), tuple(map(_sarif_finding, portable)) if sarif else ()
    raw = _portable_findings(result, lambda path: locations[path].relative, prefix) if annotations else ()
    encoded = (
        tuple(replace(finding, file_path=locations[finding.file_path].uri) for finding in result.findings)
        if sarif
        else ()
    )
    return raw, encoded


def _sarif_finding(finding: Finding) -> Finding:
    if not finding.file_path:
        return finding
    try:
        # POSIX decodes non-UTF-8 filename bytes using surrogateescape.
        uri = quote(finding.file_path, errors="surrogateescape")
    except UnicodeEncodeError:
        uri = None
    return replace(finding, file_path=uri)


def _scan_paths(result: ScanResult) -> Iterator[str | None]:
    yield result.plugin_dir
    yield result.marketplace_file
    yield from (finding.file_path for finding in result.findings)
    for child in result.plugin_results:
        yield from _scan_paths(child)
    yield from (target.source_path for target in result.skipped_targets)


def _portable_scan_result(result: ScanResult, lookup: Callable[[str | None], str | None]) -> ScanResult:
    return replace(
        result,
        plugin_dir=lookup(result.plugin_dir) or _WITHHELD_LOCATION,
        marketplace_file=lookup(result.marketplace_file),
        findings=_portable_findings(result, lookup),
        plugin_results=tuple(_portable_scan_result(plugin, lookup) for plugin in result.plugin_results),
        skipped_targets=tuple(
            replace(target, source_path=lookup(target.source_path)) for target in result.skipped_targets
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
    sarif_findings: tuple[Finding, ...] | None = None,
    coverage_presentation: CoverageInput = COVERAGE_UNSET,
) -> str:
    if output_format == "json":
        return json.dumps(
            build_action_scan_payload(
                result,
                profile=profile,
                policy_pass=policy_pass,
                raw_score=raw_score,
                release_baseline=release_baseline,
                coverage_presentation=coverage_presentation,
            ),
            indent=2,
        )
    if output_format == "sarif":
        if sarif_findings is None:
            _, sarif_findings = _project_findings(result, workspace, annotations=False, sarif=True)

        try:
            return format_sarif(replace(result, findings=sarif_findings))
        except (NativeSarifProjectionError, NativeRuleGuidanceError) as error:
            raise NativeActionReportError(str(error)) from None
    root = Path(result.plugin_dir)
    locations = native_locations(_scan_paths(result), root)
    if locations is None:
        portable = _portable_scan_result(result, lambda path: _report_location(path, root))
    else:
        portable = _portable_scan_result(result, lambda path: locations[path].relative)
    if output_format == "markdown":
        try:
            return format_markdown(portable, coverage_presentation=coverage_presentation)
        except (NativeRuleGuidanceError, ArtifactGraphUnavailableError) as error:
            raise NativeActionReportError(str(error)) from None
    return build_plain_text(portable, coverage_presentation=coverage_presentation)


def prepare_action_scan_reports(
    result: ScanResult,
    *,
    output_format: str,
    profile: str,
    policy_pass: bool,
    raw_score: int,
    release_baseline: dict[str, object] | None,
    workspace: str,
    include_annotations: bool,
    universal_output: str,
    stage_sidecar: Callable[[str], None] | None = None,
    stage_release_line: Callable[[str], None] | None = None,
    coverage_presentation: CoverageInput = COVERAGE_UNSET,
) -> tuple[str, tuple[Finding, ...]]:
    annotations: tuple[Finding, ...] = ()
    sarif_findings = None
    if output_format == "sarif":
        annotations, sarif_findings = _project_findings(result, workspace, annotations=include_annotations, sarif=True)
    elif include_annotations:
        annotations = action_report_findings(result, workspace)
    # Compute once for every report form, including an explicit unavailable result.
    if output_format != "sarif" or universal_output or release_baseline is not None:
        coverage_presentation = resolve_coverage_presentation(result, coverage_presentation)
    # Use the same comparison for the report, summary and review comment.
    release_line = None
    sidecar = ""
    if output_format == "json" or universal_output or release_baseline is not None:
        payload = build_action_scan_payload(
            result,
            profile=profile,
            policy_pass=policy_pass,
            raw_score=raw_score,
            release_baseline=release_baseline,
            coverage_presentation=coverage_presentation,
            _project_public_guidance=output_format == "json" or bool(universal_output),
        )
        if release_baseline is not None:
            diff = payload.get("releaseDiff")
            change = diff.get("scoreChange") if isinstance(diff, dict) and diff.get("comparable") is True else None
            release_line = (
                f"- Score change from supplied baseline: {change:+d} points"
                if type(change) is int and -100 <= change <= 100
                else "- Score change from supplied baseline: unavailable"
            )
        if output_format == "json" or universal_output:
            sidecar = json.dumps(payload, indent=2)
    if output_format == "json":
        rendered = sidecar
    else:
        rendered = render_action_scan_output(
            result,
            output_format=output_format,
            profile=profile,
            policy_pass=policy_pass,
            raw_score=raw_score,
            workspace=workspace,
            sarif_findings=sarif_findings,
            coverage_presentation=coverage_presentation,
        )
        if output_format == "markdown" and release_line:
            rendered += f"\n\n{release_line}\n"
    if universal_output:
        if stage_sidecar is None:
            write_text_atomic_no_follow(Path(universal_output), sidecar + "\n")
        else:
            stage_sidecar(sidecar)
    if release_line and stage_release_line:
        stage_release_line(release_line)
    return rendered, annotations
