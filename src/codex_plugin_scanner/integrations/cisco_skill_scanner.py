"""Cisco skill-scanner integration."""

from __future__ import annotations

import importlib
import inspect
import json
import os
import sys
import tempfile
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PureWindowsPath

from ..models import Finding, Severity, severity_from_value
from ..path_support import read_text_file_within_root, resolves_within_root
from ..rules.analyzer_guidance import ANALYZER_GUIDANCE
from .cisco_skill_coverage import extract_analyzer_gaps, extract_analyzers_used, report_findings
from .cisco_skill_rule_ids import CISCO_SKILL_RULE_IDS
from .scanner_subprocess import MAX_SCANNER_OUTPUT_BYTES, run_bounded_scanner_process, scrubbed_scanner_env

DEFAULT_CISCO_SKILL_TIMEOUT_SECONDS = 30.0


class CiscoIntegrationStatus(str, Enum):
    """State of the Cisco skill-scanner integration."""

    ENABLED = "enabled"
    SKIPPED = "skipped"
    UNAVAILABLE = "unavailable"
    FAILED = "failed"
    TIMED_OUT = "timed_out"


@dataclass(frozen=True, slots=True)
class CiscoSkillScanSummary:
    """Normalized summary from a Cisco skill-scanner run."""

    status: CiscoIntegrationStatus
    message: str
    findings: tuple[Finding, ...]
    skills_scanned: int
    skills_skipped: tuple[str, ...]
    analyzers_used: tuple[str, ...]
    policy_name: str
    total_findings: int
    findings_by_severity: dict[str, int]
    analyzer_gaps: tuple[str, ...] = ()


def _empty_counts() -> dict[str, int]:
    return {severity.value: 0 for severity in Severity}


def cisco_runtime_unavailable_message() -> str | None:
    # LiteLLM 1.93+ and current Cisco skill-scanner dependencies support
    # Python 3.14, so Guard no longer hard-blocks Cisco evidence on 3.14+.
    return None


def _normalize_string_items(value: object) -> tuple[str, ...]:
    if not isinstance(value, list | tuple):
        return ()

    items: list[str] = []
    for entry in value:
        if isinstance(entry, str) and entry.strip():
            items.append(entry.strip())
            continue
        if isinstance(entry, dict):
            for key in ("skill_path", "skill", "path", "name", "skill_name"):
                candidate = entry.get(key)
                if isinstance(candidate, str) and candidate.strip():
                    items.append(candidate.strip())
                    break
    return tuple(items)


def _build_unavailable_summary(message: str, *, status: CiscoIntegrationStatus) -> CiscoSkillScanSummary:
    return CiscoSkillScanSummary(
        status=status,
        message=message,
        findings=(),
        skills_scanned=0,
        skills_skipped=(),
        analyzers_used=(),
        policy_name="balanced",
        total_findings=0,
        findings_by_severity=_empty_counts(),
        analyzer_gaps=(),
    )


def _scanner_options(scanner_type: object, policy: object) -> dict[str, object]:
    """Return constructor options that keep the vendor scanner in-process.

    Cisco 2.1 and later compile their bundled CEL gates at construction by starting a
    native helper, even when the policy turns CEL decisions off. The scanner runs in a
    sandbox that denies process creation, so with CEL off pass an empty rule set: the
    helper never starts and the findings are the same.
    """
    cel_mode = getattr(getattr(policy, "cel", None), "mode", None)
    if getattr(cel_mode, "value", cel_mode) != "off":
        return {}
    try:
        if not callable(scanner_type):
            return {}
        parameters = inspect.signature(scanner_type).parameters
    except (TypeError, ValueError):
        return {}
    return {"cel_rules": []} if "cel_rules" in parameters else {}


def _scan_directory_payload(skills_dir: Path, policy_name: str) -> dict[str, object]:
    _validate_skill_scanner_import()
    skill_module = importlib.import_module("skill_scanner")
    policy_module = importlib.import_module("skill_scanner.core.scan_policy")
    scanner_type = skill_module.SkillScanner
    policy_type = policy_module.ScanPolicy

    policy = policy_type(preset_base=policy_name)
    scanner = scanner_type(policy=policy, **_scanner_options(scanner_type, policy))
    report = scanner.scan_directory(skills_dir)
    # The vendor's directory scan starts at child directories and skips a root skill.
    manifest = skills_dir / "SKILL.md"
    if not manifest.is_symlink() and manifest.is_file():
        try:
            root_result = scanner.scan_skill(skills_dir)
        except Exception:
            # Preserve child results when the vendor cannot load or analyze the root.
            report.skills_skipped.append({"skill_path": str(manifest)})
        else:
            report.add_scan_result(root_result)
    payload = report.to_dict()
    return payload if isinstance(payload, dict) else {}


def _is_inside_prefix(path: Path) -> bool:
    """Return True if ``path`` is inside the active venv or stdlib prefix.

    Paths inside ``sys.prefix`` or ``sys.base_prefix`` are trusted even when
    they happen to live under CWD (e.g. a local ``.venv/`` directory).
    """
    for prefix in (sys.prefix, sys.base_prefix):
        try:
            path.relative_to(Path(prefix).resolve())
            return True
        except ValueError:
            pass
    return False


def _is_safe_sys_path_entry(entry: str) -> bool:
    """Return True for ``sys.path`` entries safe to pass to the scanner subprocess.

    Rejects empty strings, relative paths, and bare CWD — which could shadow the
    real ``skill_scanner`` package from an attacker-controlled checkout. Paths
    inside the active venv or stdlib prefix are always allowed, even if they
    live under CWD (common for local ``.venv/`` setups).
    """
    if not entry or not entry.strip():
        return False
    path = Path(entry)
    if not path.is_absolute():
        return False
    resolved = path.resolve()

    # Always trust venv/stdlib prefixes, even inside CWD.
    if _is_inside_prefix(resolved):
        return True

    cwd = Path.cwd().resolve()
    if resolved == cwd:
        return False
    # Reject entries that are ancestors of CWD (could contain shadowing dirs).
    try:
        cwd.relative_to(resolved)
        return False
    except ValueError:
        pass
    return True


def _validate_skill_scanner_import() -> None:
    """Ensure ``skill_scanner`` resolves to a legitimate installed package.

    Raises ``ImportError`` if the package is shadowed by a file or directory in
    the current working directory or a relative ``sys.path`` entry, which would
    allow an attacker-controlled checkout to execute arbitrary code during a
    default Guard sync.
    """
    import importlib.util

    try:
        spec = importlib.util.find_spec("skill_scanner")
    except (ValueError, ModuleNotFoundError):
        # find_spec raises ValueError when a mock module in sys.modules
        # has __spec__ = None. Treat as not-a-real-package: if it's already
        # in sys.modules (test mock), let __import__ handle it; otherwise raise.
        if "skill_scanner" not in sys.modules:
            raise ImportError("skill_scanner package not found") from None
        if "skill_scanner.core.scan_policy" not in sys.modules:
            raise ImportError("skill_scanner policy package not found") from None
        return
    if spec is None:
        # Not installed as a real package. If it's already in sys.modules
        # (e.g. test mock), let __import__ handle it. Otherwise raise.
        if "skill_scanner" not in sys.modules:
            raise ImportError("skill_scanner package not found")
        if "skill_scanner.core.scan_policy" not in sys.modules:
            raise ImportError("skill_scanner policy package not found")
        return
    if spec.origin is None:
        # Namespace package (no __init__.py) — origin is None but search
        # locations may still point to CWD. Fall through to check them below
        # rather than skipping validation entirely.
        pass
    else:
        origin = Path(spec.origin).resolve()
        cwd = Path.cwd().resolve()
        if not _is_inside_prefix(origin):
            if origin == cwd:
                raise ImportError(
                    "skill_scanner resolves to the current directory; refusing to import a shadowed module."
                )
            try:
                origin.relative_to(cwd)
                raise ImportError(
                    "skill_scanner resolves inside the current working directory; refusing to import a shadowed module."
                )
            except ValueError:
                pass
    # Verify the spec's submodule search locations are also safe.
    cwd = Path.cwd().resolve()
    search_locations = getattr(spec, "submodule_search_locations", None) or []
    for location in search_locations:
        if not location:
            continue
        loc_path = Path(location).resolve()
        if _is_inside_prefix(loc_path):
            continue
        if loc_path == cwd:
            raise ImportError(
                "skill_scanner search path includes the current directory; refusing to import a shadowed module."
            )
        try:
            loc_path.relative_to(cwd)
            raise ImportError(
                "skill_scanner search path includes a CWD-relative entry; refusing to import a shadowed module."
            )
        except ValueError:
            pass


_SUBPROCESS_SCAN_SNIPPET = """
from pathlib import Path
import json
import sys
from codex_plugin_scanner.integrations.cisco_skill_scanner import _scan_directory_payload

payload = _scan_directory_payload(Path(sys.argv[1]), sys.argv[2])
Path(sys.argv[3]).write_text(json.dumps(payload), encoding='utf-8')
""".strip()


def _scan_directory_with_timeout(
    skills_dir: Path, policy_name: str, timeout_seconds: float | None
) -> dict[str, object]:
    effective_timeout = DEFAULT_CISCO_SKILL_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds
    file_descriptor, output_name = tempfile.mkstemp(prefix="cisco-skill-scan-", suffix=".json")
    output_path = Path(output_name)
    # Explicit close avoids leaking the temp file descriptor into the child.
    os.close(file_descriptor)

    env = scrubbed_scanner_env()
    # Filter sys.path to exclude CWD and relative paths that could shadow
    # the real skill_scanner package from an attacker-controlled checkout.
    safe_path_entries = [str(path) for path in sys.path if isinstance(path, str) and _is_safe_sys_path_entry(path)]
    env["PYTHONPATH"] = os.pathsep.join(safe_path_entries)
    # PYTHONSAFEPATH disables automatic CWD insertion into sys.path in the child.
    env["PYTHONSAFEPATH"] = "1"
    try:
        try:
            result = run_bounded_scanner_process(
                [
                    sys.executable,
                    "-P",
                    "-c",
                    _SUBPROCESS_SCAN_SNIPPET,
                    str(skills_dir),
                    policy_name,
                    str(output_path),
                ],
                env=env,
                timeout_seconds=effective_timeout,
            )
        except OSError as exc:
            raise RuntimeError(f"Cisco skill scanner could not start: {exc}") from exc

        if result.timed_out:
            raise TimeoutError("Cisco skill scanner timed out")

        if result.returncode != 0:
            raise RuntimeError(f"Cisco skill scanner exited with code {result.returncode}")

        if not output_path.is_file():
            raise RuntimeError("Cisco skill scanner did not produce a result payload")

        try:
            payload = json.loads(
                read_text_file_within_root(
                    output_path.parent,
                    output_path,
                    max_bytes=MAX_SCANNER_OUTPUT_BYTES,
                )
            )
        except (json.JSONDecodeError, OSError, UnicodeError) as exc:
            raise RuntimeError("Cisco skill scanner produced invalid JSON output") from exc

        return payload if isinstance(payload, dict) else {}
    finally:
        output_path.unlink(missing_ok=True)


def _finding_location(root: Path, value: object) -> Path | None:
    if not isinstance(value, str) or not value or "\x00" in value:
        return None
    path = Path(value)
    if (PureWindowsPath(value).anchor and not path.is_absolute()) or ".." in path.parts:
        return None
    candidate = root / path
    try:
        if candidate.is_relative_to(root) and resolves_within_root(root, candidate, require_exists=True):
            return candidate
    except (OSError, ValueError):
        return None
    return None


def _to_local_finding(
    plugin_dir: Path,
    skill_result: dict[str, object] | None,
    finding: dict[str, object],
    *,
    scan_root: Path | None = None,
) -> Finding:
    root = scan_root or plugin_dir
    finding_path = finding.get("file_path")
    if skill_result is None:
        location = _finding_location(root, finding_path)
    else:
        location = _finding_location(root, skill_result.get("skill_path"))
        if location is not None and finding_path:
            location = _finding_location(location, finding_path)
    relative_location = None
    if location is not None and location.is_relative_to(plugin_dir):
        relative_location = location.relative_to(plugin_dir).as_posix()
    line_number = finding.get("line_number")
    reported_rule = finding.get("rule_id")
    rule_id = (
        reported_rule
        if isinstance(reported_rule, str) and reported_rule in CISCO_SKILL_RULE_IDS
        else "CISCO-SKILL-SCANNER"
    )

    # Analyzer prose can quote instructions and bundled files.
    return Finding(
        rule_id=rule_id,
        remediation=ANALYZER_GUIDANCE[rule_id].remediation,
        severity=severity_from_value(str(finding.get("severity") or "info")),
        category="skill-security",
        title="Cisco Skill Scanner finding",
        description=ANALYZER_GUIDANCE[rule_id].summary,
        file_path=relative_location,
        line_number=line_number if type(line_number) is int and line_number > 0 else None,
        source="cisco-skill-scanner",
    )


def _extract_skipped_skills(summary: object, results: object, report_root: Path) -> tuple[str, ...]:
    skipped: list[str] = []

    if isinstance(summary, dict):
        for key in ("skills_skipped", "skipped_skills", "skipped_skill_paths"):
            if key not in summary:
                continue
            raw = summary[key]
            entries = _normalize_string_items(raw)
            skipped.extend(entries)
            if not isinstance(raw, list | tuple) or len(entries) != len(raw):
                skipped.append("Unknown skill")

    if isinstance(results, list):
        for result in results:
            if not isinstance(result, dict):
                continue
            result_status = str(result.get("status") or "").strip().lower()
            if result_status == "skipped" or result.get("skipped") is True:
                skipped.extend(
                    _normalize_string_items(
                        [result.get("skill_path") or result.get("path") or result.get("skill_name")]
                    )
                )

    locations = [_finding_location(report_root, item) for item in dict.fromkeys(skipped)]
    return tuple(
        location.relative_to(report_root).as_posix() if location is not None else "Unknown skill"
        for location in locations
    )


def run_cisco_skill_scan(
    skills_dir: Path,
    mode: str = "auto",
    policy_name: str = "balanced",
    timeout_seconds: float | None = DEFAULT_CISCO_SKILL_TIMEOUT_SECONDS,
    *,
    report_root: Path | None = None,
) -> CiscoSkillScanSummary:
    """Run Cisco skill-scanner against a skills directory when available."""

    if mode == "off":
        return _build_unavailable_summary(
            "Cisco skill scanning disabled by configuration.",
            status=CiscoIntegrationStatus.SKIPPED,
        )
    runtime_message = cisco_runtime_unavailable_message()
    if runtime_message is not None:
        return _build_unavailable_summary(
            runtime_message,
            status=CiscoIntegrationStatus.UNAVAILABLE,
        )

    try:
        _validate_skill_scanner_import()
    except ImportError:
        if mode == "on":
            return _build_unavailable_summary(
                "Cisco skill scanner is required but not installed or resolves to an unsafe path."
                " Ensure package dependencies are installed from a trusted source.",
                status=CiscoIntegrationStatus.UNAVAILABLE,
            )
        return _build_unavailable_summary(
            "Cisco skill scanner not installed or resolves to an unsafe path; deep skill scan skipped.",
            status=CiscoIntegrationStatus.UNAVAILABLE,
        )

    try:
        scan_root = skills_dir.resolve()
        payload = _scan_directory_with_timeout(scan_root, policy_name, timeout_seconds)
    except TimeoutError:
        return _build_unavailable_summary(
            "Cisco skill scanner timed out before it could finish.",
            status=CiscoIntegrationStatus.TIMED_OUT,
        )
    except Exception:
        return _build_unavailable_summary(
            "Cisco skill scanner could not complete the scan or return a valid report.",
            status=CiscoIntegrationStatus.FAILED,
        )

    plugin_dir = report_root.resolve() if report_root is not None else scan_root.parent
    findings: list[Finding] = []
    results = payload.get("results")
    rows, scanned, valid_rows = report_findings(results, payload.get("cross_skill_findings", []))
    if not isinstance(results, list):
        results = []
    for result, finding in rows:
        findings.append(_to_local_finding(plugin_dir, result, finding, scan_root=scan_root))

    summary = payload.get("summary", {})
    if not isinstance(summary, dict):
        summary = {}
    counts = _empty_counts()
    for finding in findings:
        counts[finding.severity.value] += 1
    reported_counts = summary.get("findings_by_severity", counts)
    valid_histogram = (
        isinstance(reported_counts, dict)
        and all(key in counts and type(value) is int for key, value in reported_counts.items())
        and all(reported_counts.get(key, 0) == count for key, count in counts.items())
    )

    analyzers_used = extract_analyzers_used(results)
    skills_skipped = _extract_skipped_skills(summary, results, plugin_dir)
    analyzer_gaps = extract_analyzer_gaps(summary, results, report=payload)
    skills_scanned = summary.get("total_skills_scanned", 0)
    total_findings = summary.get("total_findings", len(findings))
    valid_counts = (
        valid_rows
        and valid_histogram
        and type(skills_scanned) is int
        and skills_scanned == scanned
        and type(total_findings) is int
        and total_findings == len(findings)
    )
    if not valid_counts:
        skills_scanned = 0
        total_findings = len(findings)
        analyzer_gaps = (*analyzer_gaps, "invalid-report-counts")

    return CiscoSkillScanSummary(
        status=CiscoIntegrationStatus.ENABLED,
        message=(
            f"Cisco skill scanner completed using the {policy_name} policy preset."
            if valid_counts and not analyzer_gaps and not skills_skipped and skills_scanned
            else "Cisco skill scanner returned incomplete coverage."
        ),
        findings=tuple(findings),
        skills_scanned=skills_scanned,
        skills_skipped=skills_skipped,
        analyzers_used=analyzers_used,
        policy_name=policy_name,
        total_findings=total_findings,
        findings_by_severity=counts,
        analyzer_gaps=analyzer_gaps,
    )
