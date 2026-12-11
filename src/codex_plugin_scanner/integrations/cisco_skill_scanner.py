"""Cisco skill-scanner integration."""

from __future__ import annotations

import importlib
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from ..models import Finding, Severity, severity_from_value
from ..path_support import read_text_file_within_root
from .scanner_subprocess import MAX_SCANNER_OUTPUT_BYTES, run_bounded_scanner_process, scrubbed_scanner_env

DEFAULT_CISCO_SKILL_TIMEOUT_SECONDS = 30.0
MAX_CISCO_DIAGNOSTIC_BYTES = 65_536
_ANALYZER_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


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
            for key in ("skill_path", "path", "name", "skill_name"):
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


def _scan_directory_payload(skills_dir: Path, policy_name: str) -> dict[str, object]:
    _validate_skill_scanner_import()
    skill_module = importlib.import_module("skill_scanner")
    policy_module = importlib.import_module("skill_scanner.core.scan_policy")
    scanner_type = skill_module.SkillScanner
    policy_type = policy_module.ScanPolicy

    scanner = scanner_type(policy=policy_type(preset_base=policy_name))
    report = scanner.scan_directory(skills_dir)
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
            error_output = (
                result.stderr[:MAX_CISCO_DIAGNOSTIC_BYTES].strip() or result.stdout[:MAX_CISCO_DIAGNOSTIC_BYTES].strip()
            )
            if not error_output:
                error_output = f"Cisco skill scanner exited with code {result.returncode}"
            raise RuntimeError(error_output)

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


def _to_local_finding(plugin_dir: Path, skill_result: dict[str, object], finding: dict[str, object]) -> Finding:
    skill_path = Path(str(skill_result.get("skill_path", "")))
    relative_skill_path = skill_path
    if skill_path.is_absolute():
        try:
            relative_skill_path = skill_path.relative_to(plugin_dir)
        except ValueError:
            relative_skill_path = Path(skill_path.name)

    finding_path = str(finding.get("file_path") or "").strip()
    full_path = relative_skill_path / finding_path if finding_path else relative_skill_path
    line_number = finding.get("line_number")

    return Finding(
        rule_id=str(finding.get("rule_id") or finding.get("id") or "CISCO-SKILL-SCANNER"),
        severity=severity_from_value(str(finding.get("severity") or "info")),
        category="skill-security",
        title=str(finding.get("title") or "Cisco skill-scanner finding"),
        description=str(finding.get("description") or "Cisco skill-scanner reported a potential issue."),
        remediation=str(finding.get("remediation")) if finding.get("remediation") else None,
        file_path=str(full_path),
        line_number=int(line_number) if isinstance(line_number, int) else None,
        source="cisco-skill-scanner",
    )


def _extract_analyzers_used(results: object) -> tuple[str, ...]:
    if not isinstance(results, list):
        return ()

    analyzers: list[str] = []
    for result in results:
        if not isinstance(result, dict):
            continue
        result_analyzers = result.get("analyzers_used", [])
        if isinstance(result_analyzers, list):
            analyzers.extend(str(analyzer) for analyzer in result_analyzers if str(analyzer).strip())
    return tuple(dict.fromkeys(analyzers))


def _extract_skipped_skills(summary: object, results: object) -> tuple[str, ...]:
    skipped: list[str] = []

    if isinstance(summary, dict):
        for key in ("skills_skipped", "skipped_skills", "skipped_skill_paths"):
            skipped.extend(_normalize_string_items(summary.get(key)))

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

    return tuple(dict.fromkeys(skipped))


def _extract_analyzer_gaps(summary: object, results: object) -> tuple[str, ...]:
    """Keep failed analyzer names structured while omitting diagnostic text."""

    gaps: list[str] = []

    def add_names(value: object) -> None:
        entries = value.keys() if isinstance(value, dict) else value if isinstance(value, list | tuple) else ()
        for entry in entries:
            if isinstance(entry, dict):
                entry = entry.get("analyzer") or entry.get("analyzer_name") or entry.get("name")
            if isinstance(entry, str):
                candidate = entry.strip()
                if _ANALYZER_NAME_RE.fullmatch(candidate):
                    gaps.append(candidate)

    if isinstance(summary, dict):
        for key in ("failed_analyzers", "analyzers_failed", "analyzer_errors"):
            add_names(summary.get(key))
    if isinstance(results, list):
        for result in results:
            if not isinstance(result, dict):
                continue
            status = str(result.get("status") or "").strip().lower()
            if status in {"failed", "error", "timed_out", "timeout"}:
                name = result.get("analyzer") or result.get("analyzer_name") or result.get("name")
                add_names([name])
    return tuple(dict.fromkeys(gaps))


def run_cisco_skill_scan(
    skills_dir: Path,
    mode: str = "auto",
    policy_name: str = "balanced",
    timeout_seconds: float | None = DEFAULT_CISCO_SKILL_TIMEOUT_SECONDS,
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
        payload = _scan_directory_with_timeout(skills_dir.resolve(), policy_name, timeout_seconds)
    except TimeoutError:
        return _build_unavailable_summary(
            "Cisco skill scanner timed out before it could finish.",
            status=CiscoIntegrationStatus.TIMED_OUT,
        )
    except Exception as exc:  # pragma: no cover - defensive around third-party code
        return _build_unavailable_summary(
            f"Cisco skill scanner failed: {exc}",
            status=CiscoIntegrationStatus.FAILED,
        )

    findings: list[Finding] = []
    results = payload.get("results", [])
    if not isinstance(results, list):
        results = []
    for result in results:
        if not isinstance(result, dict):
            continue
        skill_findings = result.get("findings", [])
        if not isinstance(skill_findings, list):
            continue
        for finding in skill_findings:
            if isinstance(finding, dict):
                findings.append(_to_local_finding(skills_dir.parent, result, finding))

    summary = payload.get("summary", {})
    if not isinstance(summary, dict):
        summary = {}
    counts = _empty_counts()
    findings_by_severity = summary.get("findings_by_severity", {})
    if isinstance(findings_by_severity, dict):
        for key, value in findings_by_severity.items():
            if key in counts and isinstance(value, int):
                counts[key] = value

    analyzers_used = _extract_analyzers_used(results)
    skills_skipped = _extract_skipped_skills(summary, results)
    analyzer_gaps = _extract_analyzer_gaps(summary, results)

    return CiscoSkillScanSummary(
        status=CiscoIntegrationStatus.ENABLED,
        message=f"Cisco skill scanner completed using the {policy_name} policy preset.",
        findings=tuple(findings),
        skills_scanned=int(summary.get("total_skills_scanned", 0)),
        skills_skipped=skills_skipped,
        analyzers_used=analyzers_used,
        policy_name=policy_name,
        total_findings=int(summary.get("total_findings", len(findings))),
        findings_by_severity=counts,
        analyzer_gaps=analyzer_gaps,
    )
