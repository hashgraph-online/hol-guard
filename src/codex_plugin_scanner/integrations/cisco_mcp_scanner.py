"""Cisco MCP scanner integration."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import sys
import tempfile
from collections.abc import Awaitable
from dataclasses import dataclass
from importlib import metadata as importlib_metadata
from importlib.machinery import ModuleSpec
from importlib.metadata import Distribution
from pathlib import Path
from threading import Thread
from types import ModuleType
from typing import Protocol, TypeGuard, TypeVar

from ..models import Finding, Severity, severity_from_value
from ..path_support import read_text_file_within_root
from ..rules.analyzer_guidance import ANALYZER_GUIDANCE
from .cisco_mcp_inputs import InputCoverage, StaticScanTarget, collect_static_targets, safe_resolved_static_target
from .cisco_skill_scanner import CiscoIntegrationStatus, _is_safe_sys_path_entry
from .mcp_stdio import mask_stdio_start
from .scanner_subprocess import (
    MAX_SCANNER_OUTPUT_BYTES,
    run_bounded_scanner_process,
    scrubbed_scanner_env,
)

DEFAULT_CISCO_MCP_TIMEOUT_SECONDS = 30.0
CISCO_MCP_SETUP_GUIDANCE = (
    "Use the repository's scanner Docker image or install the cisco-mcp dependency group in a source checkout "
    "with Python 3.11.4 or later, then rerun the scan."
)
_CISCO_MCP_SECRET_ENV_NAMES = frozenset({"MCP_SCANNER_API_KEY", "MCP_SCANNER_LLM_API_KEY"})
# Public identifiers from the pinned Cisco MCP Scanner rule catalog and threat mappings.
# A remote response can contain values outside these vocabularies.
_CISCO_MCP_RULE_NAMES = {
    "yara": frozenset(
        {
            "coercive_injection",
            "command_injection",
            "code_execution",
            "credential_harvesting",
            "data_exfiltration",
            "prompt_injection",
            "script_injection",
            "sql_injection",
            "system_manipulation",
            "tool_poisoning",
        }
    ),
    "llm": frozenset({"DATA EXFILTRATION", "PROMPT INJECTION", "TOOL POISONING", "TOOL SHADOWING"}),
    "api": frozenset(
        {
            "CODE_DETECTION",
            "HARASSMENT",
            "HATE_SPEECH",
            "PROFANITY",
            "PROMPT_INJECTION",
            "SECURITY_VIOLATION",
            "SEXUAL_CONTENT_AND_EXPLOITATION",
            "SOCIAL_DIVISION_AND_POLARIZATION",
            "VIOLENCE_AND_PUBLIC_SAFETY_THREATS",
        }
    ),
}
T = TypeVar("T")


class _CiscoAnalyzer(Protocol):
    async def analyze(self, content: str, metadata: dict[str, str]) -> list[object] | tuple[object, ...]: ...


class _CiscoAnalyzerFactory(Protocol):
    def __call__(self) -> _CiscoAnalyzer: ...


def _is_analyzer_factory(value: object) -> TypeGuard[_CiscoAnalyzerFactory]:
    return callable(value)


async def _await_result(awaitable: Awaitable[T]) -> T:
    return await awaitable


@dataclass(frozen=True, slots=True)
class CiscoMcpScanSummary:
    """Normalized summary from a Cisco MCP scan run."""

    status: CiscoIntegrationStatus
    message: str
    findings: tuple[Finding, ...]
    targets_scanned: int
    analyzers_used: tuple[str, ...]
    total_findings: int
    findings_by_severity: dict[str, int]
    scan_mode: str = "static"
    analyzer_gaps: tuple[str, ...] = ()
    skipped_inputs: bool = False


def cisco_runtime_unavailable_message() -> str | None:
    return None


def _empty_counts() -> dict[str, int]:
    return {severity.value: 0 for severity in Severity}


def _build_summary(
    *,
    status: CiscoIntegrationStatus,
    message: str,
    findings: tuple[Finding, ...] = (),
    targets_scanned: int = 0,
    analyzers_used: tuple[str, ...] = (),
    analyzer_gaps: tuple[str, ...] = (),
    skipped_inputs: bool = False,
) -> CiscoMcpScanSummary:
    counts = _empty_counts()
    for finding in findings:
        counts[finding.severity.value] += 1
    return CiscoMcpScanSummary(
        status=status,
        message=message,
        findings=findings,
        targets_scanned=targets_scanned,
        analyzers_used=analyzers_used,
        total_findings=len(findings),
        findings_by_severity=counts,
        analyzer_gaps=analyzer_gaps,
        skipped_inputs=skipped_inputs,
    )


def _summary_payload(summary: CiscoMcpScanSummary) -> dict[str, object]:
    return {
        "status": summary.status.value,
        "message": summary.message,
        "targets_scanned": summary.targets_scanned,
        "skipped_inputs": summary.skipped_inputs,
        "analyzers_used": list(summary.analyzers_used),
        "analyzer_gaps": list(summary.analyzer_gaps),
        "findings": [
            {
                "rule_id": finding.rule_id,
                "severity": finding.severity.value,
                "category": finding.category,
                "title": finding.title,
                "description": finding.description,
                "remediation": finding.remediation,
                "file_path": finding.file_path,
                "line_number": finding.line_number,
                "source": finding.source,
            }
            for finding in summary.findings
        ],
    }


def _summary_from_payload(payload: object) -> CiscoMcpScanSummary:
    if not isinstance(payload, dict):
        raise ValueError("Cisco MCP scanner returned an invalid result")
    raw_findings = payload.get("findings")
    if not isinstance(raw_findings, list):
        raise ValueError("Cisco MCP scanner result omitted findings")
    findings: list[Finding] = []
    malformed = False
    for item in raw_findings:
        if not isinstance(item, dict):
            malformed = True
            continue
        severity = item.get("severity")
        if not isinstance(severity, str) or severity.strip().lower() not in _empty_counts():
            malformed = True
            continue
        line_number = item.get("line_number")
        rule = item.get("rule_id")
        if not isinstance(rule, str) or not rule.startswith("CISCO-MCP-") or rule not in ANALYZER_GUIDANCE:
            rule = "CISCO-MCP-SCANNER"
        findings.append(
            Finding(
                rule_id=rule,
                severity=severity_from_value(severity),
                category="security",
                title="Cisco MCP Scanner finding",
                description=ANALYZER_GUIDANCE[rule].summary,
                remediation=ANALYZER_GUIDANCE[rule].remediation,
                file_path=str(item["file_path"]) if item.get("file_path") is not None else None,
                line_number=line_number if type(line_number) is int and line_number > 0 else None,
                source="cisco-mcp-scanner",
            )
        )
    try:
        status = CiscoIntegrationStatus(str(payload.get("status")))
    except ValueError:
        status = CiscoIntegrationStatus.FAILED
        malformed = True
    analyzers = payload.get("analyzers_used")
    analyzer_gaps = payload.get("analyzer_gaps")
    targets = payload.get("targets_scanned")
    if type(targets) is not int or targets < 0:
        targets = 0
        malformed = True
    if not isinstance(analyzers, list) or not all(isinstance(name, str) and name.strip() for name in analyzers):
        analyzers = []
        malformed = True
    if not isinstance(analyzer_gaps, list) or not all(isinstance(name, str) and name.strip() for name in analyzer_gaps):
        analyzer_gaps = []
        malformed = True
    if status == CiscoIntegrationStatus.ENABLED and (not targets or not analyzers):
        malformed = True
    if type(payload.get("skipped_inputs")) is not bool or (findings and status != CiscoIntegrationStatus.ENABLED):
        malformed = True
    return _build_summary(
        status=status,
        message="Cisco MCP scanner returned incomplete coverage." if malformed else str(payload.get("message") or ""),
        findings=tuple(findings),
        targets_scanned=targets,
        skipped_inputs=payload.get("skipped_inputs") is True,
        analyzers_used=tuple(analyzers),
        analyzer_gaps=(*analyzer_gaps, "invalid-report") if malformed else tuple(analyzer_gaps),
    )


_CISCO_MCP_SUBPROCESS_SNIPPET = """
from pathlib import Path
import json
import sys
from codex_plugin_scanner.integrations.cisco_mcp_scanner import _run_cisco_mcp_scan_in_process, _summary_payload

config_path = Path(sys.argv[3]) if sys.argv[3] else None
summary = _run_cisco_mcp_scan_in_process(
    Path(sys.argv[1]), mode=sys.argv[2], timeout_seconds=None, config_path=config_path
)
Path(sys.argv[4]).write_text(json.dumps(_summary_payload(summary)), encoding="utf-8")
""".strip()


def _run_cisco_mcp_scan_isolated(
    plugin_dir: Path,
    *,
    mode: str,
    timeout_seconds: float,
    config_path: Path | None,
) -> CiscoMcpScanSummary:
    descriptor, output_name = tempfile.mkstemp(prefix="cisco-mcp-scan-", suffix=".json")
    os.close(descriptor)
    output_path = Path(output_name)
    safe_path_entries = [str(path) for path in sys.path if isinstance(path, str) and _is_safe_sys_path_entry(path)]
    env = scrubbed_scanner_env(
        explicit={
            "PYTHONPATH": os.pathsep.join(safe_path_entries),
            "PYTHONSAFEPATH": "1",
        },
        allowed_secret_names=_CISCO_MCP_SECRET_ENV_NAMES,
    )
    try:
        result = run_bounded_scanner_process(
            [
                sys.executable,
                "-P",
                "-c",
                _CISCO_MCP_SUBPROCESS_SNIPPET,
                str(plugin_dir),
                mode,
                str(config_path) if config_path is not None else "",
                str(output_path),
            ],
            env=env,
            timeout_seconds=timeout_seconds,
        )
        if result.timed_out:
            return _build_summary(
                status=CiscoIntegrationStatus.TIMED_OUT,
                message="Cisco MCP scanner timed out before it could finish.",
            )
        if result.returncode != 0:
            return _build_summary(
                status=CiscoIntegrationStatus.FAILED,
                message=f"Cisco MCP scanner's isolated process ended with exit code {result.returncode}.",
            )
        payload = json.loads(
            read_text_file_within_root(
                output_path.parent,
                output_path,
                max_bytes=MAX_SCANNER_OUTPUT_BYTES,
            )
        )
        return _summary_from_payload(payload)
    except (OSError, ValueError):
        return _build_summary(
            status=CiscoIntegrationStatus.FAILED,
            message="Cisco MCP scanner's isolated process could not run or return a valid report.",
        )
    finally:
        output_path.unlink(missing_ok=True)


def _load_mcp_scanner_components(*, blocked_root: Path | None = None) -> dict[str, _CiscoAnalyzerFactory]:
    module = _load_distribution_module("cisco-ai-mcp-scanner", "mcpscanner", blocked_root=blocked_root)
    components: dict[str, _CiscoAnalyzerFactory] = {}

    yara_analyzer = getattr(module, "YaraAnalyzer", None)
    if _is_analyzer_factory(yara_analyzer):
        components["YaraAnalyzer"] = yara_analyzer

    # LLM analyzer: available when MCP_SCANNER_LLM_API_KEY is set
    if os.environ.get("MCP_SCANNER_LLM_API_KEY"):
        llm_analyzer = getattr(module, "LLMAnalyzer", None)
        if _is_analyzer_factory(llm_analyzer):
            components["LLMAnalyzer"] = llm_analyzer

    # Cisco AI Defense API analyzer: available when MCP_SCANNER_API_KEY is set
    if os.environ.get("MCP_SCANNER_API_KEY"):
        api_analyzer = getattr(module, "APIAnalyzer", None)
        if _is_analyzer_factory(api_analyzer):
            components["APIAnalyzer"] = api_analyzer

    if not components:
        raise ImportError("cisco-ai-mcp-scanner does not expose any analyzer factories")
    return components


def _load_distribution_module(
    distribution_name: str,
    module_name: str,
    *,
    blocked_root: Path | None = None,
) -> ModuleType:
    try:
        distribution = importlib_metadata.distribution(distribution_name)
    except importlib_metadata.PackageNotFoundError as exc:
        raise ImportError(f"{distribution_name} is not installed") from exc
    spec = _distribution_module_spec(distribution, module_name)
    if spec is not None and blocked_root is not None and not _spec_outside_blocked_root(spec, blocked_root):
        spec = None
    if spec is None:
        spec = _editable_distribution_spec(module_name, blocked_root=blocked_root)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to resolve {module_name} from {distribution_name}")
    module = importlib.util.module_from_spec(spec)
    previous_module = sys.modules.get(module_name)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        if previous_module is None:
            sys.modules.pop(module_name, None)
        else:
            sys.modules[module_name] = previous_module
        raise
    return module


def _coerce_path(value: object) -> Path | None:
    if isinstance(value, str):
        return Path(value)
    if isinstance(value, os.PathLike):
        path_value = os.fspath(value)
        if isinstance(path_value, str):
            return Path(path_value)
    return None


def _distribution_module_spec(distribution: Distribution, module_name: str) -> ModuleSpec | None:
    files = distribution.files or ()
    package_init_relative = f"{module_name}/__init__.py"
    module_relative = f"{module_name}.py"
    for package_file in files:
        if str(package_file).replace("\\", "/") != package_init_relative:
            continue
        package_init = Path(package_file.locate())
        if package_init.is_file():
            return importlib.util.spec_from_file_location(
                module_name,
                package_init,
                submodule_search_locations=[str(package_init.parent)],
            )
    for package_file in files:
        if str(package_file).replace("\\", "/") != module_relative:
            continue
        module_file = Path(package_file.locate())
        if module_file.is_file():
            return importlib.util.spec_from_file_location(module_name, module_file)
    locate_file = getattr(distribution, "locate_file", None)
    if not callable(locate_file):
        return None
    package_dir = _coerce_path(locate_file(module_name))
    if package_dir is not None and package_dir.is_dir():
        package_init = package_dir / "__init__.py"
        if package_init.is_file():
            return importlib.util.spec_from_file_location(
                module_name,
                package_init,
                submodule_search_locations=[str(package_dir)],
            )
    module_file = _coerce_path(locate_file(module_relative))
    if module_file is not None and module_file.is_file():
        return importlib.util.spec_from_file_location(module_name, module_file)
    return None


def _editable_distribution_spec(module_name: str, *, blocked_root: Path | None) -> ModuleSpec | None:
    spec = importlib.util.find_spec(module_name)
    if spec is None or spec.loader is None:
        return None
    if blocked_root is not None and not _spec_outside_blocked_root(spec, blocked_root):
        return None
    return spec


def _spec_outside_blocked_root(spec: ModuleSpec, blocked_root: Path) -> bool:
    blocked_root_resolved = blocked_root.resolve()
    candidate_paths: list[Path] = []
    spec_origin = getattr(spec, "origin", None)
    if isinstance(spec_origin, str) and spec_origin not in {"built-in", "frozen"}:
        candidate_paths.append(Path(spec_origin).resolve())
    search_locations = getattr(spec, "submodule_search_locations", None)
    if search_locations is not None:
        candidate_paths.extend(Path(location).resolve() for location in search_locations)
    return all(not _path_within_root(candidate_path, blocked_root_resolved) for candidate_path in candidate_paths)


def _path_within_root(candidate_path: Path, root: Path) -> bool:
    try:
        candidate_path.relative_to(root)
    except ValueError:
        return False
    return True


def _relative_path(plugin_dir: Path, file_path: Path) -> str:
    try:
        return file_path.resolve().relative_to(plugin_dir.resolve()).as_posix()
    except ValueError:
        return file_path.as_posix()


def _extract_rule_id(details: object, analyzer: str) -> str:
    if not isinstance(details, dict) or analyzer not in _CISCO_MCP_RULE_NAMES:
        return "CISCO-MCP-SCANNER"
    if analyzer == "yara":
        raw_response = details.get("raw_response")
        candidate = raw_response.get("rule") if isinstance(raw_response, dict) else None
    else:
        candidate = details.get("threat_type")
    if isinstance(candidate, str) and candidate in _CISCO_MCP_RULE_NAMES[analyzer]:
        return "CISCO-MCP-" + candidate.upper().replace("_", "-").replace(" ", "-")
    return "CISCO-MCP-SCANNER"


def _normalize_finding(plugin_dir: Path, file_path: Path, finding: object, *, analyzer: str) -> Finding:
    details = getattr(finding, "details", {})
    # Analyzer prose can quote the scanned configuration.
    rule_id = _extract_rule_id(details, analyzer)
    return Finding(
        rule_id=rule_id,
        remediation=ANALYZER_GUIDANCE[rule_id].remediation,
        severity=severity_from_value(str(getattr(finding, "severity", "info") or "info")),
        category="security",
        title="Cisco MCP Scanner finding",
        description=ANALYZER_GUIDANCE[rule_id].summary,
        file_path=_relative_path(plugin_dir, file_path),
        source="cisco-mcp-scanner",
    )


def _run_awaitable(awaitable: Awaitable[T], *, timeout_seconds: float | None = None) -> T:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_await_result(awaitable))

    result: list[T] = []
    errors: list[BaseException] = []

    def _runner() -> None:
        try:
            result.append(asyncio.run(_await_result(awaitable)))
        except BaseException as exc:
            errors.append(exc)

    thread = Thread(target=_runner, daemon=True)
    thread.start()
    thread.join(timeout_seconds)
    if thread.is_alive():
        raise TimeoutError("Cisco MCP scanner timed out")
    if errors:
        raise errors[0]
    if result:
        return result[0]
    raise RuntimeError("Cisco MCP scanner completed without a result.")


async def _scan_targets_multi(
    plugin_dir: Path,
    targets: tuple[StaticScanTarget, ...],
    analyzers: tuple[tuple[str, _CiscoAnalyzer], ...],
    coverage: InputCoverage,
) -> tuple[tuple[Finding, ...], int, tuple[str, ...], tuple[str, ...]]:
    findings: list[Finding] = []
    targets_scanned = 0
    successful_analyzers: set[str] = set()
    analyzer_failures: set[str] = set()
    for target in targets:
        try:
            content = target.read_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as error:
            # Keep scanning the decodable content without claiming full coverage.
            content = error.object.decode("utf-8", errors="ignore")
            coverage.skipped = True
        except OSError:
            coverage.skipped = True
            continue
        targets_scanned += 1
        for analyzer_name, analyzer in analyzers:
            metadata = {
                "tool_name": target.tool_name,
                "content_type": target.content_type,
                "file_path": str(target.read_path),
            }
            try:
                external_findings = await analyzer.analyze(content, metadata.copy())
            except Exception:
                analyzer_failures.add(analyzer_name)
                continue
            if not isinstance(external_findings, list | tuple):
                analyzer_failures.add(analyzer_name)
                continue
            usable = not external_findings
            for finding in external_findings:
                try:
                    severity = getattr(finding, "severity", None)
                    if not isinstance(severity, str) or severity.strip().lower() not in _empty_counts():
                        analyzer_failures.add(analyzer_name)
                        continue
                    normalized = _normalize_finding(plugin_dir, target.read_path, finding, analyzer=analyzer_name)
                except Exception:
                    analyzer_failures.add(analyzer_name)
                    continue
                usable = True
                # The local rule also matches the VBScript spelling Run( on
                # Python servers. Confirm the token is the only trigger.
                if (
                    analyzer_name == "yara"
                    and normalized.rule_id == "CISCO-MCP-SCRIPT-INJECTION"
                    and target.read_path.suffix == ".py"
                    and len(external_findings) == 1
                ):
                    try:
                        masked = mask_stdio_start(content)
                        if masked is not None:
                            confirmation = await analyzer.analyze(masked, metadata)
                            if not isinstance(confirmation, list | tuple):
                                analyzer_failures.add(analyzer_name)
                            elif not confirmation:
                                continue
                    except Exception:
                        # The original finding stands if confirmation fails.
                        analyzer_failures.add(analyzer_name)
                findings.append(normalized)
            if usable:
                successful_analyzers.add(analyzer_name)
    # Preserve configured order for deterministic output
    ordered_successful = tuple(name for name, _ in analyzers if name in successful_analyzers)
    return tuple(findings), targets_scanned, ordered_successful, tuple(sorted(analyzer_failures))


def _not_installed_summary(mode: str) -> CiscoMcpScanSummary:
    if mode == "on":
        return _build_summary(
            status=CiscoIntegrationStatus.UNAVAILABLE,
            message=f"Cisco MCP scanning was requested but the analyzer is unavailable. {CISCO_MCP_SETUP_GUIDANCE}",
        )
    return _build_summary(
        status=CiscoIntegrationStatus.UNAVAILABLE,
        message="Cisco MCP scanner not installed; deep MCP scan skipped.",
    )


def _cisco_mcp_scanner_runnable() -> bool:
    """Whether the isolated child could load the Cisco MCP scanner at all.

    A packaged Guard cannot run ``-c`` code, and the child refuses a scanner
    without installed distribution metadata, so either one means the scan
    cannot happen.
    """

    if getattr(sys, "frozen", False):
        return False
    try:
        importlib_metadata.distribution("cisco-ai-mcp-scanner")
    except importlib_metadata.PackageNotFoundError:
        return False
    except Exception:
        # Any other lookup failure is the child's to report as a failed scan.
        return True
    return True


def unreadable_config_summary() -> CiscoMcpScanSummary:
    """Report a configuration access error without exposing filesystem details."""
    return _build_summary(
        status=CiscoIntegrationStatus.SKIPPED,
        message="MCP configuration could not be inspected.",
        skipped_inputs=True,
    )


def _config_preflight(plugin_dir: Path, config_path: Path | None) -> Path | CiscoMcpScanSummary:
    coverage = InputCoverage()
    resolved = safe_resolved_static_target(
        plugin_dir, config_path or plugin_dir / ".mcp.json", coverage, optional=config_path is None
    )
    if resolved is not None:
        return resolved
    if coverage.skipped:
        return unreadable_config_summary()
    return _build_summary(
        status=CiscoIntegrationStatus.SKIPPED,
        message="No MCP configuration found; Cisco MCP scan skipped.",
    )


def _run_cisco_mcp_scan_in_process(
    plugin_dir: Path,
    mode: str = "auto",
    timeout_seconds: float | None = DEFAULT_CISCO_MCP_TIMEOUT_SECONDS,
    config_path: Path | None = None,
) -> CiscoMcpScanSummary:
    """Run Cisco MCP scanner static analysis when available."""

    effective_config_path = config_path or plugin_dir / ".mcp.json"

    if mode == "off":
        return _build_summary(
            status=CiscoIntegrationStatus.SKIPPED,
            message="Cisco MCP scanning disabled by configuration.",
        )

    config = _config_preflight(plugin_dir, config_path)
    if isinstance(config, CiscoMcpScanSummary):
        return config
    runtime_message = cisco_runtime_unavailable_message()
    if runtime_message is not None:
        return _build_summary(
            status=CiscoIntegrationStatus.UNAVAILABLE,
            message=runtime_message,
        )
    try:
        try:
            components = _load_mcp_scanner_components(blocked_root=plugin_dir)
        except TypeError as exc:
            if "blocked_root" not in str(exc):
                raise
            components = _load_mcp_scanner_components()
    except ImportError:
        return _not_installed_summary(mode)
    except Exception:
        return _build_summary(
            status=CiscoIntegrationStatus.FAILED,
            message="Cisco MCP scanner failed to load its analyzers.",
        )

    try:
        analyzers: list[tuple[str, _CiscoAnalyzer]] = []
        for name, factory in components.items():
            analyzer_name = name.replace("Analyzer", "").lower()
            analyzers.append((analyzer_name, factory()))
        coverage = InputCoverage()
        targets = collect_static_targets(plugin_dir, effective_config_path, coverage)
        scan_awaitable = _scan_targets_multi(plugin_dir, targets, tuple(analyzers), coverage)
        if timeout_seconds is not None:
            scan_awaitable = asyncio.wait_for(scan_awaitable, timeout=timeout_seconds)
        findings, targets_scanned, successful_analyzers, analyzer_failures = _run_awaitable(
            scan_awaitable,
            timeout_seconds=timeout_seconds,
        )
    except (TimeoutError, asyncio.TimeoutError):
        return _build_summary(
            status=CiscoIntegrationStatus.TIMED_OUT,
            message="Cisco MCP scanner timed out before it could finish.",
        )
    except Exception:
        return _build_summary(
            status=CiscoIntegrationStatus.FAILED,
            message="Cisco MCP scanner could not complete static analysis.",
        )

    if targets_scanned and not analyzers:
        return _build_summary(
            status=CiscoIntegrationStatus.FAILED,
            message="No Cisco MCP analyzers were available to inspect the targets.",
            analyzer_gaps=("missing-analyzer",),
        )
    # When all configured analyzers failed, report as failed
    if not successful_analyzers and analyzer_failures:
        return _build_summary(
            status=CiscoIntegrationStatus.FAILED,
            message=f"All configured Cisco MCP analyzers failed ({', '.join(analyzer_failures)}).",
            analyzer_gaps=analyzer_failures,
            skipped_inputs=coverage.skipped,
        )
    # When no targets were scanned, no analyzer actually ran
    if targets_scanned == 0:
        return _build_summary(
            status=CiscoIntegrationStatus.SKIPPED,
            message="No scannable MCP targets found; scan skipped.",
            skipped_inputs=coverage.skipped,
        )
    # Only report analyzers that actually ran successfully
    analyzer_names = successful_analyzers if successful_analyzers else tuple(name for name, _ in analyzers)
    error_suffix = f" (analyzer gaps: {', '.join(analyzer_failures)})" if analyzer_failures else ""
    if findings:
        message = (
            f"Cisco MCP scanner completed static analysis for {targets_scanned} target(s) "
            f"using {', '.join(analyzer_names)} analyzer(s) "
            f"and reported {len(findings)} finding(s).{error_suffix}"
        )
    else:
        message = (
            f"Cisco MCP scanner completed static analysis for {targets_scanned} target(s) "
            f"using {', '.join(analyzer_names)} analyzer(s) with no findings.{error_suffix}"
        )
    if coverage.skipped:
        message += " Some MCP inputs were skipped."
    return _build_summary(
        status=CiscoIntegrationStatus.ENABLED,
        skipped_inputs=coverage.skipped,
        message=message,
        findings=findings,
        targets_scanned=targets_scanned,
        analyzers_used=analyzer_names,
        analyzer_gaps=analyzer_failures,
    )


def run_cisco_mcp_scan(
    plugin_dir: Path,
    mode: str = "auto",
    timeout_seconds: float | None = DEFAULT_CISCO_MCP_TIMEOUT_SECONDS,
    config_path: Path | None = None,
) -> CiscoMcpScanSummary:
    """Run Cisco MCP analysis in a resource-bounded child process."""
    if mode == "off":
        return _build_summary(
            status=CiscoIntegrationStatus.SKIPPED,
            message="Cisco MCP scanning disabled by configuration.",
        )
    # The isolated child starts a whole interpreter (in a packaged Guard, the
    # onefile runtime extracts itself again), so settle the outcomes it would
    # reach before loading Cisco code here, where they cost nothing.
    config = _config_preflight(plugin_dir, config_path)
    if isinstance(config, CiscoMcpScanSummary):
        return config
    if not _cisco_mcp_scanner_runnable():
        return _not_installed_summary(mode)
    effective_timeout = DEFAULT_CISCO_MCP_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds
    return _run_cisco_mcp_scan_isolated(
        plugin_dir.resolve(),
        mode=mode,
        timeout_seconds=effective_timeout,
        config_path=config if config_path is not None else None,
    )
