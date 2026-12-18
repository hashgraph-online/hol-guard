"""Cisco MCP scanner integration."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import sys
import tempfile
from collections.abc import Awaitable, Callable
from importlib import metadata as importlib_metadata
from importlib.machinery import ModuleSpec
from importlib.metadata import Distribution
from pathlib import Path
from threading import Thread
from types import ModuleType
from typing import Protocol, TypeGuard, TypeVar

from ..path_support import read_text_file_within_root
from .cisco_mcp_analysis import _CiscoAnalyzer, _scan_targets_multi
from .cisco_mcp_inputs import InputCoverage, collect_static_targets, safe_resolved_static_target
from .cisco_mcp_report import (
    CiscoMcpScanSummary as CiscoMcpScanSummary,
)
from .cisco_mcp_report import (
    _build_summary,
    _summary_from_payload,
)
from .cisco_mcp_report import (
    _summary_payload as _summary_payload,
)
from .cisco_skill_scanner import CiscoIntegrationStatus, _is_safe_sys_path_entry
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
T = TypeVar("T")


class _CiscoAnalyzerFactory(Protocol):
    def __call__(self) -> _CiscoAnalyzer: ...


def _is_analyzer_factory(value: object) -> TypeGuard[_CiscoAnalyzerFactory]:
    return callable(value)


async def _await_result(awaitable: Awaitable[T]) -> T:
    return await awaitable


def cisco_runtime_unavailable_message() -> str | None:
    return None


_CISCO_MCP_SUBPROCESS_SNIPPET = """
from pathlib import Path
import json
import sys
from codex_plugin_scanner.integrations.cisco_mcp_scanner import (
    _load_worker_components, _run_cisco_mcp_scan_in_process, _summary_payload,
)

config_path = Path(sys.argv[3]) if sys.argv[3] else None
summary = _run_cisco_mcp_scan_in_process(
    Path(sys.argv[1]), mode=sys.argv[2], timeout_seconds=None, config_path=config_path,
    component_loader=_load_worker_components,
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


def _load_worker_components(plugin_dir: Path) -> dict[str, _CiscoAnalyzerFactory]:
    """Load the pinned local analyzer in a fresh, single-use scanner process."""
    if getattr(sys, "frozen", False) or any(os.environ.get(key) for key in _CISCO_MCP_SECRET_ENV_NAMES):
        return _load_mcp_scanner_components(blocked_root=plugin_dir)
    distribution = importlib_metadata.distribution("cisco-ai-mcp-scanner")
    if distribution.version != "4.8.1" or not any(
        str(file).replace("\\", "/") == "mcpscanner/__init__.py" for file in distribution.files or ()
    ):
        return _load_mcp_scanner_components(blocked_root=plugin_dir)
    spec = _distribution_module_spec(distribution, "mcpscanner")
    if spec is None or not spec.origin or not spec.submodule_search_locations:
        return _load_mcp_scanner_components(blocked_root=plugin_dir)
    if not _spec_outside_blocked_root(spec, plugin_dir):
        raise ImportError("Scanner package inside scan target")
    root = Path(spec.origin).parent.resolve()
    # The SDK imports its API server and model clients from all three package
    # initializers. Keep the real package specs for resource resolution while
    # importing just the local analyzer and its dependencies in this child.
    packages = [spec]
    analyzer_path = root / "core" / "analyzers" / "yara_analyzer.py"
    if not analyzer_path.is_file() or analyzer_path.resolve() != analyzer_path:
        raise ImportError("Invalid local analyzer path")
    for name in ("core", "core.analyzers"):
        path = root.joinpath(*name.split("."), "__init__.py")
        if not path.is_file() or path.resolve() != path:
            raise ImportError("Invalid scanner package path")
        package = importlib.util.spec_from_file_location(f"mcpscanner.{name}", path)
        if package is None:
            raise ImportError("Missing scanner package")
        packages.append(package)
    if any(name == "mcpscanner" or name.startswith("mcpscanner.") for name in sys.modules):
        raise ImportError("Scanner modules already loaded in worker")
    for package in packages:
        sys.modules[package.name] = importlib.util.module_from_spec(package)
    analyzer_spec = importlib.util.spec_from_file_location("mcpscanner.core.analyzers.yara_analyzer", analyzer_path)
    if analyzer_spec is None or analyzer_spec.loader is None:
        raise ImportError("Missing local analyzer module")
    module = importlib.util.module_from_spec(analyzer_spec)
    sys.modules[analyzer_spec.name] = module
    analyzer_spec.loader.exec_module(module)
    factory = getattr(module, "YaraAnalyzer", None)
    if not _is_analyzer_factory(factory):
        raise ImportError("Missing local analyzer")
    return {"YaraAnalyzer": factory}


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
    if coverage.skipped or (config_path is not None and config_path.suffix == ".py"):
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
    *,
    component_loader: Callable[[Path], dict[str, _CiscoAnalyzerFactory]] | None = None,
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
            components = (
                component_loader(plugin_dir)
                if component_loader
                else _load_mcp_scanner_components(blocked_root=plugin_dir)
            )
        except TypeError as exc:
            if component_loader or "blocked_root" not in str(exc):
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
