"""Load the local MCP analyzer only in the single-use worker."""

import importlib.util
import json
import os
import sys
from importlib import metadata as importlib_metadata
from pathlib import Path

from . import cisco_mcp_scanner as scanner


def _load_worker_components(plugin_dir: Path) -> dict[str, scanner._CiscoAnalyzerFactory]:
    """Load the pinned local analyzer in a fresh, single-use scanner process."""
    if getattr(sys, "frozen", False) or any(os.environ.get(key) for key in scanner._CISCO_MCP_SECRET_ENV_NAMES):
        return scanner._load_mcp_scanner_components(blocked_root=plugin_dir)
    distribution = importlib_metadata.distribution("cisco-ai-mcp-scanner")
    if distribution.version != "4.8.1" or not any(
        str(file).replace("\\", "/") == "mcpscanner/__init__.py" for file in distribution.files or ()
    ):
        return scanner._load_mcp_scanner_components(blocked_root=plugin_dir)
    spec = scanner._distribution_module_spec(distribution, "mcpscanner")
    if spec is None or not spec.origin or not spec.submodule_search_locations:
        return scanner._load_mcp_scanner_components(blocked_root=plugin_dir)
    if not scanner._spec_outside_blocked_root(spec, plugin_dir):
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
    if not scanner._is_analyzer_factory(factory):
        raise ImportError("Missing local analyzer")
    return {"YaraAnalyzer": factory}


def main() -> None:
    """Write one static scan result for the supervising process."""
    summary = scanner._run_cisco_mcp_scan_in_process(
        Path(sys.argv[1]),
        mode=sys.argv[2],
        timeout_seconds=None,
        config_path=Path(sys.argv[3]) if sys.argv[3] else None,
        component_loader=_load_worker_components,
    )
    Path(sys.argv[4]).write_text(json.dumps(scanner._summary_payload(summary)), encoding="utf-8")
