"""Local scans use the shipped analyzer without importing the full SDK."""

import sys
from importlib.metadata import PathDistribution
from pathlib import Path
from types import ModuleType

import pytest

from codex_plugin_scanner.integrations import cisco_mcp_scanner as scanner
from codex_plugin_scanner.integrations.cisco_mcp_worker import _load_worker_components


@pytest.fixture
def sdk(tmp_path, monkeypatch):
    root = tmp_path / "installed" / "mcpscanner"
    info = root.parent / "cisco_ai_mcp_scanner-4.8.1.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text("Name: cisco-ai-mcp-scanner\nVersion: 4.8.1\n")
    (info / "RECORD").write_text("mcpscanner/__init__.py,,\n")
    for folder in (root, root / "core", root / "core/analyzers"):
        folder.mkdir()
        (folder / "__init__.py").write_text("raise AssertionError('unexpected SDK bootstrap')")
    (root / "marker").write_text("installed")
    (root / "core/analyzers/base.py").write_text("class BaseAnalyzer: pass")
    (root / "core/analyzers/yara_analyzer.py").write_text(
        "from importlib.resources import files\n"
        "from .base import BaseAnalyzer\n"
        "class YaraAnalyzer(BaseAnalyzer):\n"
        "    source = files('mcpscanner').joinpath('marker').read_text()\n"
    )
    distribution = PathDistribution(info)
    monkeypatch.setattr(scanner.importlib_metadata, "distribution", lambda _: distribution)
    for name in scanner._CISCO_MCP_SECRET_ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    for name in list(sys.modules):
        if name == "mcpscanner" or name.startswith("mcpscanner."):
            monkeypatch.delitem(sys.modules, name)
    try:
        yield root
    finally:
        for name in list(sys.modules):
            if name == "mcpscanner" or name.startswith("mcpscanner."):
                del sys.modules[name]


def test_worker_loads_installed_rules_and_relative_imports(sdk, tmp_path, monkeypatch):
    target = tmp_path / "target"
    target.mkdir()
    (target / "mcpscanner.py").write_text("raise AssertionError('workspace import')")
    monkeypatch.syspath_prepend(str(target))
    components = _load_worker_components(target)
    assert list(components) == ["YaraAnalyzer"]
    assert components["YaraAnalyzer"]().source == "installed"
    assert Path(sys.modules["mcpscanner"].__file__).parent == sdk


@pytest.mark.parametrize("mode", ["MCP_SCANNER_API_KEY", "MCP_SCANNER_LLM_API_KEY", "frozen", "other", "editable"])
def test_full_sdk_still_handles_other_configurations(sdk, tmp_path, monkeypatch, mode):
    if mode == "frozen":
        monkeypatch.setattr(sys, "frozen", True, raising=False)
    elif mode == "other":
        monkeypatch.setattr(PathDistribution, "version", "4.9.0")
    elif mode == "editable":
        monkeypatch.setattr(PathDistribution, "files", [])
    else:
        monkeypatch.setenv(mode, "configured")
    seen = []
    monkeypatch.setattr(scanner, "_load_mcp_scanner_components", lambda *, blocked_root: seen.append(blocked_root))
    _load_worker_components(tmp_path)
    assert seen == [tmp_path]


@pytest.mark.parametrize("case", ["target", "preloaded", "missing", "symlink", "invalid"])
def test_worker_rejects_ambiguous_local_analyzer(sdk, tmp_path, monkeypatch, case):
    target = tmp_path / "target"
    target.mkdir()
    analyzer = sdk / "core/analyzers/yara_analyzer.py"
    if case == "target":
        target = sdk.parent
    elif case == "preloaded":
        monkeypatch.setitem(sys.modules, "mcpscanner.core", ModuleType("mcpscanner.core"))
    elif case == "missing":
        (sdk / "core/__init__.py").unlink()
    elif case == "symlink":
        analyzer.unlink()
        source = target / "other.py"
        source.write_text("raise AssertionError('workspace import')")
        analyzer.symlink_to(source)
    else:
        analyzer.write_text("YaraAnalyzer = None")
    with pytest.raises(ImportError):
        _load_worker_components(target)
