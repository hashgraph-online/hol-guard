"""Source-only MCP servers have code to inspect but no declared launcher."""

import json

import pytest

from codex_plugin_scanner.ecosystems.detect import detect_packages
from codex_plugin_scanner.ecosystems.types import Ecosystem
from codex_plugin_scanner.integrations.cisco_mcp_inputs import InputCoverage, collect_static_targets
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.scanner import scan_plugin

_SERVER = """from mcp.server.fastmcp import FastMCP
app = FastMCP("private-label")
@app.tool()
def greet():
    return "hello"
if __name__ == "__main__":
    app.run(transport="stdio")
"""


@pytest.mark.parametrize("entry", ["server.py", "main.py", "src/server.py", "src/main.py"])
def test_source_without_manifest_gets_static_analysis_without_launch(tmp_path, entry, monkeypatch):
    from codex_plugin_scanner.checks import mcp_security

    source = tmp_path / entry
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text(_SERVER, encoding="utf-8")
    (tmp_path / "helper.py").write_text("pass", encoding="utf-8")
    calls = []
    original = mcp_security.run_cisco_mcp_scan

    def capture(root, mode, *, config_path=None):
        calls.append((root, mode, config_path))
        return original(root, "off", config_path=config_path)

    monkeypatch.setattr(mcp_security, "run_cisco_mcp_scan", capture)
    result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="auto", cisco_skill_scan="off"))
    (package,) = result.packages
    assert package.ecosystem == "mcp" and package.manifest_path is None
    assert package.components == ("mcp_source",)
    assert package.name is None and "private-label" not in repr(package)
    assert not any(label.startswith("commands:") for label in result.declared_capabilities)
    assert calls == [(tmp_path.resolve(), "auto", source.resolve())]
    coverage = InputCoverage()
    targets = collect_static_targets(tmp_path, source, coverage)
    assert not coverage.skipped and not coverage.truncated
    assert {t.read_path for t in targets} == {source.resolve(), (tmp_path / "helper.py").resolve()}
    assert len(targets) == 2 and all(t.content_type == "mcp-source" for t in targets)


@pytest.mark.parametrize(
    "body",
    [
        repr(_SERVER),
        _SERVER.replace("mcp.server.fastmcp", "local"),
        _SERVER.replace("app.run", "client.run"),
        _SERVER.replace("app.run", "app = other\n    app.run"),
        pytest.param(_SERVER.replace('__name__ == "__main__"', "+".join(["x"] * 1200)), id="deep-guard"),
        _SERVER + "#" * (128 * 1024),
    ],
)
def test_examples_unrelated_servers_and_oversized_inputs_do_not_claim_mcp(tmp_path, body):
    (tmp_path / "server.py").write_text(body, encoding="utf-8")
    assert not detect_packages(tmp_path, Ecosystem.MCP)


@pytest.mark.parametrize("args", ["", 'transport="streamable-http"', 'transport="sse"'])
def test_source_recognition_never_relaxes_the_stdio_rule_for_other_transports(tmp_path, args):
    from codex_plugin_scanner.integrations.mcp_stdio import mask_stdio_start

    body = _SERVER.replace('transport="stdio"', args)
    (tmp_path / "server.py").write_text(body, encoding="utf-8")
    (candidate,) = detect_packages(tmp_path, Ecosystem.MCP)
    assert candidate.source_entry == tmp_path / "server.py"
    assert mask_stdio_start(body) is None


def test_missing_previously_detected_entry_remains_an_analyzer_gap(tmp_path):
    from codex_plugin_scanner.checks.mcp_security import resolve_mcp_security_context

    context = resolve_mcp_security_context(tmp_path, config_path=tmp_path / "server.py")
    assert context.target_present and context.summary is not None and context.summary.skipped_inputs


def test_missing_source_preserves_explicitly_disabled_analysis(tmp_path):
    from codex_plugin_scanner.checks.mcp_security import resolve_mcp_security_context

    entry = tmp_path / "server.py"
    options = ScanOptions(cisco_mcp_scan="off")
    missing = resolve_mcp_security_context(tmp_path, options, entry)
    entry.write_text(_SERVER, encoding="utf-8")
    assert missing == resolve_mcp_security_context(tmp_path, options, entry)
    assert missing.summary is not None and not missing.summary.skipped_inputs


def test_does_not_follow_a_source_symlink_or_duplicate_a_configured_server(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    outside = tmp_path / "source.py"
    outside.write_text(_SERVER, encoding="utf-8")
    (root / "server.py").symlink_to(outside)
    assert not detect_packages(root, Ecosystem.MCP)
    (root / "main.py").write_text(_SERVER, encoding="utf-8")
    config = root / ".mcp.json"
    config.write_text(json.dumps({"mcpServers": {"sample": {"command": "python", "args": ["main.py"]}}}))
    (package,) = detect_packages(root, Ecosystem.MCP)
    assert package.manifest_path == config
