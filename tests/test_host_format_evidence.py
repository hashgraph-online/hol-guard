"""Static compatibility evidence for supported plugin hosts."""

import json
import shutil
from pathlib import Path

import jsonschema
import pytest

from codex_plugin_scanner.deepseek_harness_support import validate_dsh_package
from codex_plugin_scanner.ecosystems.deepseek_harness import DeepSeekHarnessAdapter
from codex_plugin_scanner.ecosystems.types import Ecosystem, NormalizedPackage
from codex_plugin_scanner.host_formats import host_format
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.reporting import build_json_payload, format_markdown
from codex_plugin_scanner.scanner import scan_plugin

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    ("ecosystem", "url", "version"),
    [
        (Ecosystem.AGENT_PLUGINS, "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json", "1.0.0"),
        (Ecosystem.MCP, "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json", "2025-12-11"),
    ],
)
def test_only_known_schema_origins_contribute_versions(ecosystem, url, version):
    def read(schema):
        return host_format(NormalizedPackage(ecosystem, "plugin", Path("."), raw_manifest={"$schema": schema}))

    assert read(url) == {"reviewedOn": None, "declaredHostRange": None, "hostVersion": None, "specVersion": version}
    assert read(url + "?mode=test") is None
    assert read(url.replace("https://", "https://private.invalid/")) is None
    assert read(url.replace(version, "1" * 96 + ".0.0")) is None


@pytest.mark.parametrize(
    ("fixture", "host"),
    [
        ("good-plugin", "codex"),
        ("claude-plugin-good", "claude"),
        ("gemini-extension-good", "gemini"),
        ("kimi-plugin-good", "kimi"),
        ("opencode-good", "opencode"),
        ("deepseek-harness-good", "deepseek-harness"),
    ],
)
def test_host_format_snapshot_is_distinct_from_package_version(fixture, host):
    result = scan_plugin(
        ROOT / "tests" / "fixtures" / fixture, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off")
    )
    report = build_json_payload(result)
    row = next(p for p in report["packages"] if p["ecosystem"] == host)
    assert row["hostFormat"] == {
        "reviewedOn": "2026-12-16",
        "declaredHostRange": None,
        "hostVersion": None,
        "specVersion": None,
    }
    assert "2026-12-16" in format_markdown(result)
    jsonschema.validate(report, json.loads((ROOT / "schemas/scan-result.v1.json").read_text()))


@pytest.mark.parametrize(
    ("host", "fixture", "relative", "engine"),
    [
        ("claude", "claude-plugin-good", ".claude-plugin/plugin.json", "claude-code"),
        ("deepseek-harness", "deepseek-harness-good", "package.json", "dsh"),
    ],
)
@pytest.mark.parametrize("value", [">=0.2.0 <0.3.0", "^2.1.323", "*", "private-value", ">=2.0.0\nprivate", 42, None])
def test_host_range_is_a_bounded_declaration(tmp_path, host, fixture, relative, engine, value):
    shutil.copytree(ROOT / "tests/fixtures" / fixture, tmp_path, dirs_exist_ok=True)
    path = tmp_path / relative
    manifest = json.loads(path.read_text())
    manifest["engines"] = {engine: value}
    path.write_text(json.dumps(manifest))
    report = build_json_payload(scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off")))
    row = next(p for p in report["packages"] if p["ecosystem"] == host)
    expected = value if value in (">=0.2.0 <0.3.0", "^2.1.323", "*") else None
    assert row["hostFormat"]["declaredHostRange"] == expected
    assert row["hostFormat"]["hostVersion"] is None


@pytest.mark.parametrize("extra", ["./second.yml", "../missing.yml", "", None, {}, "linked.yml", "bad\x00.yml"])
def test_ordered_patch_list_checks_every_member(tmp_path, extra):
    (tmp_path / "first.yml").write_text("[]")
    (tmp_path / "second.yml").write_text("[]")
    if extra == "linked.yml":
        try:
            (tmp_path / "linked.yml").symlink_to(tmp_path / "first.yml")
        except OSError:
            pytest.skip("symlink unavailable")
    bundle = {"mode": "patch", "patch": ["first.yml", extra]}
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "example", "version": "1.0.0", "dsh": {"bundle": bundle}})
    )
    adapter = DeepSeekHarnessAdapter()
    package = adapter.parse(adapter.detect(tmp_path)[0])
    assert validate_dsh_package(package).patch_ok is (extra == "./second.yml")
    if extra == "./second.yml":
        assert package.components["bundle_patches"] == ("first.yml", "./second.yml")
