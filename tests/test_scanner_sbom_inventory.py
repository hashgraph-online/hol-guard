"""Bundled inventories are untrusted input, even when they look official."""

import json

import pytest

from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.reporting import build_json_payload, format_markdown, format_sarif
from codex_plugin_scanner.scanner import scan_plugin


def test_nested_inventories_keep_their_own_coverage(tmp_path):
    market = tmp_path / ".agents/plugins/marketplace.json"
    market.parent.mkdir(parents=True)
    market.write_text('{"name":"repo","plugins":[{"name":"demo","source":{"source":"local","path":"./demo"}}]}')
    manifest = tmp_path / "demo/.codex-plugin/plugin.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text('{"name":"demo","version":"1.0.0"}')
    nested = tmp_path / "demo/sbom.json"
    options = ScanOptions(ecosystem="codex", cisco_mcp_scan="off", cisco_skill_scan="off")
    component = {"name": "fixture", "type": "library", "version": "1"}
    document = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [component]}
    nested.write_text(json.dumps(document))
    before = build_json_payload(scan_plugin(tmp_path, options))["universal"]["coverage"]
    component["components"] = [{"name": "child", "type": "library"}]
    nested.write_text(json.dumps(document))
    report = build_json_payload(scan_plugin(tmp_path, options))
    after = report["universal"]["coverage"]
    assert after["applicableCheckCount"] == before["applicableCheckCount"]
    assert after["completedCheckCount"] == before["completedCheckCount"] - 1
    finding = next(f for f in report["findings"] if f["ruleId"] == "SBOM_INVENTORY_INCOMPLETE")
    assert finding["filePath"] == "demo/sbom.json" and "1 of 2" in finding["description"]


def scan(root):
    (root / "mcp.json").write_text('{"mcpServers":{"local":{"command":"node"}}}')
    return scan_plugin(root, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))


@pytest.mark.parametrize(
    ("name", "document"),
    [
        (
            "bom.json",
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [{"type": "library", "name": "hidden-canary", "version": "1"}],
            },
        ),
        (
            "sbom.spdx.json",
            {
                "spdxVersion": "SPDX-2.3",
                "packages": [{"SPDXID": "SPDXRef-hidden-canary", "name": "hidden-canary", "versionInfo": "1"}],
            },
        ),
    ],
)
def test_inventory_never_grants_provenance_or_exposes_components(tmp_path, name, document):
    baseline = scan(tmp_path)
    (tmp_path / name).write_text(json.dumps(document))
    result = scan(tmp_path)
    check = next(c for group in result.categories for c in group.checks if c.name == "Bundled dependency inventory")
    assert check.completed and check.applicable and "1 of 1" in check.message
    assert result.score == baseline.score
    assert build_json_payload(result)["universal"]["decision"] == build_json_payload(baseline)["universal"]["decision"]
    for output in (json.dumps(build_json_payload(result)), format_markdown(result), format_sarif(result)):
        assert "hidden-canary" not in output


@pytest.mark.parametrize(
    "text",
    [
        "{",
        '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"a","version":"1"}],"junk":NaN}',
        '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"a","version":"1"}],"spdxVersion":null}',
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [{"type": "library", "name": "a", "version": "1"}] * 4097,
            }
        ),
        "[]",
        '{"components":[],"components":[{}]}',
        '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"hidden-canary"}]}',
        '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"a","version":"1","components":[{}]}]}',
        '{"spdxVersion":"SPDX-2.3","packages":[{"name":"a","SPDXID":"SPDXRef-x","versionInfo":"1"},{"name":"b","SPDXID":"SPDXRef-x","versionInfo":"2"}]}',
        '{"spdxVersion":"SPDX-2.3","packages":[]}',
        '{"bomFormat":[],"specVersion":[]}',
        " " * 1048577,
        None,
    ],
)
def test_incomplete_inventory_has_guidance_and_no_coverage_credit(tmp_path, text):
    path = tmp_path / "sbom.json"
    if text is None:
        try:
            path.symlink_to(tmp_path / "missing")
        except OSError:
            pytest.skip("symlink unavailable")
    else:
        path.write_text(text)
    result = scan(tmp_path)
    payload = build_json_payload(result)
    finding = next(f for f in payload["findings"] if f["ruleId"] == "SBOM_INVENTORY_INCOMPLETE")
    assert finding["filePath"] == "sbom.json" and finding["explanation"]["safeExample"]
    assert "hidden-canary" not in str(payload)
    assert any(
        not c.completed and c.max_points == 0
        for g in result.categories
        for c in g.checks
        if c.name == "Bundled dependency inventory"
    )
