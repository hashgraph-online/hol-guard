"""Native-only skill YAML receipts preserve existing normalized value types."""
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest

from codex_plugin_scanner.capabilities import extract_declared_capabilities
from codex_plugin_scanner.ecosystems.native_projection import NativeEcosystemUnavailableError, parse_adapter
from codex_plugin_scanner.ecosystems.native_skill_values import hydrate
from codex_plugin_scanner.ecosystems.types import Ecosystem, PackageCandidate


def test_native_skill_dates_and_nonstring_keys_are_not_stringified(tmp_path: Path) -> None:
    manifest = tmp_path / "SKILL.md"
    manifest.write_text(
        "---\nname: demo\ntools: 2026-01-01\nenv: {1: x}\n"
        "permissions: {on: push}\nresources: [2026-01-01T03:04:05+02:30, !!binary eA==]\n---\n",
        encoding="utf-8",
    )
    candidate = PackageCandidate(Ecosystem.SKILL, "skill", tmp_path, manifest)
    package = parse_adapter(candidate)
    assert package.name == "demo"
    assert package.raw_manifest["tools"] == date(2026, 1, 1)
    assert package.raw_manifest["env"] == {1: "x"}
    assert package.raw_manifest["permissions"] == {True: "push"}
    assert package.raw_manifest["resources"] == [
        datetime(2026, 1, 1, 3, 4, 5, tzinfo=timezone(timedelta(hours=2, minutes=30))),
        b"x",
    ]


def test_native_portable_skill_values_remain_at_their_own_declaration(tmp_path: Path) -> None:
    manifest = tmp_path / "plugin.json"
    manifest.write_text('{"name":"fixture"}', encoding="utf-8")
    for name, declaration in (("a", "tools: 2026-01-01"), ("b", "tools: [read]")):
        directory = tmp_path / "skills" / name
        directory.mkdir(parents=True)
        (directory / "SKILL.md").write_text(f"---\nname: {name}\n{declaration}\n---\n", encoding="utf-8")
    candidate = PackageCandidate(Ecosystem.AGENT_PLUGINS, "plugin", tmp_path, manifest)
    package = parse_adapter(candidate)
    assert package.component_manifests[-2:] == ({"tools": date(2026, 1, 1)}, {"tools": ["read"]})
    assert "tools:read" in extract_declared_capabilities([package])


def test_typed_receipts_do_not_replace_plain_manifest_facts() -> None:
    invalid = {
        "raw_manifest": {"tools": ["read"]},
        "typed_skill_manifest_json": '{"tools":["timestamp","2026-01-01"]}',
    }
    with pytest.raises(NativeEcosystemUnavailableError):
        hydrate(invalid, skill=True, agent=False)
    foreign = {"raw_manifest": {}, "typed_skill_manifest_json": '{"tools":["timestamp","2026-01-01"]}'}
    with pytest.raises(NativeEcosystemUnavailableError):
        hydrate(foreign, skill=False, agent=False)
