"""Native scanner receipts preserve wrapper and adapter semantics."""

import json
import os
from pathlib import Path

import pytest

from codex_plugin_scanner.ecosystems.native_projection import NativeEcosystemUnavailableError, parse_adapter
from codex_plugin_scanner.ecosystems.types import Ecosystem, PackageCandidate


def test_large_codex_wrapper_uses_same_native_manifest_receipt(tmp_path: Path) -> None:
    manifest = tmp_path / ".codex-plugin" / "plugin.json"
    manifest.parent.mkdir()
    description = "😀" * 250_000
    manifest.write_text(
        json.dumps({"name": "valid", "version": "1.0.0", "description": description}, ensure_ascii=False),
        encoding="utf-8",
    )
    package = parse_adapter(PackageCandidate(Ecosystem.CODEX, "single-plugin", tmp_path, manifest))
    assert package.native_wrapper_kind == "compatible"
    assert package.raw_manifest["description"] == description
    assert package.metadata["description"] == description


@pytest.mark.parametrize(
    ("ecosystem", "filename"),
    [(Ecosystem.AGENT_PLUGINS, "plugin.json"), (Ecosystem.CURSOR, ".cursor-plugin/plugin.json")],
)
def test_explicit_candidate_loads_default_manifest(tmp_path: Path, ecosystem: Ecosystem, filename: str) -> None:
    manifest = tmp_path / filename
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text('{"name":"valid","version":"1.0.0"}', encoding="utf-8")
    package = parse_adapter(PackageCandidate(ecosystem, "single-plugin", tmp_path))
    assert package.manifest_path == manifest
    assert package.name == "valid"
    assert package.raw_manifest["version"] == "1.0.0"


def test_gemini_hook_events_keep_the_public_tuple_shape(tmp_path: Path) -> None:
    manifest = tmp_path / "gemini-extension.json"
    manifest.write_text('{"name":"demo"}', encoding="utf-8")
    hooks = tmp_path / "hooks" / "hooks.json"
    hooks.parent.mkdir()
    hooks.write_text(
        '{"hooks":{"BeforeTool":[{"hooks":[{"type":"command","command":"echo demo"}]}]}}',
        encoding="utf-8",
    )
    package = parse_adapter(PackageCandidate(Ecosystem.GEMINI, "extension", tmp_path, manifest))
    assert package.component_manifests == ({"hooks": ("BeforeTool",)},)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission fixture")
def test_cursor_unreadable_nested_directory_marks_whole_inventory_incomplete(tmp_path: Path) -> None:
    manifest = tmp_path / ".cursor-plugin" / "plugin.json"
    manifest.parent.mkdir()
    manifest.write_text('{"name":"demo","rules":"rules"}', encoding="utf-8")
    rules = tmp_path / "rules"
    denied = rules / "denied"
    denied.mkdir(parents=True)
    (rules / "local.mdc").write_text("fixture", encoding="utf-8")
    (denied / "secret.mdc").write_text("fixture", encoding="utf-8")
    denied.chmod(0)
    try:
        if os.access(denied, os.R_OK):
            pytest.skip("host cannot enforce this filesystem permission")
        package = parse_adapter(PackageCandidate(Ecosystem.CURSOR, "single-plugin", tmp_path, manifest))
        assert package.metadata["components_incomplete"] == "true"
        assert not package.components.get("rules")
    finally:
        denied.chmod(0o700)


@pytest.mark.skipif(os.name != "posix", reason="literal backslash filename is Unix-specific")
def test_opencode_module_name_with_literal_backslash(tmp_path: Path) -> None:
    manifest = tmp_path / "opencode.json"
    manifest.write_text('{"name":"demo"}', encoding="utf-8")
    module = tmp_path / ".opencode" / "plugin" / "literal\\.js"
    module.parent.mkdir(parents=True)
    module.write_text("// fixture", encoding="utf-8")
    package = parse_adapter(PackageCandidate(Ecosystem.OPENCODE, "plugin", tmp_path, manifest))
    assert ".opencode/plugin/literal\\.js" in package.components["plugin_modules"]


@pytest.mark.parametrize(
    ("ecosystem", "manifest_name", "command_name", "kind"),
    [
        (Ecosystem.GEMINI, "gemini-extension.json", "commands/nested/demo.toml", "extension"),
        (Ecosystem.OPENCODE, "opencode.json", ".opencode/commands/nested/demo.md", "plugin"),
    ],
)
def test_command_component_paths_use_platform_separators(
    tmp_path: Path, ecosystem: Ecosystem, manifest_name: str, command_name: str, kind: str
) -> None:
    manifest = tmp_path / manifest_name
    manifest.write_text('{"name":"demo"}', encoding="utf-8")
    command = tmp_path / command_name
    command.parent.mkdir(parents=True)
    command.write_text("fixture", encoding="utf-8")
    package = parse_adapter(PackageCandidate(ecosystem, kind, tmp_path, manifest))
    assert str(Path(command_name)) in package.components["commands"]


def test_disappearing_package_refuses_completed_normalization(tmp_path: Path) -> None:
    root = tmp_path / "missing"
    root.mkdir()
    manifest = root / "SKILL.md"
    manifest.write_text("# fixture", encoding="utf-8")
    manifest.unlink()
    root.rmdir()
    with pytest.raises(NativeEcosystemUnavailableError, match="native_scanner_package_root_missing"):
        parse_adapter(PackageCandidate(Ecosystem.SKILL, "skill", root, manifest))
