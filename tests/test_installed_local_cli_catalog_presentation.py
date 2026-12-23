"""Real installed current/prior catalog presentation without executing a target."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from codex_plugin_scanner.guard.runtime import local_cli_help
from codex_plugin_scanner.guard.runtime.local_cli_commands import LocalCliCommand, merge_discovered_commands
from codex_plugin_scanner.guard.runtime.local_cli_identity import UnlistedCliIdentity

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.native_route_unpinned,
    pytest.mark.usefixtures("native_hook_force"),
]
_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"


def _selected_identity(kind: str) -> tuple[Path, str, str]:
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    wheel = Path(os.environ["HOL_GUARD_LIFECYCLE_SCENARIO_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        path = Path(local_cli_help.__file__).resolve()
        assert path.is_relative_to(package)
        relative = path.relative_to(package).as_posix()
        assert path.read_bytes() == archive.read("codex_plugin_scanner/" + relative)
        bundled = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    identity, caps = status.identity, status.capabilities
    expected = Path(os.environ["HOL_GUARD_LIFECYCLE_SCENARIO_EXPECTED_BINARY"]).resolve()
    assert identity.path.resolve() == expected == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve()
    digest = hashlib.sha256()
    with expected.open("rb") as binary:
        for chunk in iter(lambda: binary.read(1024 * 1024), b""):
            digest.update(chunk)
    assert digest.hexdigest() == identity.sha256
    assert "local-cli-discover-v1" in caps.features
    new_feature = local_cli_help.LOCAL_CLI_CATALOG_PRESENTATION_FEATURE
    runtime_name = "hol-guard-runtime.exe" if sys.platform == "win32" else "hol-guard-runtime"
    candidate = (package / "_native" / runtime_name).resolve()
    if kind == "current":
        assert new_feature in caps.features
        assert expected == candidate
        assert status.manifest and identity.sha256 == status.manifest.runtime_sha256 == bundled["runtime_sha256"]
        assert caps.build_sha == status.manifest.source_sha == bundled["source_sha"]
    else:
        assert kind == "previous" and expected != candidate
        assert new_feature not in caps.features
        assert caps.build_sha == _PREVIOUS_SOURCE
        manifest, _ = _manifest_for_bundled_identity(identity, expected_package_version="3.62.0")
        assert manifest and manifest.source_sha == _PREVIOUS_SOURCE and manifest.runtime_sha256 == identity.sha256
        platform = {
            "linux": ("x86_64-unknown-linux-musl", "manylinux_2_17_x86_64", "x86_64-linux"),
            "darwin": ("aarch64-apple-darwin", "macosx_11_0_arm64", "aarch64-macos"),
            "win32": ("x86_64-pc-windows-msvc", "win_amd64", "x86_64-windows"),
        }
        assert (manifest.target, manifest.platform_tag, caps.target) == platform[sys.platform]
    return identity.path.resolve(), identity.sha256, caps.build_sha


def test_installed_catalog_presentation_uses_the_selected_peer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kind = os.environ["HOL_GUARD_LIFECYCLE_SCENARIO_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    calls: list[str] = []

    def legacy_merge(name: str, commands: tuple[LocalCliCommand, ...]) -> tuple[LocalCliCommand, ...]:
        calls.append(name)
        return merge_discovered_commands(name, commands)

    monkeypatch.setattr(local_cli_help, "merge_discovered_commands", legacy_merge)
    # The source scanner can read this script but has no help handler to probe.
    # If a regression executes the synthetic target, its sentinel exposes it.
    script = tmp_path / "catalog-source.py"
    sentinel = script.with_suffix(".executed")
    script.write_text(
        'from pathlib import Path\nPath(__file__).with_suffix(".executed").write_text("unexpected")\n',
        encoding="utf-8",
    )
    identity = UnlistedCliIdentity("local-cli.catalog", "catalog", "script", "a" * 64, "catalog")
    argv = (sys.executable, str(script), "--help")
    commands, status = local_cli_help.discover_local_cli_commands(identity, argv)
    assert status == "empty"
    assert commands == merge_discovered_commands("catalog", ())
    assert not sentinel.exists()

    # Static commented usage is read without running the script, including a
    # nonempty command catalog. Each row and the synthetic root/other must agree.
    script.write_text(
        '# Commands:\n#   deploy  Deploy example\n#   preview  Preview example\n'
        'from pathlib import Path\nPath(__file__).with_suffix(".executed").write_text("unexpected")\n',
        encoding="utf-8",
    )
    raw = (
        LocalCliCommand("deploy", "deploy", "deploy", "Deploy example"),
        LocalCliCommand("preview", "preview", "preview", "Preview example"),
    )
    commands, status = local_cli_help.discover_local_cli_commands(identity, argv)
    assert status == "ok"
    assert commands == merge_discovered_commands("catalog", raw)
    assert not sentinel.exists()
    assert calls == ([] if kind == "current" else ["catalog", "catalog"])
    assert _selected_identity(kind) == selected
