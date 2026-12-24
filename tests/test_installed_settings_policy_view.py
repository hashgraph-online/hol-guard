"""Installed candidate settings view on current and exact prior stable runtime."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard import native_guard_config, settings_policy_view
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from tests.test_settings_policy_view import exercise_real_settings_view

pytestmark = pytest.mark.skipif(
    os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1",
    reason="requires the installed candidate wheel",
)
_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"


def _verify_wheel():
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    runtime_name = "hol-guard-runtime.exe" if sys.platform == "win32" else "hol-guard-runtime"
    bundled = package / "_native" / runtime_name
    with ZipFile(Path(os.environ["HOL_GUARD_MCP_INSTALLED_WHEEL"])) as archive:
        for relative in (
            "guard/config.py",
            "guard/settings_policy_view.py",
            "guard/native_guard_config.py",
            "guard/harness_posture.py",
            "_native/runtime-manifest.json",
        ):
            assert (package / relative).read_bytes() == archive.read("codex_plugin_scanner/" + relative)
        manifest = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
        with archive.open("codex_plugin_scanner/_native/" + runtime_name) as binary:
            archived_sha = hashlib.file_digest(binary, "sha256").hexdigest()
        with bundled.open("rb") as binary:
            actual_sha = hashlib.file_digest(binary, "sha256").hexdigest()
        assert archived_sha == actual_sha == manifest["runtime_sha256"]
    return bundled.resolve(strict=True), manifest


def _verify_selected(selected, bundled, manifest, current):
    status = native_runtime_status()
    assert status.mode == "force" and status.available and status.compatible
    assert status.identity is not None and status.capabilities is not None
    assert status.identity.path.resolve(strict=True) == selected
    version = str(manifest["package_version"]) if current else "3.62.0"
    proof, error = _manifest_for_bundled_identity(status.identity, expected_package_version=version)
    assert error is None and proof is not None
    assert status.identity.sha256 == proof.runtime_sha256
    assert status.capabilities.build_sha == proof.source_sha
    assert status.capabilities.protocol_version == proof.protocol_version
    assert status.capabilities.rule_digest == proof.rule_digest
    assert status.capabilities.runtime_version == proof.package_version
    assert native_guard_config.GUARD_CONFIG_RESOLVE_FEATURE in status.capabilities.features
    assert (settings_policy_view.SETTINGS_VIEW_FEATURE in status.capabilities.features) == current
    if current:
        assert selected == bundled and status.identity.sha256 == manifest["runtime_sha256"]
        assert status.capabilities.build_sha == manifest["source_sha"]
    else:
        assert selected != bundled and status.capabilities.build_sha == _PREVIOUS_SOURCE
        expected = {
            "linux": ("x86_64-unknown-linux-musl", "manylinux_2_17_x86_64", "x86_64-linux"),
            "darwin": ("aarch64-apple-darwin", "macosx_11_0_arm64", "aarch64-macos"),
            "win32": ("x86_64-pc-windows-msvc", "win_amd64", "x86_64-windows"),
        }
        assert (proof.target, proof.platform_tag, status.capabilities.target) == expected[sys.platform]
    return status.identity.sha256


def test_installed_settings_policy_view(native_hook_force, tmp_path, monkeypatch):
    bundled, manifest = _verify_wheel()
    kind = os.environ["HOL_GUARD_MCP_RUNTIME_KIND"]
    assert kind in {"current", "previous"}
    current = kind == "current"
    selected = Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve(strict=True)
    assert selected == native_hook_force
    sha = _verify_selected(selected, bundled, manifest, current)
    operations = []
    original = native_guard_config._run

    def observe(command, request_text, path, deadline):
        assert path.resolve(strict=True) == selected
        if command == native_guard_config.GUARD_CONFIG_RESOLVE_COMMAND:
            operations.append(json.loads(request_text)["op"])
        return original(command, request_text, path, deadline)

    monkeypatch.setattr(native_guard_config, "_run", observe)
    exercise_real_settings_view(tmp_path, monkeypatch, current=current)
    assert ("settings_policy_view" in operations) == current
    assert _verify_selected(selected, bundled, manifest, current) == sha
