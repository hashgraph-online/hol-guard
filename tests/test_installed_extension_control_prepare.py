"""Installed candidate mutation preparation against current and pinned prior runtime."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard import native_daemon_route
from codex_plugin_scanner.guard import native_extension_control as old
from codex_plugin_scanner.guard import native_extension_control_mutation_prepare as bridge
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from tests.test_native_extension_control_mutation_prepare import exercise_real_prepare_and_proof

pytestmark = [
    pytest.mark.native_route_unpinned,
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires isolated candidate wheel"
    ),
]
_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"


def _verify_wheel():
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    runtime_name = "hol-guard-runtime.exe" if sys.platform == "win32" else "hol-guard-runtime"
    bundled = package / "_native" / runtime_name
    wheel = Path(os.environ["HOL_GUARD_MCP_INSTALLED_WHEEL"])
    with ZipFile(wheel) as archive:
        for relative in (
            "guard/native_extension_control_mutation_prepare.py",
            "guard/native_extension_control.py",
            "guard/runtime/extension_control_proof.py",
            "guard/extension_controls/extension_control_api.py",
            "_native/runtime-manifest.json",
        ):
            assert (package / relative).read_bytes() == archive.read("codex_plugin_scanner/" + relative)
        manifest = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
        with archive.open("codex_plugin_scanner/_native/" + runtime_name) as binary:
            archived_sha = hashlib.file_digest(binary, "sha256").hexdigest()
        with bundled.open("rb") as binary:
            installed_sha = hashlib.file_digest(binary, "sha256").hexdigest()
        assert archived_sha == installed_sha == manifest["runtime_sha256"]
    return bundled.resolve(strict=True), manifest


def _verify_selected(selected, bundled, manifest, current):
    status = native_runtime_status()
    assert status.mode == "force" and status.available and status.compatible
    assert status.identity is not None and status.capabilities is not None
    assert status.identity.path.resolve(strict=True) == selected
    version = str(manifest["package_version"]) if current else "3.62.0"
    selected_manifest, error = _manifest_for_bundled_identity(status.identity, expected_package_version=version)
    assert error is None and selected_manifest is not None
    assert status.identity.sha256 == selected_manifest.runtime_sha256
    assert status.capabilities.build_sha == selected_manifest.source_sha
    assert status.capabilities.protocol_version == selected_manifest.protocol_version
    assert status.capabilities.rule_digest == selected_manifest.rule_digest
    assert status.capabilities.runtime_version == selected_manifest.package_version
    assert old.EXTENSION_CONTROL_FEATURE in status.capabilities.features
    assert (bridge.MUTATION_PREPARE_FEATURE in status.capabilities.features) == current
    if current:
        assert selected == bundled and status.identity.sha256 == manifest["runtime_sha256"]
        assert status.capabilities.build_sha == manifest["source_sha"]
    else:
        assert selected != bundled and status.capabilities.build_sha == _PREVIOUS_SOURCE
        assert selected_manifest.source_sha == _PREVIOUS_SOURCE
        expected = {
            "linux": ("x86_64-unknown-linux-musl", "manylinux_2_17_x86_64", "x86_64-linux"),
            "darwin": ("aarch64-apple-darwin", "macosx_11_0_arm64", "aarch64-macos"),
            "win32": ("x86_64-pc-windows-msvc", "win_amd64", "x86_64-windows"),
        }
        assert (selected_manifest.target, selected_manifest.platform_tag, status.capabilities.target) == expected[
            sys.platform
        ]
    return status.identity.sha256


def test_installed_prepare_and_proof(native_hook_force, tmp_path, monkeypatch):
    bundled, manifest = _verify_wheel()
    kind = os.environ["HOL_GUARD_MCP_RUNTIME_KIND"]
    assert kind in {"current", "previous"}
    current = kind == "current"
    selected = Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve(strict=True)
    assert selected == native_hook_force
    sha = _verify_selected(selected, bundled, manifest, current)
    operations = []
    original = native_daemon_route._resident_request

    def observe(**kwargs):
        status = kwargs["status"]
        assert status.identity is not None and status.identity.path.resolve(strict=True) == selected
        assert status.identity.sha256 == sha
        if kwargs["operation"] == "extension_control":
            operations.append(kwargs["request"]["query"]["kind"])
        return original(**kwargs)

    monkeypatch.setattr(native_daemon_route, "_resident_request", observe)
    exercise_real_prepare_and_proof(tmp_path, monkeypatch, expected_current=current)
    assert ("mutation_prepare" in operations) == current
    assert _verify_selected(selected, bundled, manifest, current) == sha
