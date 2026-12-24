"""Installed current/prior native approval-context scenario parity, no launches."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard import native_context
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from codex_plugin_scanner.guard.runtime import approval_context
from tests import approval_context_scenarios as scenarios
from tests.test_approval_context_scenario_retirement import (
    test_context_scenarios_not_shipped as assert_scenarios_not_shipped,
)

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.native_route_unpinned,
    pytest.mark.usefixtures("native_hook_force"),
]
_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"


def _selected_identity(kind: str):
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    assert Path(approval_context.__file__).resolve().is_relative_to(package)
    wheel = Path(os.environ["HOL_GUARD_CONTEXT_SCENARIO_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        for relative in ("guard/runtime/approval_context.py", "guard/native_context.py"):
            assert (package / relative).read_bytes() == archive.read("codex_plugin_scanner/" + relative)
        bundled = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    assert_scenarios_not_shipped()

    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    identity, caps = status.identity, status.capabilities
    expected = Path(os.environ["HOL_GUARD_CONTEXT_SCENARIO_EXPECTED_BINARY"]).resolve()
    assert identity.path.resolve() == expected == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve()
    digest = hashlib.sha256()
    with expected.open("rb") as binary:
        for chunk in iter(lambda: binary.read(1024 * 1024), b""):
            digest.update(chunk)
    assert digest.hexdigest() == identity.sha256
    assert "context-digest-v1" in caps.features
    runtime_name = "hol-guard-runtime.exe" if sys.platform == "win32" else "hol-guard-runtime"
    candidate = (package / "_native" / runtime_name).resolve()
    if kind == "current":
        assert expected == candidate
        assert status.manifest and identity.sha256 == status.manifest.runtime_sha256 == bundled["runtime_sha256"]
        assert caps.build_sha == status.manifest.source_sha == bundled["source_sha"]
    else:
        assert kind == "previous" and expected != candidate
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


_CORPUS = Path(__file__).resolve().parent / "fixtures/context-digest-parity/cases.v1.json"


def test_installed_context_scenarios_bind_real_native_identity(
    monkeypatch: pytest.MonkeyPatch, _native_context_home: Path, tmp_path: Path
) -> None:
    kind = os.environ["HOL_GUARD_CONTEXT_SCENARIO_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    corpus = json.loads(_CORPUS.read_text(encoding="utf-8"))
    binding = native_context.bind_context_digest_home(_native_context_home, remember=False)
    try:
        components = corpus["component_cases"]
        assert len(components) == 7
        for case in components:
            monkeypatch.setattr(
                approval_context,
                "current_extension_control_binding_digest",
                lambda case=case: case["extension_control_digest"],
            )
            answer = scenarios.build_approval_context_token(**case["components"])
            assert answer == case["token"], case["id"]
            assert approval_context.approval_context_token_is_well_formed(answer), case["id"]

        values = [case for case in corpus["value_cases"] if case["domain"] == "environment"]
        assert len(values) == 19
        for case in values:
            raw = dict(case["wire_values"]) if "wire_values" in case else case["values"]
            if case.get("error"):
                with pytest.raises(TypeError):
                    scenarios.build_configured_environment_hash(raw, configured_keys=case["configured_keys"])
            else:
                assert (
                    scenarios.build_configured_environment_hash(raw, configured_keys=case["configured_keys"])
                    == case["digest"]
                ), case["id"]

        # Real path/content identity proof using an inert fixture file, never launched.
        target = tmp_path / ("scenario.cmd" if sys.platform == "win32" else "scenario")
        marker = target.with_name(target.name + ".ran")
        original = (
            b'@echo off\r\necho synthetic > "%~f0.ran"\r\n'
            if sys.platform == "win32"
            else b'#!/bin/sh\nprintf synthetic > "$0.ran"\n'
        )
        assert not marker.exists()
        target.write_bytes(original)
        target.chmod(0o700)
        executable = scenarios.context_runtime_executable_identity(str(target), cwd=tmp_path, search_path="")
        expected_sha256 = hashlib.sha256(original).hexdigest()
        if sys.platform == "win32":
            # The standalone executable probe is intentionally unsupported on
            # Windows; only the launch vector can verify its executable.
            assert executable["status"] == "unsupported_platform"
            assert executable["path"] is None
            assert "sha256" not in executable
            assert isinstance(executable["reuse_nonce"], str) and executable["reuse_nonce"]
        else:
            assert executable["status"] == "verified"
            assert Path(executable["path"]).resolve() == target.resolve()
            assert executable["sha256"] == expected_sha256
        launch_args = {
            "args": ("synthetic-argument",),
            "structured_command": True,
            "direct_executable": sys.platform != "win32",
            "search_path": "",
            "cwd": tmp_path,
            "launch_env": {"PATH": ""},
        }
        launch = approval_context.build_runtime_launch_identity(str(target), **launch_args)
        # The launch path really hashes the file on every supported platform.
        launched_executable = launch["executable"]
        assert launched_executable["status"] == "verified"
        assert Path(launched_executable["path"]).resolve() == target.resolve()
        assert launched_executable["sha256"] == expected_sha256
        assert Path(scenarios.resolved_runtime_launch_executable(launch)).resolve() == target.resolve()
        if sys.platform == "win32":
            # A verified executable is not a reusable saved approval or a
            # verified argv on Windows, where entrypoint binding is unsupported.
            assert launch["entrypoint"]["status"] == "unproven"
            assert launch["entrypoint"]["reason"] == "unsupported_platform"
            assert not approval_context.runtime_launch_identity_is_reusable(launch)
            assert approval_context.resolved_runtime_launch_argv(launch, args=launch_args["args"]) is None
        assert scenarios.runtime_launch_identity_matches(launch, str(target), **launch_args)
        target.write_bytes(original + b" ")
        changed_launch = approval_context.build_runtime_launch_identity(str(target), **launch_args)
        changed_executable = changed_launch["executable"]
        assert changed_executable["status"] == "verified"
        assert Path(changed_executable["path"]).resolve() == target.resolve()
        assert changed_executable["sha256"] == hashlib.sha256(original + b" ").hexdigest()
        assert not scenarios.runtime_launch_identity_matches(launch, str(target), **launch_args)
        assert not marker.exists(), "identity inspection must never launch the fixture"
    finally:
        native_context.reset_context_digest_home(binding)
    assert _selected_identity(kind) == selected
