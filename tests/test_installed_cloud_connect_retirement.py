"""Installed current and prior native cloud-connect GET contract, with no OAuth starts."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard.cloud_control import server_control_connect_state as state
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from codex_plugin_scanner.guard.runtime import runner, sync_retry_delay
from codex_plugin_scanner.guard.store import GuardStore
from tests.cloud_connect_retirement_support import assert_native_cloud_connect_views

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.usefixtures("native_hook_force"),
]
_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"


def _selected_identity(kind: str):
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    assert Path(state.__file__).resolve().is_relative_to(package)
    wheel = Path(os.environ["HOL_GUARD_CLOUD_STATUS_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        assert (package / "guard/cloud_control/server_control_connect_state.py").read_bytes() == archive.read(
            "codex_plugin_scanner/guard/cloud_control/server_control_connect_state.py"
        )
        bundled = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
        assert "tests/support/cloud_transport_error_oracles.py" not in archive.namelist()
    assert not hasattr(state, "_default_guard_cloud_connect_flow")
    assert not hasattr(state, "_resolve_guard_cloud_connect_flow")
    for name in ("_is_guard_cloud_unreachable_error", "_is_network_outage_error", "_is_timeout_error"):
        assert not hasattr(runner, name)
    assert not hasattr(sync_retry_delay, "parse_retry_after_header")

    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    identity, caps = status.identity, status.capabilities
    expected = Path(os.environ["HOL_GUARD_CLOUD_STATUS_EXPECTED_BINARY"]).resolve()
    assert identity.path.resolve() == expected == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve()
    digest = hashlib.sha256()
    with expected.open("rb") as binary:
        for chunk in iter(lambda: binary.read(1024 * 1024), b""):
            digest.update(chunk)
    assert digest.hexdigest() == identity.sha256
    assert "guard-store-v1" in caps.features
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


def test_installed_native_cloud_connect_preserves_existing_and_current_network_views(tmp_path: Path) -> None:
    kind = os.environ["HOL_GUARD_CLOUD_STATUS_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    # On Windows, the released 3.62.0 program can drop a read that arrives while it
    # is still warming up. That is fixed in current builds, so they read at once.
    assert_native_cloud_connect_views(
        GuardStore(tmp_path / "cloud-status-guard"),
        network_enrollment=kind == "current",
        expected_runtime=selected[0],
        wait_for_warm_up=kind == "previous",
    )
    assert _selected_identity(kind) == selected
