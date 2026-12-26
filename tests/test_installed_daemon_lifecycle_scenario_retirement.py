"""Installed current/prior lifecycle decision ownership, without daemon launch."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard import native_daemon_lifecycle as probe
from codex_plugin_scanner.guard import native_daemon_manage as manager
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from tests import daemon_lifecycle_scenario_client as scenarios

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
    assert Path(probe.__file__).resolve().is_relative_to(package)
    wheel = Path(os.environ["HOL_GUARD_LIFECYCLE_SCENARIO_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        for relative in ("guard/native_daemon_lifecycle.py", "guard/native_daemon_manage.py"):
            assert (package / relative).read_bytes() == archive.read("codex_plugin_scanner/" + relative)
        bundled = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
        assert not any(name.endswith("/daemon_lifecycle_scenario_client.py") for name in archive.namelist())
    assert not hasattr(probe, "native_daemon_lifecycle")
    assert not hasattr(probe, "_VERDICTS")
    assert callable(probe.await_native_runtime)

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
    assert {"daemon-manage-v1", "daemon-lifecycle-decision-v1"} <= set(caps.features)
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


def test_installed_lifecycle_scenarios_use_native_owner(_native_context_home: Path) -> None:
    kind = os.environ["HOL_GUARD_LIFECYCLE_SCENARIO_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    home = _native_context_home

    def compare(check: str, query: dict[str, object], expected: dict[str, object], facts=None) -> None:
        assert manager._lifecycle(check, query, home=home) == expected
        assert scenarios.native_daemon_lifecycle(check, query, guard_home=home, resolve_fact=facts) == expected

    windows = sys.platform == "win32"
    for desktop, floor, default, post in (
        (False, 14.0, 60.0 if windows else 19.0, 75.0 if windows else 30.0),
        (True, 14.0, 75.0 if windows else 30.0, 75.0 if windows else 30.0),
        (False, 90.0, 95.0, 95.0),
    ):
        compare(
            "start_timeouts",
            {"desktop": desktop, "worker_ready_floor": floor},
            {"default": default, "post_update": post},
        )
    for path, expected in (
        ("C:/ordinary/home" if windows else "/ordinary/home", False),
        ("C:/pytest-7/home" if windows else "/tmp/pytest-7/home", True),
    ):
        compare("ephemeral_home", {"guard_home": path}, {"ephemeral": expected})
    for raw in ("5412", " 5412 ", "\uff15\uff14\uff11\uff12"):
        compare("configured_port", {"guard_home": str(home), "env_port": raw}, {"port": 5412})

    command = 'sample "with space" tail'
    parts = ["sample", "with space", "tail"]
    compare("split_command", {"command": command}, {"parts": parts}, lambda key: {f"argv:{command}": parts}[key])

    # The former lazy fact loop still verifies a synthetic process generation.
    # No process is launched, inspected or signalled for these supplied facts.
    query = {
        "record": {"pid": 424242, "process_start_token": "synthetic", "recorded_at_ns": 199 * 10**9},
        "now_ns": 200 * 10**9,
        "worker_ready_floor": 14.0,
    }
    for running, token, matches, expected in (
        (True, "synthetic", True, True),
        (False, "synthetic", True, False),
        (True, "different", True, False),
        (True, "synthetic", False, False),
    ):
        facts = {
            "pid_running:424242": running,
            "start_token:424242": token,
            "matches_command:424242": matches,
        }
        assert scenarios.native_daemon_lifecycle(
            "start_progress_live", query, guard_home=home, resolve_fact=lambda key, facts=facts: facts[key]
        ) == {"live": expected}
    assert _selected_identity(kind) == selected
