"""Installed candidate/prior native recovery uses the same held file, without launching a daemon."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard import native_daemon_manage as manager
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from tests.daemon_recovery_lock_support import LOCK_TIMEOUT, hold_recovery_lock, native_recovery_without_launch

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
    assert Path(manager.__file__).resolve().is_relative_to(package)
    wheel = Path(os.environ["HOL_GUARD_RECOVERY_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        assert (package / "guard/native_daemon_manage.py").read_bytes() == archive.read(
            "codex_plugin_scanner/guard/native_daemon_manage.py"
        )
        bundled = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    for obsolete in ("guard_recovery_posture", "reap_orphaned_daemon_workers", "_guard_daemon_recovery_lock"):
        assert not hasattr(manager, obsolete)

    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    identity, caps = status.identity, status.capabilities
    expected = Path(os.environ["HOL_GUARD_RECOVERY_EXPECTED_BINARY"]).resolve()
    assert identity.path.resolve() == expected == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve()
    with expected.open("rb") as binary:
        assert hashlib.file_digest(binary, "sha256").hexdigest() == identity.sha256
    assert "daemon-manage-v1" in caps.features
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


def test_installed_native_recovery_honors_legacy_lock_without_switching_peer(tmp_path: Path) -> None:
    selected = _selected_identity(os.environ["HOL_GUARD_RECOVERY_RUNTIME_KIND"])
    home = tmp_path / "recovery-guard"
    with hold_recovery_lock(home):
        lock = home / "daemon-recovery.lock"
        original = lock.stat()
        identity = (original.st_dev, original.st_ino)
        started = time.monotonic()
        result = native_recovery_without_launch(home, 250)
        assert result == {"error": LOCK_TIMEOUT, "kind": "runtime", "code": "daemon_unavailable"}
        assert time.monotonic() - started < 5.0
        assert (lock.stat().st_dev, lock.stat().st_ino) == identity
    # Absence of a launch command ensures this advances through the real lock
    # without executing or starting anything else.
    result = native_recovery_without_launch(home, 1500)
    assert isinstance(result.get("error"), str) and result["error"] != LOCK_TIMEOUT and "url" not in result
    assert (lock.stat().st_dev, lock.stat().st_ino) == identity
    assert _selected_identity(os.environ["HOL_GUARD_RECOVERY_RUNTIME_KIND"]) == selected
