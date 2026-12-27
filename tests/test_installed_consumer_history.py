"""Real installed consumer history against the candidate and pinned prior runtime."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard import native_guard_store
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from tests.test_consumer_history_native import exercise_real_store_history

pytestmark = pytest.mark.skipif(
    os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1",
    reason="requires the isolated candidate wheel",
)
_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"


def _verify_candidate_wheel() -> tuple[Path, dict[str, object]]:
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    wheel = Path(os.environ["HOL_GUARD_HISTORY_INSTALLED_WHEEL"]).resolve(strict=True)
    runtime_name = "hol-guard-runtime.exe" if sys.platform == "win32" else "hol-guard-runtime"
    bundled = package / "_native" / runtime_name
    with ZipFile(wheel) as archive:
        for relative in (
            "guard/consumer/projection.py",
            "guard/native_guard_store.py",
            "guard/store_review_event_outbox.py",
            "_native/runtime-manifest.json",
        ):
            assert (package / relative).read_bytes() == archive.read(f"codex_plugin_scanner/{relative}")
        manifest = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
        with archive.open(f"codex_plugin_scanner/_native/{runtime_name}") as binary:
            archived_sha = hashlib.file_digest(binary, "sha256").hexdigest()
        with bundled.open("rb") as binary:
            installed_sha = hashlib.file_digest(binary, "sha256").hexdigest()
        assert archived_sha == installed_sha == manifest["runtime_sha256"]
    return bundled.resolve(strict=True), manifest


def _verify_selected(kind: str, selected: Path, bundled: Path, manifest: dict[str, object]) -> str:
    status = native_runtime_status()
    assert status.mode == "force" and status.available and status.compatible
    assert status.identity is not None and status.capabilities is not None
    assert status.identity.path.resolve(strict=True) == selected
    expected_version = str(manifest["package_version"]) if kind == "current" else "3.62.0"
    selected_manifest, error = _manifest_for_bundled_identity(
        status.identity, expected_package_version=expected_version
    )
    assert error is None and selected_manifest is not None
    assert status.identity.sha256 == selected_manifest.runtime_sha256
    assert status.capabilities.build_sha == selected_manifest.source_sha
    assert status.capabilities.runtime_version == selected_manifest.package_version
    assert status.capabilities.protocol_version == selected_manifest.protocol_version
    assert status.capabilities.rule_digest == selected_manifest.rule_digest
    features = status.capabilities.features
    assert native_guard_store.GUARD_STORE_FEATURE in features
    if kind == "current":
        assert selected == bundled
        assert status.identity.sha256 == manifest["runtime_sha256"]
        assert status.capabilities.build_sha == manifest["source_sha"]
        assert native_guard_store.CONSUMER_HISTORY_FEATURE in features
    else:
        assert kind == "previous" and selected != bundled
        assert status.capabilities.build_sha == _PREVIOUS_SOURCE
        assert selected_manifest.source_sha == _PREVIOUS_SOURCE
        expected = {
            "linux": ("x86_64-unknown-linux-musl", "manylinux_2_17_x86_64", "x86_64-linux"),
            "darwin": ("aarch64-apple-darwin", "macosx_11_0_arm64", "aarch64-macos"),
            "win32": ("x86_64-pc-windows-msvc", "win_amd64", "x86_64-windows"),
        }
        assert (selected_manifest.target, selected_manifest.platform_tag, status.capabilities.target) == expected[
            sys.platform
        ]
        assert native_guard_store.CONSUMER_HISTORY_FEATURE not in features
    return status.identity.sha256


def test_installed_consumer_history(native_hook_force: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bundled, manifest = _verify_candidate_wheel()
    kind = os.environ["HOL_GUARD_HISTORY_RUNTIME_KIND"]
    assert kind in {"current", "previous"}
    selected = Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve(strict=True)
    assert selected == native_hook_force
    selected_sha = _verify_selected(kind, selected, bundled, manifest)
    original = native_guard_store._resident_request
    observed = []

    def observe(**kwargs):
        # Every real store request must stay on the exact chosen binary, not
        # just the status before or after the candidate exercise.
        status = kwargs["status"]
        assert status.identity is not None and status.identity.path.resolve(strict=True) == selected
        assert status.identity.sha256 == selected_sha
        assert status.available and status.compatible
        observed.append(kwargs["request"]["method"])
        return original(**kwargs)

    monkeypatch.setattr(native_guard_store, "_resident_request", observe)
    monkeypatch.setenv("HOL_GUARD_CONSUMER_HISTORY_EXPECT_PRIOR", "1" if kind == "previous" else "0")
    exercise_real_store_history(tmp_path, monkeypatch)
    assert observed
    assert ("consumer_artifact_history" in observed) == (kind == "current")
    assert _verify_selected(kind, selected, bundled, manifest) == selected_sha
