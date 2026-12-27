"""Installed, identity-pinned policy trust page and compatibility proofs."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from contextlib import suppress
from pathlib import Path
from typing import BinaryIO
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard import native_guard_store
from codex_plugin_scanner.guard import store_policy_trust_bundle_pages as pages
from codex_plugin_scanner.guard.native_resident_client import close_native_residents
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from tests import test_guard_store_policy_trust_rows as real_store

pytestmark = pytest.mark.skipif(
    os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires isolated candidate wheel"
)
_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"


def _binary_sha256(binary: BinaryIO) -> str:
    """Hash a wheel entry or installed executable without a Python 3.11 dependency."""
    digest = hashlib.sha256()
    for chunk in iter(lambda: binary.read(1024 * 1024), b""):
        digest.update(chunk)
    return digest.hexdigest()


def _selected_identity(kind: str, selected: Path) -> tuple[Path, str, str]:
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    wheel = Path(os.environ["HOL_GUARD_MCP_INSTALLED_WHEEL"]).resolve(strict=True)
    runtime_name = "hol-guard-runtime.exe" if sys.platform == "win32" else "hol-guard-runtime"
    bundled = package / "_native" / runtime_name
    with ZipFile(wheel) as archive:
        for relative in (
            "guard/store_policy_trust_bundle_pages.py",
            "guard/store_policy_trust_rows.py",
            "guard/native_guard_store.py",
            "_native/runtime-manifest.json",
        ):
            assert (package / relative).read_bytes() == archive.read(f"codex_plugin_scanner/{relative}")
        manifest = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
        with archive.open(f"codex_plugin_scanner/_native/{runtime_name}") as binary:
            archived_sha = _binary_sha256(binary)
        with bundled.open("rb") as binary:
            installed_sha = _binary_sha256(binary)
        assert archived_sha == installed_sha == manifest["runtime_sha256"]

    status = native_runtime_status()
    assert status.mode == "force" and status.available and status.compatible
    assert status.identity is not None and status.capabilities is not None
    identity, capabilities = status.identity, status.capabilities
    assert identity.path.resolve(strict=True) == selected
    with selected.open("rb") as binary:
        assert _binary_sha256(binary) == identity.sha256
    expected_version = str(manifest["package_version"]) if kind == "current" else "3.62.0"
    selected_manifest, error = _manifest_for_bundled_identity(identity, expected_package_version=expected_version)
    assert error is None and selected_manifest is not None
    assert identity.sha256 == selected_manifest.runtime_sha256
    assert capabilities.build_sha == selected_manifest.source_sha
    assert capabilities.runtime_version == selected_manifest.package_version
    assert capabilities.protocol_version == selected_manifest.protocol_version
    assert capabilities.rule_digest == selected_manifest.rule_digest
    assert native_guard_store.GUARD_STORE_FEATURE in capabilities.features
    if kind == "current":
        assert selected == bundled.resolve(strict=True)
        assert identity.sha256 == manifest["runtime_sha256"]
        assert capabilities.build_sha == manifest["source_sha"]
        assert pages.BUNDLE_PAGES_FEATURE in capabilities.features
        assert "resident-protocol-v2" in capabilities.features
    else:
        assert kind == "previous" and selected != bundled.resolve(strict=True)
        assert capabilities.build_sha == _PREVIOUS_SOURCE
        assert selected_manifest.source_sha == _PREVIOUS_SOURCE
        expected = {
            "linux": ("x86_64-unknown-linux-musl", "manylinux_2_17_x86_64", "x86_64-linux"),
            "darwin": ("aarch64-apple-darwin", "macosx_11_0_arm64", "aarch64-macos"),
            "win32": ("x86_64-pc-windows-msvc", "win_amd64", "x86_64-windows"),
        }
        assert (selected_manifest.target, selected_manifest.platform_tag, capabilities.target) == expected[sys.platform]
        assert pages.BUNDLE_PAGES_FEATURE not in capabilities.features
    return identity.path.resolve(strict=True), identity.sha256, capabilities.build_sha


@pytest.mark.parametrize("case", ["replacement", "maximum", "last_good", "malformed"])
def test_installed_policy_trust_bundle_pages(
    native_hook_force: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    kind = os.environ["HOL_GUARD_MCP_RUNTIME_KIND"]
    assert kind in {"current", "previous"}
    selected = Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve(strict=True)
    assert selected == native_hook_force
    original_identity = _selected_identity(kind, selected)
    assert pages.bundle_pages_available() is (kind == "current")
    original = native_guard_store._resident_request
    observed: list[str] = []

    def observe(**kwargs):
        status = kwargs["status"]
        identity, caps = status.identity, status.capabilities
        assert identity and caps and (identity.path.resolve(), identity.sha256, caps.build_sha) == original_identity
        assert status.available and status.compatible and status.mode == "force"
        assert kwargs["operation"] == "guard_store"
        assert kwargs["guard_home"].resolve() == tmp_path.resolve()
        method = kwargs["request"]["method"]
        if method != "policy_bundle_trust_rows" or kwargs["request"]["args"].get("keys_only") is not True:
            observed.append(method)
        return original(**kwargs)

    monkeypatch.setattr(native_guard_store, "_resident_request", observe)
    try:
        if case == "replacement":
            real_store.test_actual_deferred_bundle_page_read_retries_same_length_replacement(tmp_path, monkeypatch)
        elif case == "maximum":
            real_store.test_actual_maximum_compact_astral_bundle_remains_readable(tmp_path, monkeypatch)
        elif case == "last_good":
            real_store.test_a_last_good_bundle_larger_than_one_reply_is_read_from_its_own_row(tmp_path)
        else:
            assert case == "malformed"
            real_store.test_an_unreadable_bundle_too_large_for_one_reply_reads_as_absent(tmp_path)
        assert ("policy_bundle_trust_rows_paged" in observed) is (kind == "current")
        assert ("policy_bundle_trust_rows" in observed) is (kind == "previous")
        assert ("policy_bundle_trust_page" in observed) is (kind == "current")
        assert _selected_identity(kind, selected) == original_identity
    except BaseException:
        # Best-effort cleanup must not replace the original proof failure.
        with suppress(Exception):
            close_native_residents(tmp_path)
        raise
    else:
        assert close_native_residents(tmp_path), "policy trust proof left a native resident running"
