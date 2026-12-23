"""Installed current/prior native handler decisions from independent recorded vectors."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard import native_daemon_handler as handler
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from tests import test_native_daemon_handler as handler_vectors
from tests import test_native_daemon_headless as headless_vectors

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
    assert Path(handler.__file__).resolve().is_relative_to(package)
    wheel = Path(os.environ["HOL_GUARD_HANDLER_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        assert (package / "guard/native_daemon_handler.py").read_bytes() == archive.read(
            "codex_plugin_scanner/guard/native_daemon_handler.py"
        )
        bundled = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    handler_vectors.test_retired_scenarios_are_not_shipped()

    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    identity, caps = status.identity, status.capabilities
    expected = Path(os.environ["HOL_GUARD_HANDLER_EXPECTED_BINARY"]).resolve()
    assert identity.path.resolve() == expected == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve()
    digest = hashlib.sha256()
    with expected.open("rb") as binary:
        for chunk in iter(lambda: binary.read(1024 * 1024), b""):
            digest.update(chunk)
    assert digest.hexdigest() == identity.sha256
    assert "daemon-handler-v1" in caps.features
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


def _representatives(vectors):
    """One case per distinct result class, plus every cursor/detection input."""
    selected = {}
    for vector in vectors:
        expected = vector["expected"]
        kind = vector["query"]["kind"]
        fields = expected["fields"]
        error = expected["body"].get("error")
        key = (
            kind,
            expected["outcome"],
            expected["status"],
            error.get("code") if isinstance(error, dict) else error,
            fields.get("app_status"),
            fields.get("proof_status"),
            fields.get("outcome"),
            fields.get("retryable"),
            vector["name"] if kind in ("events_cursor", "detection_statuses") else None,
        )
        selected.setdefault(key, vector)
    return list(selected.values())


def test_installed_handler_contracts_use_selected_native_runtime(_native_context_home: Path) -> None:
    kind = os.environ["HOL_GUARD_HANDLER_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    handlers = _representatives(handler_vectors._VECTORS)
    headless = _representatives(headless_vectors._VECTORS)
    assert len(handlers) == 54
    assert len(headless) == 35
    assert {vector["query"]["kind"] for vector in handlers} == {
        "policy_upsert",
        "policy_clear",
        "requests_clear",
        "bulk_allow",
        "requests_list",
        "harness_action",
        "events_cursor",
    }
    assert {vector["query"]["kind"] for vector in headless} == {
        "headless_error",
        "headless_cursor_surface",
        "headless_state",
        "detection_statuses",
        "supply_chain_sync_error",
    }
    for vector in handlers:
        expected = vector["expected"]
        decision = handler_vectors._ask(vector, _native_context_home)
        assert (decision.outcome, decision.status) == (expected["outcome"], expected["status"]), vector["name"]
        if decision.rejected:
            assert decision.body == expected["body"], vector["name"]
        else:
            assert decision.fields == expected["fields"], vector["name"]
    for vector in headless:
        expected = vector["expected"]
        answer = headless_vectors._call(vector, _native_context_home)
        if expected["outcome"] == "reject":
            assert answer == (expected["status"], expected["body"]), vector["name"]
        elif vector["query"]["kind"] == "detection_statuses":
            assert answer == expected["fields"]["app_statuses"], vector["name"]
        else:
            assert answer == expected["fields"], vector["name"]
    assert _selected_identity(kind) == selected
