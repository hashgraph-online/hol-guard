"""Verify startup against the candidate wheel and explicitly selected stable peer."""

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
from tests.installed_fresh_sqlite_proof import assert_installed_fresh_sqlite

pytestmark = [
    pytest.mark.skipif(os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="installed wheel only"),
    pytest.mark.usefixtures("native_hook_force"),
]


def test_installed_fresh_sqlite(tmp_path: Path) -> None:
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    wheel = Path(os.environ["HOL_GUARD_MCP_INSTALLED_WHEEL"]).resolve(strict=True)
    runtime_name = "hol-guard-runtime.exe" if sys.platform == "win32" else "hol-guard-runtime"
    bundled = package / "_native" / runtime_name
    with ZipFile(wheel) as archive:
        for relative in (
            "guard/sqlite_fresh_initializer.py",
            "guard/store_connection_schema.py",
            "guard/store_workspace_assessment_schema.py",
            "guard/mdm/runtime_request.py",
            "_native/runtime-manifest.json",
        ):
            assert (package / relative).read_bytes() == archive.read(f"codex_plugin_scanner/{relative}")
        manifest = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
        with archive.open(f"codex_plugin_scanner/_native/{runtime_name}") as binary:
            assert hashlib.file_digest(binary, "sha256").hexdigest() == manifest["runtime_sha256"]
    with bundled.open("rb") as binary:
        assert hashlib.file_digest(binary, "sha256").hexdigest() == manifest["runtime_sha256"]
    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    selected = Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve(strict=True)
    assert status.identity.path.resolve(strict=True) == selected
    with selected.open("rb") as binary:
        assert hashlib.file_digest(binary, "sha256").hexdigest() == status.identity.sha256
    kind = os.environ["HOL_GUARD_MCP_RUNTIME_KIND"]
    feature = "native-sqlite-store-fresh-init-v1"
    if kind == "current":
        assert selected == bundled.resolve(strict=True)
        assert status.identity.sha256 == manifest["runtime_sha256"]
        assert status.capabilities.build_sha == manifest["source_sha"]
        assert (feature in status.capabilities.features) is (os.name == "posix")
    else:
        assert kind == "previous" and selected != bundled.resolve(strict=True)
        prior, error = _manifest_for_bundled_identity(status.identity, expected_package_version="3.62.0")
        assert error is None and prior is not None
        assert prior.source_sha == status.capabilities.build_sha == "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"
        assert prior.runtime_sha256 == status.identity.sha256
        assert feature not in status.capabilities.features
    assert_installed_fresh_sqlite(
        tmp_path / "fresh-schema-proof",
        bundled_digest=manifest["runtime_sha256"],
        selected_digest=status.identity.sha256,
    )
    assert native_runtime_status().identity == status.identity
