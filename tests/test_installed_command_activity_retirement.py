"""The candidate wheel uses Rust command-activity validation on current and prior runtimes."""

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
from codex_plugin_scanner.guard.runtime import (
    command_activity_api_contract,
    command_activity_contract,
    extension_evidence,
)
from tests import test_guard_command_activity_api_access as access
from tests import test_guard_command_activity_privacy_access as privacy

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.native_route_unpinned,
    pytest.mark.usefixtures("native_hook_force"),
]


def selected_runtime() -> tuple[Path, str]:
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    wheel = Path(os.environ["HOL_GUARD_LIFECYCLE_SCENARIO_INSTALLED_WHEEL"])
    with ZipFile(wheel) as archive:
        for module in (command_activity_contract, command_activity_api_contract, extension_evidence):
            path = Path(module.__file__).resolve()
            assert path.is_relative_to(package)
            name = "codex_plugin_scanner/" + path.relative_to(package).as_posix()
            assert path.read_bytes() == archive.read(name)
        bundled = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
        assert not any(name.endswith("/command_activity_oracle.py") for name in archive.namelist())
        assert not any(name.endswith("/command_activity_api_oracle.py") for name in archive.namelist())
        assert not any(name.endswith("/command_activity_extension_evidence_oracle.py") for name in archive.namelist())
    assert not hasattr(command_activity_contract, "CommandActivityEvidence")
    assert not hasattr(extension_evidence, "ExtensionRuleIdentity")
    assert not hasattr(command_activity_api_contract, "CommandActivityListQuery")
    assert not hasattr(command_activity_api_contract, "CommandActivityAnalyticsQuery")

    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    identity, caps = status.identity, status.capabilities
    assert "guard-store-v1" in caps.features
    expected = Path(os.environ["HOL_GUARD_LIFECYCLE_SCENARIO_EXPECTED_BINARY"]).resolve()
    assert identity.path.resolve() == expected == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve()
    digest = hashlib.sha256()
    with expected.open("rb") as binary:
        for chunk in iter(lambda: binary.read(1024 * 1024), b""):
            digest.update(chunk)
    assert digest.hexdigest() == identity.sha256
    if os.environ["HOL_GUARD_LIFECYCLE_SCENARIO_RUNTIME_KIND"] == "current":
        assert caps.build_sha == bundled["source_sha"]
        assert identity.sha256 == bundled["runtime_sha256"]
    else:
        assert os.environ["HOL_GUARD_LIFECYCLE_SCENARIO_RUNTIME_KIND"] == "previous"
        manifest, _ = _manifest_for_bundled_identity(identity, expected_package_version="3.62.0")
        assert manifest and manifest.source_sha == "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"
        assert caps.build_sha == manifest.source_sha and identity.sha256 == manifest.runtime_sha256
        assert identity.sha256 != bundled["runtime_sha256"]
    return expected, identity.sha256


@pytest.mark.parametrize(
    "exercise",
    [
        access.test_activity_routes_require_auth_and_exact_hosted_origin,
        access.test_dashboard_session_scope_is_an_exact_path_allowlist,
        access.test_signed_cursor_rejects_tampering_and_filter_rebinding,
        access.test_query_and_feedback_payloads_fail_closed,
        access.test_analytics_and_extensions_are_paginated_bounded_contracts,
        privacy.test_diagnostics_export_requires_dashboard_auth_and_hosted_allowlist,
    ],
)
def test_installed_command_activity_native_routes(tmp_path: Path, exercise) -> None:
    before = selected_runtime()
    # These are existing real loopback native daemon route regressions. Their
    # synthetic seeds are CI-only DTOs; the HTTP route and native store are
    # unpatched and no retired Python implementation can handle a request.
    exercise(tmp_path)
    assert selected_runtime() == before
