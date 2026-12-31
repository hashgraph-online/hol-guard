"""Installed-wheel proof of retired Python contained-runner clients.

The selected runtime exposes the contained operations on Unix only. Missing
shim identity returns no execution result on both installed runtimes; the
Windows capability boundary refuses before dispatch. The Rust run_runner
closure-spy test independently proves that an absent shim prevents flow entry.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard import native_execution
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.native_route_unpinned,
    pytest.mark.usefixtures("native_hook_force"),
]
_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"


def _selected_runtime():
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    wheel = Path(os.environ["HOL_GUARD_MCP_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        assert "codex_plugin_scanner/guard/contained_runner_result.py" not in archive.namelist()
        assert not any(name.startswith("tests/contained_runner_native_client") for name in archive.namelist())
        assert (package / "guard/native_execution.py").read_bytes() == archive.read(
            "codex_plugin_scanner/guard/native_execution.py"
        )
        bundled = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    assert importlib.util.find_spec("codex_plugin_scanner.guard.contained_runner_result") is None
    for name in (
        "ContainedVerdictUnavailableError",
        "_contained_request",
        "_contained_runner_request",
        "_contained_runner_result",
        "contained_runner_execute_native",
        "contained_node_execute_native",
        "contained_typescript_execute_native",
        "contained_package_script_execute_native",
    ):
        assert not hasattr(native_execution, name), name
    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    assert ("contained-execution-v1" in status.capabilities.features) == (os.name == "posix")
    assert status.identity.path.resolve() == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve()
    kind = os.environ["HOL_GUARD_MCP_RUNTIME_KIND"]
    if kind == "current":
        assert status.manifest and status.identity.sha256 == status.manifest.runtime_sha256 == bundled["runtime_sha256"]
        assert status.capabilities.build_sha == status.manifest.source_sha == bundled["source_sha"]
    else:
        assert kind == "previous" and status.capabilities.build_sha == _PREVIOUS_SOURCE
        manifest, _ = _manifest_for_bundled_identity(status.identity, expected_package_version="3.62.0")
        assert manifest and manifest.source_sha == _PREVIOUS_SOURCE
        assert manifest.runtime_sha256 == status.identity.sha256
    return status.identity.path.resolve(), status.identity.sha256, status.capabilities.build_sha


def test_installed_runner_operations_refuse_without_shim_identity(
    _native_context_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    selected = _selected_runtime()
    if os.name != "posix":
        # The selected runtime genuinely lacks the Unix feature. No request
        # may reach its resident transport even when the envelope is valid.
        monkeypatch.setattr(
            native_execution,
            "native_resident_client_request",
            lambda **_: pytest.fail("unavailable contained operation was dispatched"),
        )
    workspace = tmp_path / "unlaunched-runner-workspace"
    workspace.mkdir()
    for name, request_version, result_version, manager, argv in (
        ("node", "v2", "v2", "npx", ["--no-install", "vitest", "run"]),
        ("typescript", "v2", "v1", "npx", ["--no-install", "tsc", "--noEmit"]),
        ("package_script", "v1", "v1", "bun", ["run", "test"]),
    ):
        stem = name.replace("_", "-")
        request = {
            "schema": f"guard-contained-{stem}-execute-request.{request_version}",
            "workspace": str(workspace),
            "manager": manager,
            "argv": argv,
            "guard_home": str(_native_context_home),
        }
        expected: dict[str, object] = {
            "schema": f"guard-contained-{stem}-execute-result.{result_version}",
            "result": None,
        }
        if name == "node":
            expected["refusal"] = None
        # Wire parity for absence; the Rust closure-spy test proves that
        # this return comes before runner flow entry.
        actual = native_execution._resident_request(
            operation=f"contained_{name}_execute",
            request=request,
            guard_home=_native_context_home,
            timeout_seconds=10.0,
            required_feature="contained-execution-v1",
        )
        if os.name == "posix":
            assert actual == expected, name
        else:
            assert actual is None, name
    assert not list(workspace.iterdir())
    assert _selected_runtime() == selected
