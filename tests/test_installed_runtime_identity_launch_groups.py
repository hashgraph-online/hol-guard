"""Real installed candidate wheel with explicitly selected current or prior runtime."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard import codex_hook_launch_runtime, native_runtime
from codex_plugin_scanner.guard.runtime_identity_candidates import _map_launches, _Server
from codex_plugin_scanner.guard.runtime_identity_probe import probe_runtime_launches

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires isolated candidate wheel"
    ),
    pytest.mark.usefixtures("native_hook_force"),
    pytest.mark.native_route_unpinned,
    pytest.mark.native_launcher_unpinned,
]

_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"
_FEATURE = "runtime-identity-launch-groups-v1"


def test_installed_launch_projection_preserves_current_and_pinned_prior(tmp_path, monkeypatch):
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    wheel = Path(os.environ["HOL_GUARD_MCP_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        for name in (
            "runtime_identity_assessment.py",
            "runtime_identity_candidates.py",
            "runtime_identity_probe.py",
            "runtime_identity_launch_groups.py",
        ):
            assert (package / "guard" / name).read_bytes() == archive.read(f"codex_plugin_scanner/guard/{name}")
        manifest = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    selected = native_runtime.native_runtime_status()
    assert selected.available and selected.compatible and selected.identity and selected.capabilities
    assert selected.identity.path == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve(strict=True)
    kind = os.environ["HOL_GUARD_MCP_RUNTIME_KIND"]
    if kind == "current":
        assert selected.identity.sha256 == manifest["runtime_sha256"]
        assert selected.capabilities.build_sha == manifest["source_sha"]
        assert _FEATURE in selected.capabilities.features
    else:
        assert kind == "previous" and selected.capabilities.build_sha == _PREVIOUS_SOURCE
        prior, _ = native_runtime._manifest_for_bundled_identity(selected.identity, expected_package_version="3.62.0")
        assert prior is not None and prior.source_sha == _PREVIOUS_SOURCE
        assert _FEATURE not in selected.capabilities.features
    # A synthetic regular file is described, never executed. No actual server configuration or secrets.
    dummy = tmp_path / ("node.exe" if os.name == "nt" else "node")
    dummy.write_bytes(b"synthetic observation-only fixture")
    missing = tmp_path / "missing"
    commands = [str(dummy), str(missing), str(dummy)]
    specs = [{"command": command, "launch_dir": str(tmp_path)} for command in commands]
    servers = [_Server("synthetic", f"local-{index}", command) for index, command in enumerate(commands)]

    # Ensure the installed test did not inherit the ordinary built-runtime test double.
    assert codex_hook_launch_runtime.native_launcher_path.__module__ == codex_hook_launch_runtime.__name__
    real_status = native_runtime.native_runtime_status
    real_launch = codex_hook_launch_runtime.run_isolated_hook_process
    status_calls = []
    launch_calls = []

    def status():
        result = real_status()
        status_calls.append(result)
        return result

    def launch(argv, **kwargs):
        launch_calls.append((argv, kwargs))
        return real_launch(argv, **kwargs)

    with monkeypatch.context() as context:
        context.setattr(native_runtime, "native_runtime_status", status)
        context.setattr(codex_hook_launch_runtime, "run_isolated_hook_process", launch)
        probe = probe_runtime_launches(specs, environment={}, candidate_limit=1, compact_launches=True)

    [decision] = status_calls
    assert decision.identity == selected.identity
    [(argv, kwargs)] = launch_calls
    assert argv == (str(selected.identity.path), "runtime-identity-probe", "--stdin")
    expected = {"launches": specs, "environment": {}, "candidate_limit": 1}
    if kind == "current":
        expected["compact_launches"] = True
        assert probe.launch_projection is not None and probe.launch_projection.count == 3
        assert probe.launches == ()
    else:
        assert probe.launch_projection is None and len(probe.launches) == 3
    assert json.loads(kwargs["input_text"]) == expected
    assert kwargs["output_limit"] == 4 * 1024 * 1024
    assert kwargs["launcher"] == selected.identity.path
    result = _map_launches(servers, probe)
    assert len(result.candidates) == 1 and len(result.unresolved) == 1 and not result.truncated
    assert result.candidates[0].path == str(dummy)
    assert result.candidates[0].sources == (("synthetic", "local-0", "launch"), ("synthetic", "local-2", "launch"))
    assert result.unresolved[0].server == "local-1"
    assert result.unresolved[0].command == str(missing)
    assert result.unresolved[0].lookup == "configured_path"
    assert native_runtime.native_runtime_status().identity == selected.identity
