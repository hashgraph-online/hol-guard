"""Real installed current/prior publisher and resident hook-fact wire proof."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard import native_policy_snapshot_business_bridge as business
from codex_plugin_scanner.guard import native_policy_snapshot_direct_lane_hook_state as hook_state
from codex_plugin_scanner.guard.native_hook_availability import native_worker_event_route
from codex_plugin_scanner.guard.native_policy_snapshot_direct_lane import (
    DIRECT_LANE_OBSERVATIONS_FEATURE,
    direct_lane_binding,
    direct_lane_observations,
)
from codex_plugin_scanner.guard.native_policy_snapshot_publisher_transport import _publish_snapshot_v3
from codex_plugin_scanner.guard.native_resident_client import close_native_residents, native_resident_client_request
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from codex_plugin_scanner.guard.store import GuardStore

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires isolated candidate wheel"
    ),
    pytest.mark.usefixtures("native_hook_force"),
    pytest.mark.native_route_unpinned,
]

_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"
_CONFIG = {
    "mode": "prompt",
    "protection_posture": "protected",
    "security_level": "balanced",
    "default_action": "warn",
    "unknown_publisher_action": "review",
    "changed_hash_action": "require-reapproval",
    "new_network_domain_action": "warn",
    "subprocess_action": "warn",
    "risk_actions": {"prompt_injection": "block"},
    "harness_risk_actions": {},
    "harness_actions": {},
    "publisher_actions": {},
    "artifact_actions": {},
    "sandbox_analysis": "off",
    "receipt_redaction_level": "full",
}


def test_installed_hook_observations_match_real_current_and_previous_push(tmp_path, monkeypatch):
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    wheel = Path(os.environ["HOL_GUARD_MCP_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        for filename in (
            "guard/native_hook_availability.py",
            "guard/contracts/hook-offline-availability.v1.json",
            "guard/native_policy_snapshot_direct_lane.py",
            "guard/native_policy_snapshot_direct_lane_hook_state.py",
            "guard/native_policy_snapshot_publication.py",
            "guard/native_policy_snapshot_publisher_transport.py",
        ):
            assert (package / filename).read_bytes() == archive.read(f"codex_plugin_scanner/{filename}")
        manifest = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))

    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    pinned = Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve(strict=True)
    assert status.identity.path == pinned
    current = os.environ["HOL_GUARD_MCP_RUNTIME_KIND"] == "current"
    features = set(status.capabilities.features)
    if current:
        assert status.identity.sha256 == manifest["runtime_sha256"]
        assert status.capabilities.build_sha == manifest["source_sha"]
        assert hook_state.DIRECT_LANE_HOOK_OBSERVATIONS_FEATURE in features
    else:
        assert os.environ["HOL_GUARD_MCP_RUNTIME_KIND"] == "previous"
        assert status.capabilities.build_sha == _PREVIOUS_SOURCE
        prior, _ = _manifest_for_bundled_identity(status.identity, expected_package_version="3.62.0")
        assert prior is not None and prior.source_sha == _PREVIOUS_SOURCE
        assert hook_state.DIRECT_LANE_HOOK_OBSERVATIONS_FEATURE not in features

    # The prior runtime understands availability but returns only event facts.
    # Recover the route from the installed helper without changing the resident.
    route_home = tmp_path / "route-guard"
    GuardStore(route_home, prime_policy_integrity=False, allow_system_keyring=False)
    try:
        assert native_worker_event_route(
            {"hook_event_name": "PreToolUse", "tool_name": "bash"},
            harness="omp",
            event_name=None,
            guard_home=route_home,
            deadline=time.monotonic() + 15,
        ) == ("PreToolUse", "hook_review", None)
        assert native_runtime_status().identity == status.identity
    finally:
        close_native_residents()

    selected_runtime = business._selected_runtime
    helper_calls = []

    def traced_selection(**kwargs):
        answer = selected_runtime(**kwargs)
        assert answer.identity is not None and answer.identity.path == pinned
        helper_calls.append(answer.identity.path)
        return answer

    monkeypatch.setattr(business, "_selected_runtime", traced_selection)
    workspace = tmp_path.resolve()
    synthetic_master = bytes(range(32))
    for valid in (True, False):
        home = tmp_path / ("valid-guard" if valid else "invalid-guard")
        # Initialize the real owner's private state directory without asking
        # any OS credential backend to mint a key. Publication uses only the
        # synthetic test master and the selected native verifier provisioner.
        GuardStore(home, prime_policy_integrity=False, allow_system_keyring=False)
        fields = {
            "home_dir": str(workspace) if valid else "relative",
            "harness_postures": {"codex": "watch" if valid else "unsupported"},
            "local_cli_block_rules": True,
            "evidence_drain": False,
            "contained_sink_command": [str(workspace / "synthetic-entry") if valid else "relative"],
            "integrity_key": (synthetic_master, "synthetic-id" if valid else "bad\x00id"),
        }
        observations = direct_lane_observations(inputs=(), workspaces=(workspace,))
        assert observations is not None
        old_base = direct_lane_binding(observations)
        assert old_base is not None
        expected = hook_state.with_direct_hook_state(old_base, **fields)
        base = observations if DIRECT_LANE_OBSERVATIONS_FEATURE in features else old_base
        observed = (
            hook_state.with_direct_hook_observations(base, **fields)
            if current
            else hook_state.with_direct_hook_state(base, **fields)
        )
        pushes = []

        def client(*, _pushes=pushes, **kwargs):
            assert Path(kwargs["executable"]).resolve() == pinned
            push = json.loads(kwargs["payload"])["request"]
            _pushes.append(push.get("direct_lane"))
            return native_resident_client_request(**kwargs)

        try:
            snapshot, generation = _publish_snapshot_v3(
                publisher=SimpleNamespace(guard_home=home, _wall_clock=time.time),
                identity=status.identity,
                capabilities=status.capabilities,
                config=_CONFIG,
                command_extensions=None,
                master_key=synthetic_master,
                client=client,
                renew_after_generation=None,
                direct_lane=observed,
            )
            assert snapshot["generation"] > 0 and generation > 0
            assert pushes and all(binding == expected for binding in pushes)
            # No active evidence drain or hook is advertised by this test.
            assert all(binding["evidence_drain"] is False for binding in pushes)
        finally:
            close_native_residents(home)
    assert helper_calls and all(path == pinned for path in helper_calls)
