"""Versioned hook fact projection before native snapshot publication."""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_policy_publisher_transitions as transitions
from codex_plugin_scanner.guard import native_policy_snapshot_direct_lane as direct_lane
from codex_plugin_scanner.guard import native_policy_snapshot_publisher_transport as transport
from codex_plugin_scanner.guard.native_policy_snapshot_constants import POLICY_SNAPSHOT_MAX_BYTES
from codex_plugin_scanner.guard.native_policy_snapshot_direct_lane import DIRECT_LANE_OBSERVATIONS_FEATURE

pytestmark = pytest.mark.usefixtures("native_hook_force")

_BASE = {"workspaces": [str(Path.cwd())], "inputs": []}
_STATE = {
    "home_dir": str(Path.cwd()),
    "harness_postures": {"codex": "watch"},
    "local_cli_block_rules": True,
    "evidence_drain": True,
    "contained_sink_command": [str(Path.cwd() / "entry"), "-I"],
    "integrity_key": (bytes(range(32)), "synthetic-key-id"),
    "connector_setup_notice": True,
    "resident_activity": True,
}


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"home_dir": "relative"},
        {"home_dir": "x" * 4097},
        {"home_dir": "\ud800"},
        {"harness_postures": {"codex": "invalid"}},
        {"harness_postures": {"x" * 65: "protected"}},
        {"harness_postures": {f"h{i}": "watch" for i in range(33)}},
        {"contained_sink_command": ["relative", "x" * 16_384]},
        {"contained_sink_command": ["x" * 20_000]},
        {"contained_sink_command": [str(Path.cwd()), "bad\x00"]},
        {"integrity_key": (bytes(1537), "synthetic-id")},
        {"integrity_key": (bytes(32), "invalid\x00")},
        {"integrity_key": (bytes(32), "\ud800")},
    ],
)
def test_bounded_observations_keep_the_exact_previous_wire_projection(changes):
    state = {**_STATE, **changes}
    raw = direct_lane.with_direct_hook_state(_BASE, features=transitions.OBSERVATIONS["requires"], **state)
    assert raw is not None
    assert transitions.project_optional_fields(raw) == direct_lane.with_direct_hook_state(_BASE, **state)
    assert raw["evidence_drain"] is True and raw["local_cli_block_rules"] is True


def test_raw_optional_facts_cannot_displace_required_flags_on_legacy_helper():
    raw = direct_lane.with_direct_hook_state(_BASE, features=transitions.OBSERVATIONS["requires"], **_STATE)
    assert raw is not None
    raw["evidence_drain"] = "invalid"
    raw["local_cli_block_rules"] = None
    raw["evidence_consumer"] = "a" * 32
    legacy = transitions.project_optional_fields(raw)
    assert legacy["evidence_drain"] == "invalid" and legacy["local_cli_block_rules"] is None
    assert legacy["evidence_consumer"] == "a" * 32


def test_overlarge_raw_settings_select_previous_projection_before_launch():
    paths = [str(Path.cwd() / ("x" * 3850) / str(i)) for i in range(63)]
    state = {**_STATE, "contained_sink_command": ["relative", *["x" * 16_384] * 7]}
    raw = direct_lane.with_direct_hook_state(
        {"workspaces": paths, "inputs": []}, features=transitions.OBSERVATIONS["requires"], **state
    )
    expected = direct_lane.with_direct_hook_state({"workspaces": paths, "inputs": []}, **state)
    settings = {"normalize_direct_lane": True, "normalize_direct_hook_state": False, "direct_lane": raw}
    assert len(transport._canonical_json_bytes_v3(settings)) > POLICY_SNAPSHOT_MAX_BYTES
    head = transport._publish_head(settings, {"request": "synthetic"})
    wire = json.loads(head.splitlines()[0])
    assert "normalize_direct_hook_state" not in wire
    assert wire["normalize_direct_lane"] is True and wire["direct_lane"] == expected


@pytest.mark.parametrize(("current_resident", "base_observations"), [(True, True), (False, True), (False, False)])
def test_selected_helper_negotiates_optional_fact_projection_before_push(
    tmp_path, monkeypatch, current_resident, base_observations
):
    features = {DIRECT_LANE_OBSERVATIONS_FEATURE} if base_observations else set()
    modern = transitions.OBSERVATIONS["feature"]
    state = {**_STATE, "home_dir": "relative", "integrity_key": (bytes(32), "invalid\x00")}
    expected = direct_lane.with_direct_hook_state(_BASE, **state)
    if current_resident:
        capabilities = SimpleNamespace(rule_digest="a" * 64, features=features | {modern})
        binding = direct_lane.with_direct_hook_state(_BASE, features=transitions.OBSERVATIONS["requires"], **state)
    else:
        capabilities = SimpleNamespace(rule_digest="a" * 64, features=features)
        binding = expected

    monkeypatch.setattr(transport, "native_policy_snapshot_publish_request_v3", lambda **_kwargs: {})

    def before_launch(make_head, _relay, **_kwargs):
        head, _ = make_head(frozenset(features | {modern}))
        wire = json.loads(head.splitlines()[0])
        if current_resident:
            assert wire["normalize_direct_hook_state"] is (os.name == "nt" and os.path.isabs("\\"))
            assert wire["direct_lane"] == binding
        else:
            assert "normalize_direct_hook_state" not in wire
            assert wire["direct_lane"] == expected
        head, _ = make_head(frozenset(features))
        wire = json.loads(head.splitlines()[0])
        assert "normalize_direct_hook_state" not in wire and wire["direct_lane"] == expected
        return {}, 3

    monkeypatch.setattr(transport, "_run_publish", before_launch)
    assert transport._publish_snapshot_v3(
        publisher=SimpleNamespace(guard_home=tmp_path, _wall_clock=lambda: 1.0),
        identity=SimpleNamespace(sha256="b" * 64, path=tmp_path / "runtime"),
        capabilities=capabilities,
        config={},
        command_extensions=None,
        master_key=b"",
        client=lambda **_kwargs: None,
        renew_after_generation=None,
        direct_lane=binding,
    ) == ({}, 3)
