from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_policy_snapshot_direct_lane as direct_lane
from codex_plugin_scanner.guard.native_policy_snapshot_contract import _policy_snapshot_push_bytes_v3
from codex_plugin_scanner.guard.native_policy_snapshot_direct_lane import (
    direct_lane_observations,
    with_direct_hook_state,
)

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the direct lane is Unix-only")


def direct_lane_binding(*, inputs, workspaces):
    observations = direct_lane_observations(inputs=inputs, workspaces=workspaces)
    return direct_lane.direct_lane_binding(observations)


def test_binding_excludes_hint_only_files_and_keeps_stat_identity(tmp_path: Path, native_hook_force: Path) -> None:
    config = str(tmp_path / "config.toml")
    binding = direct_lane_binding(
        inputs=(
            (config, (1, 2, 3, 4)),
            (str(tmp_path / "guard.db"), (5, 6, 7, 8)),
            (str(tmp_path / "guard.db-wal"), None),
            (str(tmp_path / "native-runtime" / "command-control-authority.v1.json"), (9, 9, 9, 9)),
            (str(tmp_path / "absent.toml"), None),
        ),
        workspaces=(tmp_path / "repo-b", tmp_path / "repo-a", Path("relative")),
    )

    assert binding == {
        "workspaces": [str(tmp_path / "repo-a"), str(tmp_path / "repo-b")],
        "inputs": [
            {"path": config, "stat": {"mtime_ns": 1, "size": 2, "ino": 3, "ctime_ns": 4}},
            {"path": str(tmp_path / "absent.toml"), "stat": None},
        ],
    }


@pytest.mark.parametrize(
    "inputs",
    [
        (("relative.toml", None),),
        (("/a\0b", None),),
        (("/a", None), ("/a", None)),
        (("/a", (-1, -1, 0, 0)),),
        (("/a", (0, 0, 1 << 64, 0)),),
    ],
)
def test_binding_closes_the_lane_for_inputs_the_resident_cannot_recheck(inputs, native_hook_force: Path) -> None:
    assert direct_lane_binding(inputs=inputs, workspaces=()) is None


def test_binding_closes_the_lane_over_resident_limits(native_hook_force: Path) -> None:
    inputs = tuple((f"/inputs/{index}", None) for index in range(257))
    assert direct_lane_binding(inputs=inputs, workspaces=()) is None
    workspaces = tuple(Path(f"/work/{index}") for index in range(513))
    assert direct_lane_binding(inputs=(), workspaces=workspaces) is None


def test_binding_defers_when_the_packaged_helper_is_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard.mdm import runtime_request

    monkeypatch.setattr(runtime_request, "runtime_answer", lambda *args, **kwargs: None)
    assert direct_lane_binding(inputs=(("/config.toml", None),), workspaces=(Path("/repo"),)) is None


def test_binding_does_not_send_keys_or_consumer_ownership_to_the_helper(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard.mdm import runtime_request

    def normalize(feature, command, request, **kwargs):
        observed = request["observations"]
        assert set(observed) == {"home_dir", "harness_postures", "integrity_key_b64", "integrity_key_id"}
        assert observed["integrity_key_b64"] == "AAAAAAAA"
        return {"schema": request["schema"], "fields": list(observed)}

    monkeypatch.setattr(runtime_request, "runtime_answer", normalize)
    bound = with_direct_hook_state(
        {"inputs": [], "workspaces": []},
        home_dir="/guard",
        harness_postures={},
        local_cli_block_rules=False,
        evidence_drain=True,
        integrity_key=(b"sample", "test"),
    )
    assert bound is not None and bound["integrity_key_id"] == "test" and bound["evidence_drain"] is True


def test_push_envelope_carries_the_binding_and_drops_it_when_too_large() -> None:
    snapshot = {"generation": 1}
    binding = {"workspaces": ["/work/repo"], "inputs": []}

    request = json.loads(_policy_snapshot_push_bytes_v3(snapshot, direct_lane=binding))["request"]
    assert request["direct_lane"] == binding
    assert "direct_lane" not in json.loads(_policy_snapshot_push_bytes_v3(snapshot))["request"]

    oversized = {"workspaces": [f"/work/{'x' * 4000}/{index}" for index in range(512)], "inputs": []}
    request = json.loads(_policy_snapshot_push_bytes_v3(snapshot, direct_lane=oversized))["request"]
    assert "direct_lane" not in request
