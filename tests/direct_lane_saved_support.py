"""Exercise saved-state admission through the bundled Rust normalizer."""

from codex_plugin_scanner.guard.native_policy_snapshot_direct_lane import direct_lane_binding
from codex_plugin_scanner.guard.native_policy_snapshot_direct_lane_saved import saved_observations


def published_fields(store: object) -> dict[str, object]:
    lane = direct_lane_binding({"inputs": [], "workspaces": []}, saved=saved_observations(store))
    assert lane is not None
    return {key: value for key, value in lane.items() if key not in {"inputs", "workspaces"}}
