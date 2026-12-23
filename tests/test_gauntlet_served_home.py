"""A lane's daemon answers hooks from the home it serves, as an installed one does."""

from __future__ import annotations

from pathlib import Path

from ci.native_runtime.served_home import serve_home
from codex_plugin_scanner.guard import native_policy_snapshot_direct_lane as lane


class _Publisher(lane.NativePolicySnapshotDirectLaneAck):
    """The home comparison alone, without a store to publish from."""


def test_the_fast_path_is_bound_only_while_the_served_home_is_the_daemon_s(tmp_path: Path) -> None:
    publisher = _Publisher()
    publisher.bind_direct_lane_daemon_home(tmp_path)
    assert publisher._direct_lane_home_dir() == ""
    serve_home(tmp_path)
    try:
        assert publisher._direct_lane_home_dir() == str(tmp_path.resolve())
        publisher.bind_direct_lane_daemon_home(tmp_path / "other")
        assert publisher._direct_lane_home_dir() == ""
    finally:
        serve_home(None)
    assert lane.daemon_home_dir() == str(Path.home().resolve())
