"""No publisher binds the Windows lane between another one's binding and its ACK."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

import codex_plugin_scanner.guard.native_policy_snapshot_publisher as publisher_module
from codex_plugin_scanner.guard import native_policy_snapshot_publication as publication
from codex_plugin_scanner.guard.native_policy_snapshot_constants import NativePolicySnapshotError
from codex_plugin_scanner.guard.native_policy_snapshot_direct_lane_windows import WindowsAckReclaim
from codex_plugin_scanner.guard.native_policy_snapshot_lane_turn import LaneTurn

from .test_native_policy_snapshot_commit_neighbours import _Publish

pytestmark = pytest.mark.usefixtures("simulated_native_posture_transport")

_HOLDER = """
import sys, time
from pathlib import Path
from codex_plugin_scanner.guard.native_policy_snapshot_lane_turn import LaneTurn
turn = LaneTurn(Path(sys.argv[1]))
print(turn.take(wait_seconds=0.0, give_up=lambda: False), flush=True)
time.sleep(120)
"""


def _never() -> bool:
    return False


def test_one_publisher_at_a_time_holds_the_turn(tmp_path: Path) -> None:
    first, second = LaneTurn(tmp_path), LaneTurn(tmp_path)
    assert not second.busy()
    assert first.take(wait_seconds=0.0, give_up=_never)
    assert not first.busy()
    assert second.busy()
    assert not second.take(wait_seconds=0.1, give_up=_never)
    first.release()
    assert not second.busy()
    assert second.take(wait_seconds=0.0, give_up=_never)
    second.release()


def test_a_waiting_publisher_stops_when_its_policy_is_out_of_date(tmp_path: Path) -> None:
    first, second = LaneTurn(tmp_path), LaneTurn(tmp_path)
    assert first.take(wait_seconds=0.0, give_up=_never)
    started = time.monotonic()
    assert not second.take(wait_seconds=60.0, give_up=lambda: True)
    assert time.monotonic() - started < 30.0
    first.release()


def test_an_exited_process_leaves_its_turn(tmp_path: Path) -> None:
    environment = {**os.environ, "PYTHONPATH": os.pathsep.join(path for path in sys.path if path)}
    holder = subprocess.Popen(
        [sys.executable, "-c", _HOLDER, str(tmp_path)], stdout=subprocess.PIPE, text=True, env=environment
    )
    turn = LaneTurn(tmp_path)
    try:
        assert holder.stdout is not None
        assert holder.stdout.readline().strip() == "True"
        assert turn.busy()
    finally:
        holder.kill()
        holder.communicate()
    assert turn.take(wait_seconds=10.0, give_up=_never)
    turn.release()


def test_an_unusable_lock_does_not_stop_a_publication(tmp_path: Path) -> None:
    turn = LaneTurn(tmp_path / "missing")
    assert turn.busy()
    assert not turn.take(wait_seconds=60.0, give_up=_never)
    turn.release()


class _WindowsOs:
    """`os` as the publication module sees it on Windows, and nowhere else."""

    name = "nt"

    def __getattr__(self, attribute: str) -> object:
        return getattr(os, attribute)


class _LanePublish(_Publish):
    """A lasting publisher with a direct lane, watched by a second publisher."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        super().__init__(tmp_path, monkeypatch)
        self.other = LaneTurn(self.publisher.guard_home)
        self.steps: list[tuple[str, bool]] = []
        self.failed_writes = 0
        self.publisher._direct_evidence_drain_enabled = True
        push = publisher_module._publish_snapshot_v3

        def bind(**kwargs: object) -> object:
            assert kwargs["direct_lane"] is not None
            self.steps.append(("bind", self.other.busy()))
            return push(**kwargs)  # type: ignore[arg-type]

        def write(**_kwargs: object) -> None:
            self.steps.append(("ack", self.other.busy()))
            if self.failed_writes:
                self.failed_writes -= 1
                return
            self.publisher._direct_lane_lease_expires_at_ms = 1

        def acknowledge(*_args: object, **_kwargs: object) -> bool:
            self.publisher._direct_lane_ack_target = (7, "b" * 64, "c" * 32)
            write()
            return True

        monkeypatch.setattr(publisher_module, "_publish_snapshot_v3", bind)
        monkeypatch.setattr(publication, "os", _WindowsOs())
        monkeypatch.setattr(self.publisher, "_publish_direct_lane_ack", acknowledge)
        monkeypatch.setattr(self.publisher, "_write_direct_lane_ack_locked", write)


@pytest.fixture
def lane(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _LanePublish:
    return _LanePublish(tmp_path, monkeypatch)


def test_the_turn_lasts_from_the_binding_to_the_ack(lane: _LanePublish) -> None:
    lane.publisher._publish_once()
    assert lane.publisher.last_error is None
    assert lane.steps == [("bind", True), ("ack", True)]
    assert not lane.other.busy()


def test_an_ack_that_was_not_written_is_written_again_in_the_same_turn(lane: _LanePublish) -> None:
    lane.failed_writes = 1
    lane.publisher._publish_once()
    assert lane.steps == [("bind", True), ("ack", True), ("ack", True)]
    assert not lane.other.busy()


def test_an_ack_that_keeps_failing_gives_the_turn_back(lane: _LanePublish) -> None:
    lane.failed_writes = 100
    lane.publisher._publish_once()
    assert len(lane.steps) == 4
    assert not lane.other.busy()


def test_a_displaced_ack_is_not_written_again(lane: _LanePublish) -> None:
    lane.failed_writes = 100
    reclaim = WindowsAckReclaim()
    reclaim.note(NativePolicySnapshotError("direct_hook_evidence_consumer_stale"))
    lane.publisher._windows_ack_reclaim = reclaim
    lane.publisher._publish_once()
    assert reclaim.waiting
    assert len(lane.steps) == 2


def test_a_publication_waits_for_the_other_publisher(lane: _LanePublish, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(publication, "LANE_TURN_WAIT_SECONDS", 0.2)
    assert lane.other.take(wait_seconds=0.0, give_up=_never)
    started = time.monotonic()
    lane.publisher._publish_once()
    assert time.monotonic() - started >= 0.2
    # A publisher that never finishes delays the next one. It does not stop it.
    assert [step for step, _busy in lane.steps] == ["bind", "ack"]
    lane.other.release()


def test_shutdown_ends_the_wait_without_a_binding(lane: _LanePublish) -> None:
    assert lane.other.take(wait_seconds=0.0, give_up=_never)
    lane.publisher._evidence_quiesce_requested = True
    started = time.monotonic()
    lane.publisher._publish_once()
    assert time.monotonic() - started < 15.0
    assert lane.steps == []
    lane.other.release()


def test_a_one_shot_publisher_does_not_wait(lane: _LanePublish) -> None:
    lane.publisher._direct_evidence_drain_enabled = False
    assert lane.other.take(wait_seconds=0.0, give_up=_never)
    started = time.monotonic()
    lane.publisher._publish_once()
    assert time.monotonic() - started < 15.0
    assert [step for step, _busy in lane.steps] == ["bind", "ack"]
    lane.other.release()
