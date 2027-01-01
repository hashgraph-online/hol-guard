"""The daemon publishes again after another publisher displaced its Windows ACK binding."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_policy_snapshot_direct_lane as direct_lane
from codex_plugin_scanner.guard import native_policy_snapshot_direct_lane_windows as windows_ack
from codex_plugin_scanner.guard.native_policy_snapshot_constants import NativePolicySnapshotError
from codex_plugin_scanner.guard.native_policy_snapshot_direct_lane import NativePolicySnapshotDirectLaneAck

STALE = NativePolicySnapshotError("direct_hook_evidence_consumer_stale")


def test_only_a_displaced_binding_asks_for_a_new_publication() -> None:
    reclaim = windows_ack.WindowsAckReclaim()
    assert not reclaim.due(10.0)
    reclaim.note(NativePolicySnapshotError("native_windows_private_state_unavailable"))
    reclaim.note(OSError("direct lane"))
    assert not reclaim.due(10.0)
    reclaim.note(STALE)
    assert reclaim.due(10.0)
    assert not reclaim.due(10.0)


def test_repeated_displacement_waits_between_publications_and_is_not_lost() -> None:
    reclaim = windows_ack.WindowsAckReclaim()
    reclaim.note(STALE)
    assert reclaim.due(10.0)
    reclaim.note(STALE)
    assert not reclaim.due(10.5)
    assert reclaim.due(11.0)


class _Publisher(NativePolicySnapshotDirectLaneAck):
    def __init__(self, guard_home: Path) -> None:
        self.guard_home = guard_home
        self.rebinds = 0
        self._acked_value = True
        self._direct_lane_ack_target = (3, "a" * 64, "b" * 32)

    def _rebind_direct_lane(self) -> None:
        self.rebinds += 1


@pytest.mark.skipif(os.name != "nt", reason="the Windows direct-lane ACK writer")
@pytest.mark.parametrize(
    ("code", "drains", "rebinds"),
    [
        ("direct_hook_evidence_consumer_stale", True, 1),
        ("direct_hook_evidence_consumer_stale", False, 0),
        ("native_windows_private_state_unavailable", True, 0),
    ],
)
def test_a_refused_renewal_publishes_again_only_for_the_draining_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: str, drains: bool, rebinds: int
) -> None:
    def refuse(*_args: object, **_kwargs: object) -> int:
        raise NativePolicySnapshotError(code)

    monkeypatch.setattr(windows_ack.WindowsAckPublication, "issue_natively", refuse)
    publisher = _Publisher(tmp_path)
    publisher._direct_evidence_drain_enabled = drains

    publisher._renew_direct_lane_ack()

    assert publisher.rebinds == rebinds
    assert publisher._direct_lane_lease_expires_at_ms == 0


def _ack(path: Path, pid: int, *, lease_ms: int = 30_000) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    expiry = time.time_ns() // 1_000_000 + lease_ms
    path.write_text(json.dumps({"windows_owner": {"pid": pid}, "lease_expires_at_ms": expiry}), encoding="utf-8")


class _Clock:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.now = 100.0
        monkeypatch.setattr(windows_ack.time, "monotonic", lambda: self.now)


def test_only_another_process_with_a_running_lease_counts_as_a_peer(tmp_path: Path) -> None:
    path = tmp_path / "ack.json"
    assert windows_ack.windows_lane_peer(path) is None
    _ack(path, os.getpid())
    assert windows_ack.windows_lane_peer(path) is None
    _ack(path, os.getpid() + 1, lease_ms=-1)
    assert windows_ack.windows_lane_peer(path) is None
    _ack(path, os.getpid() + 1, lease_ms=600_000)
    assert windows_ack.windows_lane_peer(path) is None
    path.write_text("[]", encoding="utf-8")
    assert windows_ack.windows_lane_peer(path) is None
    _ack(path, os.getpid() + 1)
    assert windows_ack.windows_lane_peer(path) == os.getpid() + 1


@pytest.fixture
def daemon_publisher(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Publisher:
    """A publisher that drains evidence on Windows, whose renewals the resident refuses."""

    def refuse(*_args: object, **_kwargs: object) -> int:
        raise STALE

    monkeypatch.setattr(windows_ack.WindowsAckPublication, "issue_natively", refuse)
    publisher = _Publisher(tmp_path)
    publisher._direct_evidence_drain_enabled = True
    ack = tmp_path / "direct-lane" / "ack.json"
    monkeypatch.setattr(publisher, "_direct_lane_ack_path", lambda: ack, raising=False)
    monkeypatch.setattr(direct_lane.os, "name", "nt")
    return publisher


def test_two_lasting_publishers_do_not_take_the_lane_from_each_other(
    daemon_publisher: _Publisher, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = _Clock(monkeypatch)
    monkeypatch.setattr(windows_ack, "windows_process_liveness", lambda _pid: True, raising=False)
    ack = daemon_publisher._direct_lane_ack_path()
    _ack(ack, os.getpid() + 1)

    for _ in range(20):
        daemon_publisher._renew_direct_lane_ack()
        clock.now += 1.0
    assert daemon_publisher.rebinds == 0
    # Without a target, its rechecks do not close the lane the other one serves.
    assert daemon_publisher._direct_lane_ack_target is None

    # The other one withdraws its ACK while it publishes again.
    ack.unlink()
    for _ in range(20):
        daemon_publisher._renew_direct_lane_ack()
        clock.now += 1.0
    assert daemon_publisher.rebinds == 0


def test_the_lane_is_claimed_back_once_the_other_process_exited(
    daemon_publisher: _Publisher, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = _Clock(monkeypatch)
    running = True
    monkeypatch.setattr(windows_ack, "windows_process_liveness", lambda _pid: running, raising=False)
    ack = daemon_publisher._direct_lane_ack_path()
    _ack(ack, os.getpid() + 1)
    daemon_publisher._renew_direct_lane_ack()
    ack.unlink()
    daemon_publisher._renew_direct_lane_ack()
    assert daemon_publisher.rebinds == 0

    running = False
    clock.now += 2.0
    daemon_publisher._renew_direct_lane_ack()
    assert daemon_publisher.rebinds == 1


def test_the_lane_is_claimed_back_from_a_silent_process(
    daemon_publisher: _Publisher, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = _Clock(monkeypatch)
    monkeypatch.setattr(windows_ack, "windows_process_liveness", lambda _pid: None, raising=False)
    ack = daemon_publisher._direct_lane_ack_path()
    _ack(ack, os.getpid() + 1)
    daemon_publisher._renew_direct_lane_ack()
    ack.unlink()
    clock.now += 29.0
    daemon_publisher._renew_direct_lane_ack()
    assert daemon_publisher.rebinds == 0
    clock.now += 2.0
    daemon_publisher._renew_direct_lane_ack()
    assert daemon_publisher.rebinds == 1


def test_a_refused_publication_waits_only_while_another_one_publishes(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = _Clock(monkeypatch)
    reclaim = windows_ack.WindowsAckReclaim()
    reclaim.note(STALE)
    assert reclaim.held(clock.now, lambda: True)
    assert not reclaim.held(clock.now + 31.0, lambda: True)
    assert not reclaim.held(clock.now, lambda: False)
    # Nobody was publishing, so a later publication does not start the wait again.
    assert not reclaim.held(clock.now, lambda: True)
    reclaim.settled()
    assert not reclaim.waiting


def test_a_known_peer_keeps_its_time_after_its_turn(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = _Clock(monkeypatch)
    monkeypatch.setattr(windows_ack, "windows_process_liveness", lambda _pid: True, raising=False)
    reclaim = windows_ack.WindowsAckReclaim()
    reclaim.saw_peer(os.getpid() + 1)
    reclaim.note(STALE)
    assert reclaim.held(clock.now + 29.0, lambda: False)


def test_a_refused_publisher_claims_the_lane_as_soon_as_nobody_publishes(
    daemon_publisher: _Publisher, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = _Clock(monkeypatch)
    busy = True
    monkeypatch.setattr(daemon_publisher, "_lane_turn", lambda: SimpleNamespace(busy=lambda: busy), raising=False)
    for _ in range(5):
        daemon_publisher._renew_direct_lane_ack()
        clock.now += 1.0
    assert daemon_publisher.rebinds == 0

    busy = False
    daemon_publisher._renew_direct_lane_ack()
    assert daemon_publisher.rebinds == 1
