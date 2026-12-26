"""The daemon publishes again after another publisher displaced its Windows ACK binding."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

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
