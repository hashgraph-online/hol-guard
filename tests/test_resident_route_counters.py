from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import resident_route_counters
from codex_plugin_scanner.guard.resident_evidence_drain import ResidentEvidenceDrain, _decode_batch
from codex_plugin_scanner.guard.resident_route_counters import (
    ResidentRouteCounterSnapshot,
    decode_route_counters,
)

EPOCH = "1f-2e-0"
RESIDENT = {"by_harness": {"codex": {"answer": 3, "direct_lane_workspace_unknown": 1}}}


@dataclass
class _Host:
    guard_home: Path
    hook_counters: ResidentRouteCounterSnapshot = field(default_factory=ResidentRouteCounterSnapshot)
    activity_writer: object = field(default_factory=object)
    policy_snapshot_publisher: object = field(default_factory=object)


def _page(*, counters: object | None = None) -> bytes:
    page: dict[str, object] = {
        "schema": "guard-hook-direct-evidence-batch.v1",
        "epoch": EPOCH,
        "record_count": 0,
        "pages": 1,
        "more": False,
        "failed": False,
    }
    if counters is not None:
        page["counters"] = counters
    return json.dumps(page).encode()


def test_malformed_resident_counters_are_ignored() -> None:
    assert decode_route_counters(RESIDENT) == RESIDENT["by_harness"]
    assert decode_route_counters({"by_harness": {}}) == {}
    for malformed in (
        None,
        [],
        {},
        {"by_harness": []},
        {"by_harness": {"gemini": {"answer": 1}}},
        {"by_harness": {"codex": {"Answer": 1}}},
        {"by_harness": {"codex": {"answer": -1}}},
        {"by_harness": {"codex": {"answer": True}}},
        {"by_harness": {"codex": {"answer": "1"}}},
        {"by_harness": {"codex": {f"code_{index}": 1 for index in range(65)}}},
    ):
        assert decode_route_counters(malformed) is None, malformed


def test_a_drain_without_a_transport_keeps_the_counts_it_holds(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.hook_counters.observe_page(EPOCH, RESIDENT)
    drain = ResidentEvidenceDrain(host, transport=lambda: None)

    assert drain.drain_once() is False
    assert host.hook_counters.snapshot() == {"epoch": EPOCH, "resident": RESIDENT["by_harness"]}


def test_a_new_page_feeds_the_snapshot_through_the_drain(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    drain = ResidentEvidenceDrain(host, transport=lambda: (tmp_path, lambda **_: _page(counters=RESIDENT)))

    assert drain.drain_once() is False
    assert drain.failures == 0
    assert host.hook_counters.snapshot() == {"epoch": EPOCH, "resident": RESIDENT["by_harness"]}


def test_a_native_projection_does_not_run_the_legacy_decoder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    host = _Host(tmp_path)
    monkeypatch.setattr(resident_route_counters, "decode_route_counters", lambda _: pytest.fail("decoded twice"))
    native = {"schema": "guard-hook-direct-route-counters.v1", **RESIDENT}
    malformed_counts = [[], {"codex": 1}, {"codex": {"answer": True}}, {"codex": {"answer": -1}}]
    rejected = [{**native, "by_harness": value} for value in malformed_counts]
    rejected.append({"schema": "guard-hook-direct-route-counters.v2", "by_harness": {"codex": {"answer": 12}}})
    replies = iter([_page(counters=native), *(_page(counters=value) for value in rejected)])
    drain = ResidentEvidenceDrain(host, transport=lambda: (tmp_path, lambda **_: next(replies)))
    expected = {"epoch": EPOCH, "resident": RESIDENT["by_harness"]}

    assert drain.drain_once() is False
    assert host.hook_counters.snapshot() == expected
    for _ in rejected:
        assert drain.drain_once() is False
        assert host.hook_counters.snapshot() == expected
    assert drain.failures == 0


def test_a_new_daemon_drains_an_old_resident_page(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    drain = ResidentEvidenceDrain(host, transport=lambda: (tmp_path, lambda **_: _page()))

    assert drain.drain_once() is False
    assert drain.failures == 0
    assert host.hook_counters.snapshot() == {"epoch": None, "resident": {}}


def test_the_page_counts_are_independent_of_optional_counters() -> None:
    assert _decode_batch(_page(counters=RESIDENT)) == _decode_batch(_page()) == (1, 0, False, False)
    snapshot = ResidentRouteCounterSnapshot()
    assert _decode_batch(_page(counters={"by_harness": "bad"}), snapshot) == (1, 0, False, False)
    assert snapshot.snapshot()["resident"] == {}


def test_resident_snapshot_preserves_native_counters_for_route_readers() -> None:
    snapshot = ResidentRouteCounterSnapshot()
    snapshot.observe_page(EPOCH, RESIDENT)
    assert snapshot.snapshot() == {"epoch": EPOCH, "resident": RESIDENT["by_harness"]}
