"""The qualification readers use a read-only request to the live resident."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from ci.native_runtime import direct_counter_observation
from codex_plugin_scanner.guard import native_resident_client, native_runtime


@pytest.mark.parametrize("count", [3, -1, True, "3"])
def test_observe_live_route_counters_without_draining(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, count: object
) -> None:
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=tmp_path / "hol-guard-runtime"),
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_: status)
    resident = {"omp": {"answer": count}}

    def request(**kwargs: object) -> bytes:
        assert kwargs["diagnostic"] is True
        assert kwargs["guard_home"] == tmp_path
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        envelope = json.loads(payload)
        assert envelope["operation"] == "hook_direct_evidence_commit"
        assert envelope["request"]["guard_home"] == str(tmp_path)
        assert envelope["request"]["batch"] == {
            "budget_ms": envelope["deadline_budget_ms"],
            "observe_only": True,
            "shutdown": False,
        }
        return json.dumps(
            {
                "schema": "guard-hook-direct-evidence-batch.v1",
                "epoch": "resident-generation",
                "counters": {"schema": "guard-hook-direct-route-counters.v1", "by_harness": resident},
            }
        ).encode("utf-8")

    monkeypatch.setattr(native_resident_client, "native_resident_client_request", request)
    snapshot = direct_counter_observation.resident_counter_snapshot(SimpleNamespace(guard_home=tmp_path))
    if type(count) is int and count >= 0:
        assert snapshot == {"epoch": "resident-generation", "resident": resident}
    else:
        assert snapshot is None


def test_counter_read_inherits_the_caller_deadline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(direct_counter_observation, "time", SimpleNamespace(monotonic=lambda: 10.0))
    deadline = 10.25
    requests: list[object] = []
    worker = SimpleNamespace(guard_home=tmp_path)
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=tmp_path / "hol-guard-runtime"),
    )

    def discover(**kwargs: object) -> object:
        assert kwargs["deadline_monotonic"] == deadline
        return status

    def request(**kwargs: object) -> None:
        requests.append(kwargs["deadline_monotonic"])

    monkeypatch.setattr(native_runtime, "native_runtime_status", discover)
    monkeypatch.setattr(native_resident_client, "native_resident_client_request", request)
    assert direct_counter_observation.resident_counter_snapshot(worker, deadline_monotonic=deadline) is None
    assert requests == [deadline]
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_: pytest.fail("started an expired read"))
    assert direct_counter_observation.resident_counter_snapshot(worker, deadline_monotonic=0.0) is None


@pytest.mark.parametrize(
    ("table", "usable"),
    [({"omp": {"answer": 2}}, True), ({"omp": {"answer": -1}}, False), ({"omp": 2}, False), ([], False)],
)
def test_receipt_only_answers_are_read_from_their_own_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, table: object, usable: bool
) -> None:
    status = SimpleNamespace(
        available=True, compatible=True, identity=SimpleNamespace(path=tmp_path / "hol-guard-runtime")
    )
    counters = {"schema": "guard-hook-direct-route-counters.v1", "by_harness": {}, "receipt_only": table}
    reply = {"schema": "guard-hook-direct-evidence-batch.v1", "epoch": "e1", "counters": counters}
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_: status)
    monkeypatch.setattr(
        native_resident_client, "native_resident_client_request", lambda **_: json.dumps(reply).encode()
    )
    snapshot = direct_counter_observation.resident_counter_snapshot(SimpleNamespace(guard_home=tmp_path))
    assert snapshot == ({"epoch": "e1", "resident": {}, "receipt_only": table} if usable else None)
