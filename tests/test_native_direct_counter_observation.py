"""The qualification readers use a read-only request to the live resident."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from ci.native_runtime import direct_counter_observation


@pytest.mark.parametrize("count", [3, -1, True, "3"])
def test_observe_live_route_counters_without_draining(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, count: object
) -> None:
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=tmp_path / "hol-guard-runtime"),
    )
    monkeypatch.setattr(direct_counter_observation, "native_runtime_status", lambda **_: status)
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

    monkeypatch.setattr(direct_counter_observation, "native_resident_client_request", request)
    snapshot = direct_counter_observation.resident_counter_snapshot(SimpleNamespace(guard_home=tmp_path))
    if type(count) is int and count >= 0:
        assert snapshot == {"epoch": "resident-generation", "resident": resident}
    else:
        assert snapshot is None
