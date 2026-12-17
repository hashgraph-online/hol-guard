from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.resident_evidence_drain import ResidentEvidenceDrain


def test_resident_drain_uses_native_poll_delay_and_handles_an_unavailable_reply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    executable = tmp_path / "runtime"
    host = SimpleNamespace(
        guard_home=tmp_path,
        activity_writer=None,
        policy_snapshot_publisher=SimpleNamespace(
            _last_runtime_status=SimpleNamespace(
                identity=SimpleNamespace(path=executable),
                capabilities=SimpleNamespace(
                    features=["hook-direct-evidence-observation-v1", "hook-direct-evidence-poll-v1"],
                ),
            )
        ),
    )
    waits: list[float] = []

    def client(*, payload: bytes, **_kwargs: object) -> bytes | None:
        poll = json.loads(payload)["request"]["batch"]["observation"]["poll"]
        assert poll["interval_seconds"] == 0.25
        assert poll["previous_wait_seconds"] == (waits[-1] if waits else 0.25)
        if waits:
            return None
        return json.dumps(
            {
                "schema": "guard-hook-direct-evidence-batch.v1",
                "record_count": 0,
                "pages": 1,
                "more": False,
                "failed": False,
                "epoch": "e1",
                "observation": {
                    "delta": {"pages": 0, "records": 0, "failures": 0},
                    "cursor": None,
                    "quiesced": None,
                    "next_wait_seconds": 0.75,
                },
            }
        ).encode()

    drain = ResidentEvidenceDrain(host, transport=lambda: (executable, client))

    def wait(seconds: float) -> bool:
        waits.append(seconds)
        if len(waits) == 2:
            drain._stop.set()
        return drain._stop.is_set()

    monkeypatch.setattr(drain._stop, "wait", wait)
    drain._run()

    assert waits == [0.75, 1.5]
