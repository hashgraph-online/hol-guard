"""A scripted run says what it has done, and a run of a case cannot go on forever."""

from __future__ import annotations

import json
from typing import Any

from ci.gauntlet.parallel import CANCEL_GRACE_SECONDS
from ci.gauntlet.scripted_progress import PARTIAL_NAME, Progress


class _Worker:
    def __init__(self, result: dict[str, Any] | None = None, *, hangs: bool = False) -> None:
        self.result = result
        self.hangs = hangs
        self.calls: list[str] = []

    def poll(self) -> int | None:
        return None if self.hangs and "kill" not in self.calls else 0

    def collect(self) -> Any:
        return self.result

    def terminate(self) -> None:
        self.calls.append("terminate")

    def kill(self) -> None:
        self.calls.append("kill")


def test_each_finished_run_is_printed_and_kept_as_a_partial_that_cannot_pass(tmp_path, capsys) -> None:
    progress = Progress(tmp_path, planned=2)
    result = {"assessment": {"outcome": "pass"}, "sandbox_in_effect": True, "scripted": [{"command": "secret"}]}
    assert progress.watch(_Worker(result), "case-a", "scripted").collect() == result

    partial = json.loads((tmp_path / PARTIAL_NAME).read_text(encoding="utf-8"))
    assert partial["partial"] is True and partial["gate_failures"] and "cases" not in partial
    assert (partial["planned_runs"], partial["finished_runs"]) == (2, 1)
    assert "secret" not in json.dumps(partial)
    lines = capsys.readouterr().err
    assert "done case=case-a pass=scripted sandbox=on outcome=pass" in lines and "secret" not in lines

    progress.complete()
    assert not (tmp_path / PARTIAL_NAME).exists()


def test_a_run_past_its_limit_is_stopped_and_counted_as_failed(tmp_path, capsys) -> None:
    now = [0.0]
    progress = Progress(tmp_path, planned=1, limit=10.0, clock=lambda: now[0])
    worker = _Worker({"assessment": {"outcome": "pass"}}, hangs=True)
    watched = progress.watch(worker, "case-b", "sandbox-on")
    assert watched.poll() is None and worker.calls == []
    now[0] = 11.0
    assert watched.poll() is None and worker.calls == ["terminate"]
    now[0] += CANCEL_GRACE_SECONDS
    assert watched.poll() == 0 and worker.calls[-1] == "kill"
    # A result the worker wrote on its way out does not count.
    assert watched.collect()["assessment"]["outcome"] == "harness-error"
    assert "outcome=harness-error" in capsys.readouterr().err


def test_a_run_that_exits_when_asked_still_counts_as_failed(tmp_path) -> None:
    now = [0.0]
    progress = Progress(tmp_path, planned=1, limit=10.0, clock=lambda: now[0])
    worker = _Worker({"assessment": {"outcome": "pass"}}, hangs=True)
    watched = progress.watch(worker, "case-c", "host")
    now[0] = 11.0
    assert watched.poll() is None
    worker.hangs = False
    assert watched.poll() == 0
    assert watched.collect()["assessment"]["outcome"] == "harness-error"
