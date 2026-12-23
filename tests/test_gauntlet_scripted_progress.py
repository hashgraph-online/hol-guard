"""A scripted run says what it has done, and a run of a case cannot go on forever."""

from __future__ import annotations

import json
from functools import partial
from types import SimpleNamespace
from typing import Any

from ci.gauntlet import scripted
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
    assert "done case=case-a pass=scripted attempt=1 sandbox=on outcome=pass" in lines and "secret" not in lines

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


def test_a_run_past_its_limit_fails_the_gate_even_when_the_rerun_passes(tmp_path, monkeypatch) -> None:
    identity = SimpleNamespace(sha256="0" * 64)
    capabilities = SimpleNamespace(build_sha="0" * 40)
    monkeypatch.setattr(scripted.probe, "_probe_native_identity", lambda: (None, identity, capabilities))
    monkeypatch.setattr(scripted, "Progress", partial(Progress, limit=0.0))
    started: list[str] = []

    class _Spawned(_Worker):
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            # Only the first run hangs; it exits once it is asked to.
            super().__init__({"assessment": {"outcome": "pass"}, "scripted": []}, hangs=not started)
            started.append("run")

        def poll(self) -> int | None:
            return None if self.hangs and not self.calls else 0

    monkeypatch.setattr(scripted, "SubprocessCaseWorker", _Spawned)
    case = next(s for s in scripted.scripted_catalog() if s.expectation == "block")
    report = scripted.run_scripted_suite(
        output=tmp_path / "out", selected_ids=[case.id], work_root=tmp_path / "work", sandbox_floor=False
    )

    assert len(started) == 2 and report["retried"] == [case.id]
    first = report["first_attempts"]
    assert [(row["id"], row["pass"], row["outcome"]) for row in first] == [(case.id, "scripted", "harness-error")]
    assert first[0]["reason"] and "fault_hits" not in first[0]
    assert report["outcomes"] == {"pass": 1}
    assert report["timed_out"] == [{"id": case.id, "pass": "scripted", "attempt": 1}]
    assert [line for line in report["gate_failures"] if case.id in line and "time limit" in line]
    assert not (tmp_path / "out" / PARTIAL_NAME).exists()
