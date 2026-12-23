"""Evidence from a scripted run while it is still running, and a time limit on each case run.

Every run of a case prints one line when it starts and one when it finishes, and the
finished runs are kept in ``summary.partial.json``. A job that is cancelled part way
then still says what ran, how long it took and what was in flight. The partial file has
its own name and schema, carries a gate failure, and is removed once the full summary
is written, so it can never be read as a pass.

A run stopped at the limit fails the gate even when the case is run again and passes:
a hang is something a user would meet.

The lines and the file name case ids, passes, outcomes and seconds, never a command,
a path or output.
"""

from __future__ import annotations

import json
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .parallel import CANCEL_GRACE_SECONDS, CaseWorkerHandle

PARTIAL_SCHEMA = "hol.guard-gauntlet.scripted-partial.v1"
PARTIAL_NAME = "summary.partial.json"
# One run of one case. A run still going after this long is stopped and counted as failed.
CASE_LIMIT_SECONDS = 600.0


def _sandbox(result: dict[str, Any] | None) -> str:
    in_effect = (result or {}).get("sandbox_in_effect")
    if in_effect is None:
        return "unknown"
    return "on" if in_effect else "off"


class Progress:
    def __init__(
        self,
        output: Path,
        planned: int,
        *,
        limit: float = CASE_LIMIT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.path = output / PARTIAL_NAME
        self.planned = planned
        self.limit = limit
        self.clock = clock
        self.rows: list[dict[str, Any]] = []
        self.timed_out: list[dict[str, Any]] = []
        self._write()

    def watch(self, worker: CaseWorkerHandle, case_id: str, pass_name: str, attempt: int = 1) -> TimedWorker:
        print(f"gauntlet: start case={case_id} pass={pass_name} attempt={attempt}", file=sys.stderr, flush=True)
        return TimedWorker(worker, self, case_id, pass_name, attempt)

    def timeout_failures(self) -> list[str]:
        return [
            f"{row['id']}: the {row['pass']} run passed its {self.limit:g}s time limit (attempt {row['attempt']})"
            for row in self.timed_out
        ]

    def finished(
        self, case_id: str, pass_name: str, attempt: int, result: dict[str, Any] | None, seconds: float
    ) -> None:
        outcome = str(((result or {}).get("assessment") or {}).get("outcome") or "none")
        row = {
            "id": case_id,
            "pass": pass_name,
            "attempt": attempt,
            "sandbox": _sandbox(result),
            "outcome": outcome,
            "seconds": round(seconds, 1),
        }
        self.rows.append(row)
        print(
            f"gauntlet: done case={case_id} pass={pass_name} attempt={attempt} sandbox={row['sandbox']} "
            f"outcome={outcome} seconds={row['seconds']}",
            file=sys.stderr,
            flush=True,
        )
        self._write()

    def complete(self) -> None:
        """The full summary is written; the partial one must not outlive it."""
        self.path.unlink(missing_ok=True)

    def _write(self) -> None:
        report = {
            "schema": PARTIAL_SCHEMA,
            "partial": True,
            "planned_runs": self.planned,
            "finished_runs": len(self.rows),
            "gate_failures": [f"partial run: {len(self.rows)} of {self.planned} case runs finished"],
            "timed_out": self.timed_out,
            "runs": self.rows,
        }
        staging = self.path.with_suffix(".tmp")
        staging.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
        staging.replace(self.path)


class TimedWorker:
    """A scheduler worker that is timed, reported, and stopped once it passes the limit."""

    def __init__(
        self, worker: CaseWorkerHandle, progress: Progress, case_id: str, pass_name: str, attempt: int
    ) -> None:
        self.worker = worker
        self.progress = progress
        self.case_id = case_id
        self.pass_name = pass_name
        self.attempt = attempt
        self.started = progress.clock()
        self.stopped_at: float | None = None

    def poll(self) -> int | None:
        status = self.worker.poll()
        if status is not None:
            return status
        now = self.progress.clock()
        if self.stopped_at is None:
            if now - self.started < self.progress.limit:
                return None
            # Ask first, so the worker can stop its own daemon and agent processes.
            self.stopped_at = now
            self.progress.timed_out.append({"id": self.case_id, "pass": self.pass_name, "attempt": self.attempt})
            self.progress._write()
            self.worker.terminate()
        elif now - self.stopped_at >= CANCEL_GRACE_SECONDS:
            self.worker.kill()
            return self.worker.poll()
        return None

    def collect(self) -> Any:
        result: Any = None
        try:
            if self.stopped_at is None:
                result = self.worker.collect()
            else:
                self.worker.kill()
                reason = f"the case run passed its {self.progress.limit:g}s time limit"
                result = {"assessment": {"outcome": "harness-error", "reason": reason}, "scripted": []}
            return result
        finally:
            seconds = self.progress.clock() - self.started
            self.progress.finished(self.case_id, self.pass_name, self.attempt, result, seconds)

    def terminate(self) -> None:
        self.worker.terminate()

    def kill(self) -> None:
        self.worker.kill()
