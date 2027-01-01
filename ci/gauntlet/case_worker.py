"""Per-case worker process for ``--jobs N``: one scenario, one private process.

Each case needs an in-process Guard daemon and native resident client, which carry
process-global state. A separate interpreter per case keeps that state, the relay,
the collector and the agent process group private to the case.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
from contextlib import suppress
from pathlib import Path
from typing import Any

from .host_process import live_ledger_groups
from .scripted_broker_diagnostics import API_READ_CASE, case_evidence

REPO = Path(__file__).resolve().parents[2]


def _result_path(workdir: Path, scenario_id: str) -> Path:
    return workdir / f"{scenario_id}.result.json"


class CaseWorkerDiedError(RuntimeError):
    """The worker exited without writing its result: no Guard verdict was ever recorded.

    Host memory pressure or a crashed interpreter can end a worker mid-case. That says
    nothing about Guard, so the scheduler may record it as a ``harness-error`` for that
    one case instead of abandoning every other case in the attempt.
    """

    def __init__(self, scenario_id: str, returncode: int, stderr_tail: str) -> None:
        super().__init__(f"case worker for {scenario_id} failed before producing a result")
        self.scenario_id = scenario_id
        self.returncode = returncode
        self.stderr_tail = stderr_tail


def _tail(path: Path, limit: int = 600) -> str:
    with suppress(OSError):
        data = path.read_bytes()[-limit:]
        return data.decode("utf-8", "replace").strip()
    return ""


def _kill_group(pgid: int) -> None:
    with suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, signal.SIGKILL)


class SubprocessCaseWorker:
    """Parent-side handle for one case running in its own session."""

    def __init__(
        self,
        scenario_id: str,
        spec: dict[str, Any],
        workdir: Path,
        command: list[str] | None = None,
        pass_fds: tuple[int, ...] = (),
        label: str | None = None,
    ):
        # A re-run of the same case passes its own ``label`` so the earlier run's
        # result, group ledger and worker logs are not overwritten by this one.
        label = label or scenario_id
        self.scenario_id = scenario_id
        self._result = _result_path(workdir, label)
        self._groups = workdir / f"{label}.groups"
        self._stderr = workdir / f"{label}.stderr.txt"
        out = (workdir / f"{label}.stdout.txt").open("wb")
        err = self._stderr.open("wb")
        self._files = (out, err)
        try:
            self.process = subprocess.Popen(
                command or [sys.executable, "-m", "ci.gauntlet.case_worker"],
                cwd=REPO,
                stdin=subprocess.PIPE,
                stdout=out,
                stderr=err,
                # The slot lease fd survives here; the worker's own subprocesses use
                # the close_fds default so its agent children do not inherit it.
                pass_fds=pass_fds,
                # On Windows the worker's kill-on-close job contains the agent instead.
                start_new_session=os.name == "posix",
            )
        except BaseException:
            self._close()
            raise
        try:
            assert self.process.stdin is not None
            self.process.stdin.write(
                json.dumps(
                    {**spec, "parent_pid": os.getpid(), "result": str(self._result), "groups": str(self._groups)}
                ).encode()
            )
            self.process.stdin.close()
        except BaseException:
            self.kill()
            raise

    def _close(self) -> None:
        for stream in self._files:
            with suppress(OSError):
                stream.close()

    def poll(self) -> int | None:
        return self.process.poll()

    def collect(self) -> dict[str, Any]:
        returncode = self.process.wait()
        self._reap_group()
        self._close()
        if returncode != 0 or not self._result.is_file():
            raise CaseWorkerDiedError(self.scenario_id, returncode, _tail(self._stderr))
        return json.loads(self._result.read_text(encoding="utf-8"))

    def terminate(self) -> None:
        # Only the worker leader: it unwinds its own agent group, daemon and resident.
        with suppress(ProcessLookupError):
            os.kill(self.process.pid, signal.SIGTERM)

    def _reap_group(self) -> None:
        if os.name != "posix":
            # Killing the worker closes its job handle, which ends the agent tree.
            with suppress(OSError):
                self.process.kill()
            return
        _kill_group(self.process.pid)
        # The agent runs in its own session; reap any the worker left behind.
        for pgid in live_ledger_groups(self._groups):
            _kill_group(pgid)

    def kill(self) -> None:
        self._reap_group()
        with suppress(Exception):
            self.process.wait(timeout=5)
        self._close()


def _watch_parent(parent_pid: int) -> None:
    """Unwind if the runner disappears without cleanup (SIGKILL, crash)."""
    if os.name == "nt":
        # A venv python.exe is a launcher that runs the interpreter as its child, so
        # getppid() names the worker's own launcher. Wait on the runner itself.
        from .windows_job import wait_for_process_exit

        wait_for_process_exit(parent_pid)
        os.kill(os.getpid(), signal.SIGTERM)
        return
    while True:
        if os.getppid() != parent_pid:
            os.kill(os.getpid(), signal.SIGTERM)
            return
        time.sleep(1.0)


def restore_signal_delivery() -> None:
    """Unblock interrupts inherited from the scheduler's spawn-time signal mask.

    The scheduler spawns workers with interrupts blocked and an exec'd child keeps that
    mask, which would leave cancellation pending until the force-kill.
    """
    if hasattr(signal, "pthread_sigmask"):
        names = [getattr(signal, name) for name in ("SIGINT", "SIGTERM", "SIGHUP") if hasattr(signal, name)]
        signal.pthread_sigmask(signal.SIG_UNBLOCK, names)


def worker_result(case: dict[str, Any], broker_diagnostics: dict[str, Any]) -> dict[str, Any]:
    """The parts of a case record the lane reads back from its worker."""
    return {
        "assessment": case["assessment"],
        "guard_observations": case["guard_observations"],
        # A scripted run's per-command routes and exits, for the box compatibility report.
        **({"scripted": case["scripted"]} if "scripted" in case else {}),
        # Whether the lane finished the run. A host twin is re-run on these, not on its
        # assessment; an error is named by its class and reason code, never by a path.
        **{key: case[key] for key in ("returncode", "timed_out", "execution_error") if key in case},
        **({"broker_diagnostics": broker_diagnostics} if broker_diagnostics else {}),
        # Redacted when recorded; names the refusal a bare class name hides.
        **({"execution_error_chain": case["execution_error_chain"]} if "execution_error_chain" in case else {}),
        # How many hook calls a hook fault hit, so a run put down to the lane can be explained.
        **({"fault_hits": case["fault_hits"]} if "fault_hits" in case else {}),
        # Which cleanup step failed and its error class, for a run put down to its lifecycle.
        **({"cleanup_failed_steps": case["cleanup_failed_steps"]} if case.get("cleanup_failed_steps") else {}),
        **({"fixture_links": case["fixture_links"]} if "fixture_links" in case else {}),
        # Per-run stage timers of the contained runs, for the box overhead ranking.
        **({"box_stages": case["box_stages"]} if case.get("box_stages") else {}),
        # Whether the sandbox was on for this case's harness on this host.
        **({"sandbox_in_effect": case["sandbox_in_effect"]} if "sandbox_in_effect" in case else {}),
    }


def main() -> int:
    """Run one catalog case from a JSON spec on stdin and write its private result file."""
    spec = json.loads(sys.stdin.read())

    def _exit(number: int, _frame: Any) -> None:
        raise SystemExit(128 + number)

    for name in ("SIGTERM", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), _exit)
    restore_signal_delivery()
    threading.Thread(target=_watch_parent, args=(int(spec["parent_pid"]),), daemon=True).start()

    from ci.native_runtime import probe_installed_pi_output as probe

    from . import host_process
    from .catalog import load_catalog
    from .runner import run_case

    _, identity, capabilities = probe._probe_native_identity()
    if identity.sha256 != spec["identity_sha256"] or capabilities.build_sha != spec["build_sha"]:
        raise RuntimeError("installed Guard changed between runner and case worker")
    host_process.group_ledger = Path(spec["groups"])
    full_task = spec.get("full_task")
    if full_task is not None:
        from .full_task_parallel import run_worker_full_task

        case = run_worker_full_task(spec, full_task, identity)
        result = Path(spec["result"])
        temporary = result.with_suffix(".tmp")
        temporary.write_text(json.dumps({"assessment": case["assessment"], "case": case}), encoding="utf-8")
        os.replace(temporary, result)
        return 0
    task = None
    if "comparison" in spec:
        from .frozen_core import worker_task

        scenario, task = worker_task(spec["scenario_id"], spec["comparison"])
    else:
        scenario = next(s for s in load_catalog() if s.id == spec["scenario_id"])
    from .contained_entry_cases import SANDBOX_FLOOR_VARIABLE

    # Only the scripted lane sets this; an inherited value never changes what a live case tests.
    os.environ.pop(SANDBOX_FLOOR_VARIABLE, None)
    if spec.get("harness", "omp") != "omp":
        from .enforced_mode import ADVISORY, MODE_VARIABLE
        from .harness_case import run_harness_case
        from .scripted_lane import HOST_DRIVER, HOST_OUTCOME, HOST_REASON, SCRIPTED_DRIVER, host_finished

        if spec.get("sandbox_floor"):
            os.environ[SANDBOX_FLOOR_VARIABLE] = "on"
        elif spec.get("driver") in (SCRIPTED_DRIVER, HOST_DRIVER) and not spec.get("shipped_default"):
            os.environ[SANDBOX_FLOOR_VARIABLE] = "off"
        # Both scripted passes judge in advisory mode, so the floor compares the sandbox off and on.
        # An enforced mode inherited from the lane would turn the box on in the nominal pass too.
        if spec.get("driver") == SCRIPTED_DRIVER:
            os.environ[MODE_VARIABLE] = ADVISORY

        case = run_harness_case(
            scenario,
            harness=spec["harness"],
            root=Path(spec["root"]),
            public=Path(spec["public"]),
            executable=spec["executable"],
            identity=identity,
            timeout=float(spec["timeout"]),
            model=spec.get("harness_model"),
            driver=spec.get("driver", "live"),
            **({"comparison_task": task} if task else {}),
        )
        case.setdefault("guard_observations", [])
        # A twin that did not finish keeps the judge's answer, so it still reads as a failure.
        if spec.get("driver") == HOST_DRIVER and host_finished(case, len(scenario.commands)):
            case["assessment"] = {"outcome": HOST_OUTCOME, "reason": HOST_REASON}
    else:
        case = run_case(
            scenario,
            root=Path(spec["root"]),
            public=Path(spec["public"]),
            executable=spec["executable"],
            identity=identity,
            provider=spec["provider"],
            timeout=float(spec["timeout"]),
            attempt=int(spec.get("attempt", 1)),
        )
    broker_diagnostics = {}
    if scenario.id == API_READ_CASE and spec.get("driver") in ("host", "scripted"):
        from .broker_cases import BROKER_CHECK

        filesystem = case.get("filesystem")
        route_check = filesystem.get(BROKER_CHECK) if isinstance(filesystem, dict) else None
        broker_diagnostics = case_evidence(case, driver=spec["driver"], route_check=route_check)
    result = Path(spec["result"])
    temporary = result.with_suffix(".tmp")
    temporary.write_text(
        json.dumps(worker_result(case, broker_diagnostics)),
        encoding="utf-8",
    )
    os.replace(temporary, result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
