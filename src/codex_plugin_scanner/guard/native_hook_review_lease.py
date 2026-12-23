"""Hold the Rust review lease while using a legacy resident."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from threading import Event, Thread
from time import monotonic

from .native_process_stop_scope import scoped_native_stop_event
from .native_runtime import _isolated_environment_with, native_bundled_helper_status, native_runtime_status
from .native_runtime_values import NativeRuntimeStatus

LEASE_WAIT_SECONDS = 0.25
_FEATURE = "native-hook-review-lease-v1"
_COMMAND = "hook-review-lease"


def _executable(deadline: float) -> Path | None:
    def offered(status: NativeRuntimeStatus) -> Path | None:
        if (
            status.available
            and status.compatible
            and status.identity is not None
            and status.capabilities is not None
            and _FEATURE in status.capabilities.features
        ):
            return status.identity.path
        return None

    probe_deadline = min(deadline, monotonic() + 0.1)
    return offered(native_runtime_status(deadline_monotonic=probe_deadline, backoff_on_probe_failure=False)) or offered(
        native_bundled_helper_status(deadline_monotonic=min(deadline, monotonic() + 0.1))
    )


@contextmanager
def hold_review_lease(guard_home: Path, *, deadline: float | None) -> Iterator[bool | None]:
    stop = scoped_native_stop_event()
    startup_deadline = monotonic() + 2 * LEASE_WAIT_SECONDS
    if deadline is not None:
        startup_deadline = min(startup_deadline, deadline)
    executable = _executable(startup_deadline) if startup_deadline > monotonic() else None
    if executable is None or (stop is not None and stop.is_set()):
        yield None
        return
    wait = 0.0 if deadline is None else min(LEASE_WAIT_SECONDS, max(0.0, deadline - monotonic()))
    request = json.dumps({"guard_home": str(guard_home), "wait_ms": int(wait * 1_000)}).encode() + b"\n"
    if len(request) > 32 * 1024:
        yield None
        return
    try:
        process = subprocess.Popen(
            (str(executable), _COMMAND, "--stdio"),
            cwd=executable.parent,
            env=_isolated_environment_with(()),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except OSError:
        yield None
        return
    assert process.stdin is not None and process.stdout is not None
    answered = Event()
    held = Event()

    def exchange() -> None:
        assert process.stdin is not None and process.stdout is not None
        try:
            process.stdin.write(request)
            process.stdin.flush()
            if process.stdout.readline(6) == b"held\n":
                held.set()
        except OSError:
            pass
        finally:
            answered.set()

    try:
        try:
            Thread(target=exchange, name="hol-guard-review-lease", daemon=True).start()
        except RuntimeError:
            answered.set()
        while not answered.is_set() and (stop is None or not stop.is_set()):
            remaining = startup_deadline - monotonic()
            if remaining <= 0:
                break
            answered.wait(min(0.025, remaining))
        acquired = (
            held.is_set()
            and monotonic() < startup_deadline
            and (stop is None or not stop.is_set())
            and process.poll() is None
        )
        if not acquired and process.poll() is None:
            with suppress(OSError):
                process.kill()
        yield True if acquired else None
        if acquired:
            if process.poll() is not None:
                raise TimeoutError("native_review_lease_lost")
            try:
                process.stdin.close()
                return_code = process.wait(timeout=LEASE_WAIT_SECONDS)
            except (OSError, subprocess.TimeoutExpired) as error:
                raise TimeoutError("native_review_lease_lost") from error
            if return_code != 0:
                raise TimeoutError("native_review_lease_lost")
    finally:
        with suppress(OSError):
            process.stdin.close()
        try:
            process.wait(timeout=0.1)
        except subprocess.TimeoutExpired:
            with suppress(OSError, subprocess.TimeoutExpired):
                process.kill()
                process.wait(timeout=0.1)
        process.stdout.close()
