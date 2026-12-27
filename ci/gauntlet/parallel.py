"""Bounded, order-preserving scheduling of independent Gauntlet cases.

The scheduler knows nothing about Guard or Oh My Pi. It starts at most ``jobs`` workers,
collects each result by catalog index, and on any failure or termination signal cancels
and reaps every in-flight worker through handles it started itself (never by name).
"""

from __future__ import annotations

import os
import signal
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any, Protocol, TypeVar

from .case_worker import CaseWorkerDiedError
from .fixtures import mkdir_private

if os.name == "posix":
    import fcntl

MAX_JOBS = 8
MAX_SLOTS = 64
CANCEL_GRACE_SECONDS = 90.0

T = TypeVar("T")


def qualification_jobs() -> int:
    """Use available host headroom without exceeding the tested worker ceiling."""
    return min(MAX_JOBS, max(1, (os.cpu_count() or 2) // 2))


class CaseWorkerHandle(Protocol):
    """One started worker owned by the scheduler."""

    def poll(self) -> int | None: ...

    def collect(self) -> Any:
        """Return the finished worker's result or raise if it did not produce one."""

    def terminate(self) -> None:
        """Ask the worker to unwind its own cleanup."""

    def kill(self) -> None:
        """Forcibly end and reap the worker's own process group."""


def validate_jobs(jobs: int) -> int:
    """Bound concurrency; provider rate limits are the reason for the ceiling."""
    if isinstance(jobs, bool) or not isinstance(jobs, int) or not 1 <= jobs <= MAX_JOBS:
        raise ValueError(f"--jobs must be an integer from 1 to {MAX_JOBS}")
    return jobs


@contextmanager
def terminate_as_exit() -> Iterator[None]:
    """Turn SIGTERM/SIGHUP into SystemExit so every finally block and reaper runs."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def _exit(number: int, _frame: Any) -> None:
        raise SystemExit(128 + number)

    names = [getattr(signal, name) for name in ("SIGTERM", "SIGHUP") if hasattr(signal, name)]
    previous = {number: signal.signal(number, _exit) for number in names}
    try:
        yield
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


@contextmanager
def deferred_signals() -> Iterator[None]:
    """Hold interrupts until a started worker is registered for cleanup.

    Children spawned inside this block inherit the blocked mask across exec, so the
    case worker unblocks these signals itself at startup (see ``case_worker.main``).
    """
    if not hasattr(signal, "pthread_sigmask") or threading.current_thread() is not threading.main_thread():
        yield
        return
    names = [getattr(signal, name) for name in ("SIGINT", "SIGTERM", "SIGHUP") if hasattr(signal, name)]
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, names)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def cancel_all(
    running: Sequence[CaseWorkerHandle],
    *,
    grace: float = CANCEL_GRACE_SECONDS,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> None:
    """Request cooperative cleanup from every worker, then force-reap survivors.

    A signal that interrupts the grace wait still reaches the final kill, and the kill
    itself runs with interrupts held so a second Ctrl-C cannot strand a worker group.
    """
    try:
        for handle in running:
            with suppress(Exception):
                handle.terminate()
        deadline = clock() + grace
        while clock() < deadline and any(handle.poll() is None for handle in running):
            sleep(0.1)
    finally:
        with deferred_signals():
            for handle in running:
                with suppress(Exception):
                    handle.kill()


class Lease:
    """One held host-wide case slot; ``release`` is idempotent and process exit frees it.

    The slot fd is passed to the case worker so the lock outlives a killed runner:
    the kernel frees the flock only when the last fd (parent's and worker's copies)
    is closed, so ``release`` must close but never explicitly unlock.
    """

    def __init__(self, fd: int):
        self._fd: int | None = fd

    @property
    def fd(self) -> int | None:
        """The lease's open file description; the case worker inherits a copy."""
        return self._fd

    def release(self) -> None:
        """Close this copy of the slot fd; an inheriting worker keeps the slot held."""
        fd, self._fd = self._fd, None
        if fd is None:
            return
        with suppress(OSError):
            os.close(fd)

    def __enter__(self) -> Lease:
        return self

    def __exit__(self, *_args: object) -> None:
        self.release()


class HostSlots:
    """A host-wide cap on running cases shared by every Gauntlet process (POSIX only).

    One ``slot-<i>.lock`` file per slot is ``flock``'d for the life of a case worker;
    the kernel frees the lease when the holder's process dies, so crashes cannot pin
    a slot forever. The pool size lives in ``capacity`` under the slot directory:
    every new requester overwrites it, so the most recently requested count wins
    and holders of slots above a lowered cap simply finish their cases.
    """

    def __init__(self, directory: Path, count: int):
        """Create the private slot directory and publish the shared slot inventory."""
        if os.name != "posix":
            raise ValueError("host slots require a POSIX host")
        if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= MAX_SLOTS:
            raise ValueError(f"host slot count must be an integer from 1 to {MAX_SLOTS}")
        mkdir_private(directory)
        self.directory = directory
        self.count = count
        staging = directory / f".capacity-{os.getpid()}.tmp"
        fd = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, f"{count}\n".encode("ascii"))
        finally:
            os.close(fd)
        try:
            os.replace(staging, directory / "capacity")
        except BaseException:
            with suppress(OSError):
                staging.unlink()
            raise

    def _capacity(self) -> int:
        """The most recently requested pool size, or this instance's own count."""
        try:
            value = int((self.directory / "capacity").read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            value = self.count
        return max(1, min(MAX_SLOTS, value))

    def try_acquire(self) -> Lease | None:
        """Take the first free slot below the current capacity, or return None."""
        for index in range(self._capacity()):
            fd = os.open(self.directory / f"slot-{index}.lock", os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(fd)
                continue
            except BaseException:
                os.close(fd)
                raise
            return Lease(fd)
        return None

    def acquire(self, *, sleep: Callable[[float], None] = time.sleep, poll: float = 0.5) -> Lease:
        """Wait until another holder frees a slot; the caller owns the lease."""
        while (lease := self.try_acquire()) is None:
            sleep(poll)
        return lease


class LoadGate:
    """Admit new work only while the host's one-minute load average is within budget.

    Waiting is itself bounded: after ``max_wait`` cumulative seconds spent blocked
    the gate admits unconditionally for the rest of its life, so a persistently
    busy host cannot starve a run forever.

    ``memory`` reports whether the host is short of memory. While this run has
    cases in flight (``running`` > 0) that wait has no budget: starting another
    case on a host that is already swapping is how a run hangs the whole machine,
    and the running cases will finish and free memory. With nothing in flight
    the memory belongs to other software, so the wait is bounded by
    ``max_memory_wait`` cumulative seconds; after that the gate admits one case
    at a time, because the next call sees it running.
    """

    def __init__(
        self,
        max_load: float,
        *,
        max_wait: float = 180.0,
        clock: Callable[[], float] = time.monotonic,
        load: Callable[[], tuple[float, float, float]] | None = None,
        notify: Callable[[str], None] | None = None,
        memory: Callable[[], bool] | None = None,
        max_memory_wait: float = 900.0,
    ):
        self.max_load = max_load
        self._memory = memory
        self._memory_waiting = False
        self._max_memory_wait = max_memory_wait
        self._idle_memory_since: float | None = None
        self._idle_memory_spent = 0.0
        self.max_wait = max_wait
        self._clock = clock
        self._load = load or os.getloadavg
        self._notify = notify or (lambda line: print(line, file=sys.stderr, flush=True))
        self._waiting = False
        self._blocked_since: float | None = None
        self._spent = 0.0
        self._exhausted = False

    def __call__(self, running: int = 0) -> bool:
        """One notify line per wait episode: when it starts, ends, or hits the budget.

        ``running`` is how many of this run's cases are in flight.
        """
        now = self._clock()
        if self._memory_low(running, now):
            return False
        if self._exhausted:
            return True
        current = self._load()[0]
        if current <= self.max_load:
            if self._waiting:
                self._spent += now - (self._blocked_since if self._blocked_since is not None else now)
                self._waiting = False
                self._notify(f"gauntlet: host load {current:g} <= {self.max_load:g}; resuming")
            return True
        if not self._waiting:
            self._waiting = True
            self._blocked_since = now
            if self._spent < self.max_wait:
                self._notify(f"gauntlet: waiting for host load {current:g} <= {self.max_load:g}")
        waited = self._spent + now - (self._blocked_since if self._blocked_since is not None else now)
        if waited >= self.max_wait:
            self._exhausted = True
            self._notify(f"gauntlet: host load still {current:g}; waited {waited:g}s, proceeding")
        return self._exhausted

    def _memory_low(self, running: int, now: float) -> bool:
        """True while a new case must wait for host memory."""
        low = self._memory is not None and self._memory()
        if self._idle_memory_since is not None and (not low or running):
            self._idle_memory_spent += now - self._idle_memory_since
            self._idle_memory_since = None
        if low and not running:
            if self._idle_memory_since is None:
                self._idle_memory_since = now
            if self._idle_memory_spent + now - self._idle_memory_since >= self._max_memory_wait:
                if self._memory_waiting:
                    self._memory_waiting = False
                    self._notify("gauntlet: host memory still low with nothing running; starting one case")
                return False
        if low:
            if not self._memory_waiting:
                self._memory_waiting = True
                self._notify("gauntlet: host memory is low; waiting for memory to free")
            return True
        if self._memory_waiting:
            self._memory_waiting = False
            self._notify("gauntlet: host memory recovered; resuming")
        return False


LOW_MEMORY_FREE_PERCENT = 10
_DARWIN_CRITICAL_PRESSURE = 4


def _darwin_sysctl_int(name: str) -> int | None:
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    value = ctypes.c_int(0)
    size = ctypes.c_size_t(ctypes.sizeof(value))
    if libc.sysctlbyname(name.encode(), ctypes.byref(value), ctypes.byref(size), None, ctypes.c_size_t(0)) != 0:
        return None
    return value.value


def host_memory_low() -> bool:
    """True when the host is short of memory: macOS critical pressure or little memory left free.

    Unknown platforms and read failures report False so the gate never blocks on
    a reading it cannot make.
    """
    try:
        if sys.platform == "darwin":
            level = _darwin_sysctl_int("kern.memorystatus_vm_pressure_level")
            free = _darwin_sysctl_int("kern.memorystatus_level")
            return (level is not None and level >= _DARWIN_CRITICAL_PRESSURE) or (
                free is not None and free <= LOW_MEMORY_FREE_PERCENT
            )
        if sys.platform.startswith("linux"):
            fields: dict[str, int] = {}
            for line in Path("/proc/meminfo").read_text().splitlines():
                name, _, rest = line.partition(":")
                fields[name] = int(rest.split()[0])
            total, available = fields.get("MemTotal"), fields.get("MemAvailable")
            return bool(total) and available is not None and available * 100 <= total * LOW_MEMORY_FREE_PERCENT
    except (OSError, ValueError, AttributeError):
        return False
    return False


def run_scheduled(
    items: Sequence[T],
    *,
    jobs: int,
    spawn: Callable[[T], CaseWorkerHandle],
    on_complete: Callable[[int, Any], None] | None = None,
    order: Sequence[int] | None = None,
    should_stop: Callable[[int, Any], bool] | None = None,
    retry: Callable[[int, Any], bool] | None = None,
    cancel_retry: Callable[[int, Any], None] | None = None,
    worker_died: Callable[[int, BaseException], Any] | None = None,
    admit: Callable[[int], bool] | None = None,
    slots: HostSlots | None = None,
    poll_interval: float = 0.2,
    grace: float = CANCEL_GRACE_SECONDS,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> list[Any]:
    """Run every item with at most ``jobs`` concurrent workers; results follow input order.

    ``order`` is the spawn order as item indices and must be a permutation of them.
    When ``admit`` is given a worker starts only while it returns true (it is passed
    the number of workers already running), and when
    ``slots`` is given a worker starts only while a host slot is held, without
    ever blocking the scheduling loop; in that case ``spawn`` is called as
    ``spawn(item, lease)`` so the worker process inherits the lease fd and the
    slot stays held until the child exits. A true ``should_stop`` result stops
    new spawns; in-flight workers finish normally and unrun items come back as
    ``None``.

    A true ``retry`` result discards that run of the item and queues it again at
    the tail, so nothing is recorded for it and ``on_complete`` is not called;
    the caller owns the budget and must eventually answer false. Requeuing stops
    once ``should_stop`` has fired, because an item scheduled after that point
    would never run. A queued re-run that a stop in the same completion batch
    cancels is published from the run it already made, after ``cancel_retry``
    lets the caller release what it banked for the re-run that will not happen.

    When ``worker_died`` is given, a worker whose ``collect`` raises ``CaseWorkerDiedError``
    is turned into that item's result by the callback (normally a retryable
    ``harness-error``) instead of ending the whole run; without it the error propagates.
    """
    validate_jobs(jobs)
    if order is None:
        order = range(len(items))
    elif sorted(order) != list(range(len(items))):
        raise ValueError("order must be a permutation of the item indices")
    pending = deque(order)
    running: dict[int, CaseWorkerHandle] = {}
    leases: dict[int, Lease] = {}
    results: dict[int, Any] = {}
    requeued: dict[int, Any] = {}
    with terminate_as_exit():
        try:
            stop = False
            while pending or running:
                while pending and len(running) < jobs:
                    if admit is not None and not admit(len(running)):
                        break
                    lease = slots.try_acquire() if slots is not None else None
                    if slots is not None and lease is None:
                        # Every host slot is held; keep polling workers this tick.
                        break
                    index = pending.popleft()
                    try:
                        with deferred_signals():
                            running[index] = spawn(items[index], lease) if slots is not None else spawn(items[index])
                    except BaseException:
                        if lease is not None:
                            lease.release()
                        raise
                    if lease is not None:
                        leases[index] = lease
                finished = [index for index, handle in running.items() if handle.poll() is not None]
                for index in finished:
                    handle = running.pop(index)
                    try:
                        result = handle.collect()
                    except CaseWorkerDiedError as exc:
                        if worker_died is None:
                            raise
                        result = worker_died(index, exc)
                    if (lease := leases.pop(index, None)) is not None:
                        lease.release()
                    if not stop and retry is not None and retry(index, result):
                        pending.append(index)
                        requeued[index] = result
                        continue
                    requeued.pop(index, None)
                    results[index] = result
                    if on_complete is not None:
                        on_complete(index, results[index])
                    if should_stop is not None and should_stop(index, results[index]):
                        stop = True
                if stop:
                    # Drain: already-running workers finish their own cleanup and
                    # keep complete evidence; only never-started items are skipped.
                    pending.clear()
                    # A stop decided later in this batch cancels re-runs queued earlier in
                    # it. Those items did run once, so their first result is published
                    # rather than lost; a requeued item already respawned keeps running.
                    for dropped in [index for index in requeued if index not in running]:
                        result = requeued.pop(dropped)
                        if cancel_retry is not None:
                            cancel_retry(dropped, result)
                        results[dropped] = result
                        if on_complete is not None:
                            on_complete(dropped, result)
                if not finished:
                    sleep(poll_interval)
        finally:
            if running:
                cancel_all(list(running.values()), grace=grace, sleep=sleep, clock=clock)
            for lease in leases.values():
                lease.release()
    return [results.get(index) for index in range(len(items))]
