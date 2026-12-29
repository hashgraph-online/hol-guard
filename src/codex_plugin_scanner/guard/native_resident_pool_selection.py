"""Resident pool route options, home membership and bounded idle borrowing."""

from __future__ import annotations

import os
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Protocol, TypedDict

from .native_resident_stream import _PersistentNativeClient


class _IdlePool(Protocol):
    _closed: bool
    _condition: threading.Condition
    _idle: list[_PersistentNativeClient]
    _parked_at: dict[_PersistentNativeClient, float]
    _clients: set[_PersistentNativeClient]
    _retiring: set[_PersistentNativeClient]


def _matches_runtime(client: _PersistentNativeClient, expected_runtime_sha256: str | None) -> bool:
    binding = getattr(client, "_expected_runtime_sha256", None)
    if expected_runtime_sha256 is None:
        # Ordinary callers retain live-stream reuse, but a dead bound stream
        # must not restart under an obsolete expected digest.
        return binding is None or _client_alive(client)
    return binding == expected_runtime_sha256


def _client_alive(client: _PersistentNativeClient) -> bool:
    process = client._process
    return process is not None and process.poll() is None


def reclaimable_idle(
    idle: list[_PersistentNativeClient],
    retiring: set[_PersistentNativeClient],
    expected_runtime_sha256: str | None,
) -> _PersistentNativeClient | None:
    # Admission may retire one non-matching idle stream at a time, but never
    # the last parked lease that keeps the shared resident up.
    if len(idle) <= 1 or retiring:
        return None
    mismatches = [client for client in idle if not _matches_runtime(client, expected_runtime_sha256)]
    if expected_runtime_sha256 is not None:
        # Prefer an earlier bound launcher over evicting a generic lease.
        return next(
            (client for client in mismatches if getattr(client, "_expected_runtime_sha256", None) is not None),
            mismatches[0] if mismatches else None,
        )
    return mismatches[0] if mismatches else None


def lease_idle_locked(
    pool: _IdlePool,
    wait_until: float,
    *,
    request_deadline: float | None,
    expected_runtime_sha256: str | None,
    stop_requested: Callable[[], bool],
    now: Callable[[], float],
    record_failure: Callable[[str], object],
    client_alive: Callable[[_PersistentNativeClient], bool],
) -> _PersistentNativeClient | None:
    """Borrow a live parked stream, waiting until a busy one may be parked.

    The caller holds the pool's condition, so selection and removal remain
    atomic. This path never opens a new stream or retires a parked lease.
    """
    while not pool._closed:
        # Recheck after every condition wait, before consuming a parked
        # lease: a closing owner must never retire the resident's last stream.
        if stop_requested() or (request_deadline is not None and now() >= request_deadline):
            record_failure("native_client_timed_out")
            return None
        for client in reversed(pool._idle):
            if _matches_runtime(client, expected_runtime_sha256) and client_alive(client):
                pool._idle.remove(client)
                pool._parked_at.pop(client, None)
                return client
        idle = set(pool._idle)
        busy = any(
            _matches_runtime(client, expected_runtime_sha256) and client_alive(client)
            for client in pool._clients
            if client not in idle and client not in pool._retiring
        )
        remaining = wait_until - now()
        if not busy or remaining <= 0:
            return None
        # Stop scopes do not notify this pool's condition. Wake periodically
        # so a closing owner does not wait through the full idle grace.
        pool._condition.wait(timeout=min(remaining, 0.05))
    return None


class _PoolRequestOptions(TypedDict, total=False):
    native_restart_wait: bool
    expected_runtime_sha256: str


def pool_request_options(native_restart_wait: bool, expected_runtime_sha256: str | None) -> _PoolRequestOptions:
    # Omit optional arguments on ordinary calls so existing pool callers and
    # their narrow transport fixtures keep the original invocation shape.
    options: _PoolRequestOptions = {}
    if native_restart_wait:
        options["native_restart_wait"] = True
    if expected_runtime_sha256 is not None:
        options["expected_runtime_sha256"] = expected_runtime_sha256
    return options


def native_resident_home_holds(guard_home: Path, paths: tuple[Path, ...]) -> bool:
    """Whether every path is ``guard_home`` itself or inside it."""

    home = os.path.normcase(os.path.abspath(guard_home)).rstrip("\\/")
    targets = [os.path.normcase(os.path.abspath(path)) for path in paths]
    return all(target == home or target.startswith(home + os.sep) for target in targets)
