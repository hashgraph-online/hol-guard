"""Spread independent per-file work over the machine's processors.

Identifying a checkout opens every source file and checks each of its parent
directories, which takes one process several seconds, and a build does it several
times. No file's result depends on another's, so the files can be shared out.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Sequence
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from functools import partial
from itertools import chain, starmap
from typing import Any, TypeVar

Result = TypeVar("Result")

# Below this, starting the processes costs more than they save.
SMALLEST_SHARED = 2000
MAX_WORKERS = 8
# Small parts keep one slow directory from holding up the rest.
PARTS_PER_WORKER = 4


def worker_count(calls: int) -> int:
    if calls < SMALLEST_SHARED:
        return 1
    return min(MAX_WORKERS, os.cpu_count() or 1)


def _call_each(work: Callable[..., Result], calls: Sequence[tuple[Any, ...]]) -> list[Result]:
    return list(starmap(work, calls))


def call_each(
    work: Callable[..., Result],
    calls: Sequence[tuple[Any, ...]],
    *,
    renew: Callable[[], Sequence[tuple[Any, ...]]] | None = None,
) -> list[Result]:
    """Return ``work(*call)`` for every call, in order.

    Large batches run in other processes, so ``work`` has to be picklable. The
    first error it raises is raised here. A worker that dies says nothing about
    the files, so this process then makes every call again. Work that changes
    what its calls describe needs ``renew``, which returns the calls to make
    after such a loss. No worker is left running by then.
    """
    workers = worker_count(len(calls))
    if workers == 1:
        return _call_each(work, calls)
    size = -(-len(calls) // (workers * PARTS_PER_WORKER))
    parts = [calls[start : start + size] for start in range(0, len(calls), size)]
    try:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            return list(chain.from_iterable(pool.map(partial(_call_each, work), parts)))
    except BrokenProcessPool:
        return _call_each(work, calls if renew is None else renew())
