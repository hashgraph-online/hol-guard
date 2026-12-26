"""Run one numbered shard of the native gates out of a single collection.

Load with ``-p tests.native_gate_shard``. Every pytest-xdist worker keeps the
same part, one in ``SHARD_COUNT``, of each parametrized test before pytest builds the
cases, and of the remaining tests afterwards, so the shards are disjoint and
together cover the whole gate. Building all of the gate's cases in every worker
of every shard, only to drop nearly all of them, took most of a minute.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Generator, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Final, TypeVar

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable

# Far below the real count. An empty or truncated entry-on pass must not go green.
MINIMUM_ENTRY_ON_ROWS: Final = 1000
ENTRY_ON_FILE: Final = "test_guard_benign_gate_entry_on.py::"
# Failure breadcrumbs name a line of this file; see tests/native_gate_failure_reporter.py.
SHARD_LISTING: Final = "gate-shard.txt"
# This shard also starts the real Linux box, which takes half as long as its cases.
HALF_SHARE: Final = 1

_Item = TypeVar("_Item")


def _turns(index: int, count: int) -> list[int]:
    """Deal the cases in rounds of two for every shard, but one for HALF_SHARE."""
    if not 0 <= index < count:
        raise ValueError(f"shard {index} is outside a gate of {count} shards")
    return [*range(count), *(shard for shard in range(count) if shard != HALF_SHARE or count == 1)]


def select(items: Sequence[_Item], index: int, count: int, name: Callable[[_Item], str], start: int = 0) -> list[_Item]:
    """Return this shard's items in one order that every worker and shard shares."""
    turns = _turns(index, count)
    ordered = sorted(items, key=name)
    return [item for position, item in enumerate(ordered, start) if turns[position % len(turns)] == index]


def first_turn(test: str) -> int:
    """Start each test at another shard, so small tests do not all land in the first ones."""
    return int.from_bytes(hashlib.sha256(test.encode()).digest()[:4], "big")


class _Trimmed:
    """What the shard did to the parametrized tests while pytest collected them."""

    def __init__(self) -> None:
        self.entry_on_rows = 0
        self.tests: set[str] = set()
        self.unselected: set[str] = set()


_TRIMMED: Final = pytest.StashKey[_Trimmed]()


def _environment() -> tuple[int, int]:
    return int(os.environ["SHARD_INDEX"]), int(os.environ["SHARD_COUNT"])


def pytest_configure(config: pytest.Config) -> None:
    config.stash[_TRIMMED] = _Trimmed()


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_generate_tests(metafunc: pytest.Metafunc) -> Generator[None, None, None]:
    yield
    calls = metafunc._calls
    if not calls:
        return
    index, count = _environment()
    trimmed = metafunc.config.stash[_TRIMMED]
    test = metafunc.definition.nodeid
    if ENTRY_ON_FILE in test:
        trimmed.entry_on_rows += len(calls)
    trimmed.tests.add(test)
    selected = select(calls, index, count, lambda call: call.id, first_turn(test))
    if not selected:
        # Without any call pytest would run the bare function. Leave one case
        # and drop it again as soon as the collection is complete.
        trimmed.unselected.add(test)
        selected = calls[:1]
    calls[:] = selected


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    index, count = _environment()
    trimmed = config.stash[_TRIMMED]

    def test(item: pytest.Item) -> str:
        # Collection names a parametrized case "<test>[<case>]".
        name = getattr(item, "originalname", None) or item.name
        return f"{item.parent.nodeid}::{name}" if item.parent else item.nodeid

    cases = [item for item in items if test(item) in trimmed.tests]
    plain = [item for item in items if test(item) not in trimmed.tests]
    rows = trimmed.entry_on_rows + sum(ENTRY_ON_FILE in item.nodeid for item in plain)
    if rows <= MINIMUM_ENTRY_ON_ROWS:
        raise pytest.UsageError(f"the entry-on pass collected only {rows} rows")
    selected = [item for item in cases if test(item) not in trimmed.unselected]
    selected += select(plain, index, count, lambda item: item.nodeid)
    selected.sort(key=lambda item: item.nodeid)
    if not selected:
        raise pytest.UsageError(f"gate shard {index} of {count} is empty")
    if os.environ.get("PYTEST_XDIST_WORKER", "gw0") == "gw0":
        listing = "".join(f"{item.nodeid}\n" for item in selected)
        Path(config.rootpath, SHARD_LISTING).write_text(listing, encoding="utf-8", errors="surrogatepass")
    items[:] = selected
