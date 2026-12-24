"""Run one numbered shard of the native gates out of a single collection.

Load with ``-p tests.native_gate_shard``. Every pytest-xdist worker collects
the same gate files, sorts the node IDs and keeps every ``SHARD_COUNT``-th one,
so the shards are disjoint and together cover the whole gate. Listing the cases
in a separate run first, and then naming thousands of them on the command line,
collected the whole gate twice in every shard.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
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

_Item = TypeVar("_Item")


def select(items: Sequence[_Item], index: int, count: int, name: Callable[[_Item], str]) -> list[_Item]:
    """Return this shard's items in one order that every worker and shard shares."""
    if not 0 <= index < count:
        raise ValueError(f"shard {index} is outside a gate of {count} shards")
    return sorted(items, key=name)[index::count]


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    index, count = int(os.environ["SHARD_INDEX"]), int(os.environ["SHARD_COUNT"])
    rows = sum(ENTRY_ON_FILE in item.nodeid for item in items)
    if rows <= MINIMUM_ENTRY_ON_ROWS:
        raise pytest.UsageError(f"the entry-on pass collected only {rows} rows")
    selected = select(items, index, count, lambda item: item.nodeid)
    if not selected:
        raise pytest.UsageError(f"gate shard {index} of {count} is empty")
    if os.environ.get("PYTEST_XDIST_WORKER", "gw0") == "gw0":
        listing = "".join(f"{item.nodeid}\n" for item in selected)
        Path(config.rootpath, SHARD_LISTING).write_text(listing, encoding="utf-8", errors="surrogatepass")
    items[:] = selected
