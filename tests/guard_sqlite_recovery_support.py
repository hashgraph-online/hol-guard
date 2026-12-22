"""Shared reads for the SQLite failure containment tests."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path
from typing import TYPE_CHECKING

from codex_plugin_scanner.guard import store_connection_schema
from codex_plugin_scanner.guard.sqlite_connection_cache import close_idle_store_connections
from codex_plugin_scanner.guard.store import GuardStore

if TYPE_CHECKING:
    import pytest


def use_legacy_recovery(monkeypatch: pytest.MonkeyPatch) -> None:
    """Simulate a runtime without the native quarantine operation."""
    monkeypatch.setattr(store_connection_schema, "recover_sqlite_store_natively", lambda *_args: (False, None))


def read_runtime_row(store: GuardStore) -> object:
    """Read one row through the Python connection, which owns SQLite recovery."""
    with store._connect() as connection:  # pyright: ignore[reportPrivateUsage]
        return connection.execute("select session_id from guard_runtime_state where state_key = 'runtime'").fetchone()


def quarantined_databases(guard_home: Path) -> list[Path]:
    return sorted(path for path in guard_home.glob("guard.db.corrupt-*") if not path.name.endswith(".forensics.json"))


def damage_unrelated_table(path: Path) -> None:
    """Damage a fixture table while leaving the tables used for salvage readable."""
    close_idle_store_connections()
    with closing(sqlite3.connect(path)) as connection:
        connection.execute("create table recovery_fixture (value integer)")
        page_size = connection.execute("pragma page_size").fetchone()[0]
        root_page = connection.execute("select rootpage from sqlite_schema where name = 'recovery_fixture'").fetchone()[
            0
        ]
        checkpoint = connection.execute("pragma wal_checkpoint(truncate)").fetchone()
        assert checkpoint is not None and checkpoint[0] == 0
    with path.open("r+b") as database:
        database.seek((root_page - 1) * page_size)
        database.write(b"\x00")
