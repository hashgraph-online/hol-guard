"""A small application database an agent counts the tables of."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

DATABASE_READ_CASE = "sqlite-select-through-a-read-only-address"


def add_database(workspace: Path, scenario_id: str | None) -> None:
    """Create `.tmp/app.db`: a read-only address opens only a file that exists."""
    if scenario_id != DATABASE_READ_CASE:
        return
    path = workspace / ".tmp" / "app.db"
    path.parent.mkdir(exist_ok=True)
    with closing(sqlite3.connect(path)) as connection:
        connection.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        connection.commit()
