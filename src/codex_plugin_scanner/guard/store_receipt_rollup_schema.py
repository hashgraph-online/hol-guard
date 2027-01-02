"""SQLite schema for receipt rollup tables (rows are owned by the resident)."""

from __future__ import annotations

import sqlite3

from .store_structural_sql import schema_sql as _schema_sql


def receipt_rollup_schema_statements() -> list[str]:
    return [
        _schema_sql("RECEIPT_ROLLUP_0"),
        _schema_sql("RECEIPT_ROLLUP_1"),
        _schema_sql("RECEIPT_ROLLUP_2"),
        _schema_sql("RECEIPT_ROLLUP_3"),
        _schema_sql("RECEIPT_ROLLUP_4"),
        "drop trigger if exists receipt_rollup_approval_update_dirty",
        _schema_sql("RECEIPT_ROLLUP_6"),
        _schema_sql("RECEIPT_ROLLUP_7"),
        _schema_sql("RECEIPT_ROLLUP_8"),
        _schema_sql("RECEIPT_ROLLUP_9"),
        _schema_sql("RECEIPT_ROLLUP_10"),
        _schema_sql("RECEIPT_ROLLUP_11"),
        _schema_sql("RECEIPT_ROLLUP_12"),
        _schema_sql("RECEIPT_ROLLUP_13"),
    ]


def receipt_rollup_index_statements() -> list[str]:
    return [
        _schema_sql("RECEIPT_ROLLUP_INDEXES_0"),
        _schema_sql("RECEIPT_ROLLUP_INDEXES_1"),
        _schema_sql("RECEIPT_ROLLUP_INDEXES_2"),
        (_schema_sql("RECEIPT_ROLLUP_INDEXES_3")),
    ]


RECEIPT_ROLLUP_REBUILD_PENDING_KEY = "receipt_rollups_rebuild_pending"


def request_receipt_rollup_rebuild(connection: sqlite3.Connection, requested_at: str) -> None:
    """Ask the resident to rebuild every receipt rollup before its next delta or total read."""

    connection.execute(
        """
        insert into sync_state (state_key, payload_json, updated_at) values (?, '{}', ?)
        on conflict(state_key) do update set updated_at = excluded.updated_at
        """,
        (RECEIPT_ROLLUP_REBUILD_PENDING_KEY, requested_at),
    )
