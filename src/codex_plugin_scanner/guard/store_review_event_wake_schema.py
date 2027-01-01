"""Durable mutation generation for process-local Review outbox wake hints."""

from __future__ import annotations

import sqlite3

from .store_structural_sql import schema_sql as _schema_sql


def review_event_wake_schema_statements() -> tuple[str, ...]:
    """Return schema objects that count every committed outbox row mutation."""
    return (
        _schema_sql("APPROVAL_OUTBOX_7"),
        """
        insert or ignore into guard_review_outbox_wake_state (singleton, generation)
        values (1, 0)
        """,
        _row_generation_trigger("insert"),
        _update_generation_trigger(),
        _row_generation_trigger("delete"),
    )


def review_event_outbox_generation(connection: sqlite3.Connection) -> int:
    """Return the durable outbox mutation generation, or zero before setup."""
    table = connection.execute(
        "select 1 from sqlite_master where type = 'table' and name = 'guard_review_outbox_wake_state'"
    ).fetchone()
    if table is None:
        return 0
    row = connection.execute("select generation from guard_review_outbox_wake_state where singleton = 1").fetchone()
    return int(row[0]) if row is not None else 0


def _row_generation_trigger(operation: str) -> str:
    return f"""
        create trigger if not exists guard_review_outbox_wake_after_{operation}
        after {operation} on guard_review_outbox_events
        begin
          update guard_review_outbox_wake_state
          set generation = generation + 1 where singleton = 1;
        end
    """


def _update_generation_trigger() -> str:
    return _schema_sql("APPROVAL_OUTBOX_10")


__all__ = ["review_event_outbox_generation", "review_event_wake_schema_statements"]
