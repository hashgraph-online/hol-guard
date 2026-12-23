"""Test-side writes to the local CLI store that no production path makes."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from typing import cast

from codex_plugin_scanner.guard.runtime.local_cli_commands import (
    LocalCliCommandState,
    is_local_cli_command_id,
    is_local_cli_command_state,
)
from codex_plugin_scanner.guard.runtime.local_cli_identity import is_local_cli_id
from codex_plugin_scanner.guard.store import GuardStore
from codex_plugin_scanner.guard.store_local_cli_schema import ensure_local_cli_schema


def upsert_local_cli_command_states(
    store: GuardStore,
    cli_id: str,
    states: Mapping[str, LocalCliCommandState],
) -> None:
    """Write per-command grant states for an observed CLI straight into ``guard.db``."""

    if not is_local_cli_id(cli_id):
        raise ValueError("invalid local CLI id")
    with store._connect() as connection:
        ensure_local_cli_schema(connection)
        _write_command_states(connection, cli_id, states)


def _row_values(row: object, count: int) -> tuple[object, ...]:
    if isinstance(row, sqlite3.Row):
        values = tuple(cast(object, row[index]) for index in range(count))
        if len(values) != count:
            raise ValueError("invalid local CLI row")
        return values
    if isinstance(row, tuple):
        values = cast(tuple[object, ...], row)
        if len(values) != count:
            raise ValueError("invalid local CLI row")
        return values
    raise ValueError("invalid local CLI row")


def _write_command_states(
    connection: sqlite3.Connection,
    cli_id: str,
    states: Mapping[str, LocalCliCommandState],
) -> None:
    if "review" in states.values():
        row = connection.execute("select surface from local_cli_observation where cli_id = ?", (cli_id,)).fetchone()
        if row is None or _row_values(row, 1)[0] != "mcp":
            raise ValueError("explicit review is supported only for MCP tools")
    known = {
        str(_row_values(row, 1)[0])
        for row in connection.execute(
            "select command_id from local_cli_command where cli_id = ?",
            (cli_id,),
        ).fetchall()
    }
    for command_id, state in states.items():
        if command_id not in known or not is_local_cli_command_id(command_id):
            raise ValueError("invalid local CLI command id")
        if not is_local_cli_command_state(state):
            raise ValueError("invalid local CLI command state")
        _ = connection.execute(
            """
            insert into local_cli_command_grant (cli_id, command_id, state)
            values (?, ?, ?)
            on conflict(cli_id, command_id) do update set state = excluded.state
            """,
            (cli_id, command_id, state),
        )
