"""Additive workspace verification indexes use the existing schema owner."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import store_workspace_assessment_schema as schema


def _old_schema(connection: sqlite3.Connection) -> None:
    connection.execute("create table schema_migrations (version integer primary key, applied_at text)")
    for statement in (*schema._STATEMENTS[:-1], *schema._FIX_PROPOSAL_STATEMENTS[:-1]):
        connection.execute(statement)
    connection.executemany(
        "insert into schema_migrations values (?, 'old')",
        [(schema.WORKSPACE_ASSESSMENT_MIGRATION_VERSION,), (schema.WORKSPACE_FIX_PROPOSAL_MIGRATION_VERSION,)],
    )
    connection.commit()


def _upgrade(connection: sqlite3.Connection) -> None:
    schema.ensure_workspace_assessment_schema(connection, applied_at="new")
    schema.ensure_workspace_fix_proposal_schema(connection, applied_at="new")


def test_old_schema_upgrades_once_and_preserves_old_versions(tmp_path: Path) -> None:
    path = tmp_path / "synthetic.db"
    first = sqlite3.connect(path)
    second = sqlite3.connect(path)
    try:
        _old_schema(first)
        assert not schema.workspace_fix_verification_schema_is_current(first)
        assert not schema.workspace_fix_verification_schema_is_current(second)
        old_objects = dict(first.execute("select name, sql from sqlite_schema where sql is not null"))
        _upgrade(first)
        assert schema.workspace_fix_verification_schema_is_current(second)
        # A second initializer under the existing migration lock is idempotent.
        _upgrade(second)
        assert schema.workspace_fix_verification_schema_is_current(first)
        assert list(first.execute("select applied_at from schema_migrations order by version")) == [("old",), ("old",)]
        actual = dict(first.execute("select name, sql from sqlite_schema where sql is not null"))
        assert {name: actual[name] for name in old_objects} == old_objects
        assert set(actual) - old_objects.keys() == {
            "workspace_assessment_verify_newest",
            "workspace_fix_proposals_verify_eligible",
        }
    finally:
        second.close()
        first.close()


@pytest.mark.parametrize(
    "predicate", ["state IN ('applied', 'still_present', 'rejected')", "state IN ('APPLIED', 'still_present')"]
)
def test_wrong_partial_index_is_never_blessed_or_recreated(predicate: str) -> None:
    connection = sqlite3.connect(":memory:")
    try:
        _old_schema(connection)
        connection.execute(
            "create index workspace_fix_proposals_verify_eligible "
            "on workspace_fix_proposals (codebase_key, worktree_key, proposal_id) where " + predicate
        )
        wrong_sql = connection.execute(
            "select sql from sqlite_schema where name = 'workspace_fix_proposals_verify_eligible'"
        ).fetchone()
        assert not schema.workspace_fix_verification_schema_is_current(connection)
        with pytest.raises(RuntimeError):
            _upgrade(connection)
        assert not schema.workspace_fix_verification_schema_is_current(connection)
        assert (
            connection.execute(
                "select sql from sqlite_schema where name = 'workspace_fix_proposals_verify_eligible'"
            ).fetchone()
            == wrong_sql
        )
    finally:
        connection.close()
