"""Additive workspace verification indexes use the existing schema owner."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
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


def _repair(root: Path) -> bool:
    return schema.restore_missing_workspace_fix_verification_indexes(guard_home=root, store_path=root / "guard.db")


def test_recovered_store_repairs_only_absent_indexes_without_reinitializing(tmp_path: Path) -> None:
    path = tmp_path / "guard.db"
    with closing(sqlite3.connect(path)) as connection, connection:
        _old_schema(connection)
        connection.execute("create table unrelated (value text)")
        connection.execute("insert into unrelated values ('stay')")
        old = dict(connection.execute("select name, sql from sqlite_schema where sql is not null"))
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(_repair, (tmp_path, tmp_path))) == [True, True]
    with closing(sqlite3.connect(path)) as connection:
        actual = dict(connection.execute("select name, sql from sqlite_schema where sql is not null"))
        assert {name: actual[name] for name in old} == old
        assert set(actual) - set(old) == {
            "workspace_assessment_verify_newest",
            "workspace_fix_proposals_verify_eligible",
        }
        assert list(connection.execute("select * from unrelated")) == [("stay",)]
        assert list(connection.execute("select applied_at from schema_migrations order by version")) == [
            ("old",),
            ("old",),
        ]


@pytest.mark.parametrize("name", ["workspace_fix_proposals_verify_eligible", "WORKSPACE_FIX_PROPOSALS_VERIFY_ELIGIBLE"])
def test_repair_rejects_wrong_named_index_without_partial_ddl(tmp_path: Path, name: str) -> None:
    path = tmp_path / "guard.db"
    with closing(sqlite3.connect(path)) as connection, connection:
        _old_schema(connection)
        connection.execute(f"create index {name} on workspace_fix_proposals (proposal_id)")
        before = list(connection.execute("select name, sql from sqlite_schema order by name"))
    assert not _repair(tmp_path)
    with closing(sqlite3.connect(path)) as connection:
        assert list(connection.execute("select name, sql from sqlite_schema order by name")) == before


def test_repair_never_creates_a_store(tmp_path: Path) -> None:
    assert not _repair(tmp_path)
    assert not (tmp_path / "guard.db").exists()


def test_repair_rolls_back_ddl_if_identity_changes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "guard.db"
    with closing(sqlite3.connect(path)) as connection, connection:
        _old_schema(connection)
        before = list(connection.execute("select name, sql from sqlite_schema order by name"))
    identity = schema._store_identity(path)
    seen = iter([identity, identity, (identity[0], identity[1] + 1)])
    monkeypatch.setattr(schema, "_store_identity", lambda _path: next(seen))
    assert not _repair(tmp_path)
    with closing(sqlite3.connect(path)) as connection:
        assert list(connection.execute("select name, sql from sqlite_schema order by name")) == before


def test_repair_refuses_a_different_store_path(tmp_path: Path) -> None:
    other = tmp_path / "other"
    other.mkdir()
    path = other / "guard.db"
    with closing(sqlite3.connect(path)) as connection:
        _old_schema(connection)
    assert not schema.restore_missing_workspace_fix_verification_indexes(guard_home=tmp_path, store_path=path)
    with closing(sqlite3.connect(path)) as connection:
        assert not schema.workspace_fix_verification_schema_is_current(connection)
