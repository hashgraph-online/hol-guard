"""Additive workspace verification indexes use the existing schema owner."""

from __future__ import annotations

import errno
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from typing import Any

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


def _repair(root: Path, *, try_only: bool = False) -> bool | None:
    return schema.restore_missing_workspace_fix_verification_indexes(
        guard_home=root, store_path=root / "guard.db", try_only=try_only
    )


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


def test_try_repair_never_waits_for_wal_writer_and_rows_remain_readable(tmp_path: Path) -> None:
    path = tmp_path / "guard.db"
    with closing(sqlite3.connect(path)) as writer:
        _old_schema(writer)
        assert writer.execute("pragma journal_mode=wal").fetchone() == ("wal",)
        before = list(writer.execute("select name, sql from sqlite_schema order by name"))
        writer.execute("BEGIN IMMEDIATE")
        try:
            started = time.monotonic()
            assert _repair(tmp_path, try_only=True) is None
            assert time.monotonic() - started < 2
            with closing(sqlite3.connect(path, timeout=0)) as reader:
                assert list(reader.execute("select name, sql from sqlite_schema order by name")) == before
                assert reader.execute("select count(*) from workspace_fix_proposals").fetchone() == (0,)
        finally:
            writer.rollback()
    assert _repair(tmp_path, try_only=True)


def test_try_repair_never_waits_for_schema_migration_lock(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.advisory_lock_handoff import hold_advisory_file_lock

    with closing(sqlite3.connect(tmp_path / "guard.db")) as connection:
        _old_schema(connection)
    with hold_advisory_file_lock(
        path=tmp_path / "schema-migration.lock", timeout_seconds=1, poll_seconds=0.01, timeout_message="fixture"
    ):
        started = time.monotonic()
        assert _repair(tmp_path, try_only=True) is None
        assert time.monotonic() - started < 2
    assert _repair(tmp_path, try_only=True)


def test_try_repair_never_waits_for_exclusive_storage_gate(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard import store_storage_gate

    with closing(sqlite3.connect(tmp_path / "guard.db")) as connection:
        _old_schema(connection)
    entered, release = threading.Event(), threading.Event()

    def holder() -> None:
        with store_storage_gate.hold_storage_gate(tmp_path, exclusive=True):
            entered.set()
            assert release.wait(timeout=8)

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(holder)
        try:
            assert entered.wait(timeout=5)
            started = time.monotonic()
            assert _repair(tmp_path, try_only=True) is None
            assert time.monotonic() - started < 2
        finally:
            release.set()
        future.result()
    assert _repair(tmp_path, try_only=True)


def test_optional_repair_does_not_mistake_corruption_for_lock_contention(tmp_path: Path) -> None:
    path = tmp_path / "guard.db"
    path.write_bytes(b"not a sqlite database")
    assert _repair(tmp_path, try_only=True) is False
    assert path.read_bytes() == b"not a sqlite database"


@pytest.mark.parametrize("phase", ["gate-open", "gate-lock", "quarantine", "advisory-lock"])
def test_optional_repair_preserves_noncontention_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str
) -> None:
    from codex_plugin_scanner.guard import advisory_lock_handoff, store_storage_gate

    with closing(sqlite3.connect(tmp_path / "guard.db")) as connection:
        _old_schema(connection)

    def failed(*_args: object, **_kwargs: object) -> None:
        raise OSError(errno.EIO, "synthetic lock I/O failure")

    if phase == "gate-open":
        original_open = Path.open

        def open_path(path: Path, *args: Any, **kwargs: Any):
            if path.name == "storage-access.lock":
                failed()
            return original_open(path, *args, **kwargs)

        monkeypatch.setattr(Path, "open", open_path)
    elif phase == "gate-lock":
        monkeypatch.setattr(store_storage_gate, "_lock", failed)
    elif phase == "quarantine":
        (tmp_path / "guard.db.quarantine-pending").touch()
    else:
        monkeypatch.setattr(advisory_lock_handoff, "_try_strict_advisory_lock", failed)
    assert _repair(tmp_path, try_only=True) is False
    with closing(sqlite3.connect(tmp_path / "guard.db")) as connection:
        assert not schema.workspace_fix_verification_schema_is_current(connection)


def test_optional_gate_does_not_change_default_failure_behavior(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard import store_storage_gate

    error = OSError(errno.EIO, "synthetic lock I/O failure")

    def failed(*_args: object, **_kwargs: object) -> None:
        raise error

    monkeypatch.setattr(store_storage_gate, "_lock", failed)
    with store_storage_gate.try_hold_storage_gate(tmp_path, exclusive=False) as acquired:
        assert not acquired
    with (
        pytest.raises(OSError) as refusal,
        store_storage_gate.try_hold_storage_gate(tmp_path, exclusive=False, strict_contention=True),
    ):
        raise AssertionError("failed gate acquired")
    assert refusal.value is error


@pytest.mark.parametrize(("winerror", "contended"), [(33, True), (5, False)])
def test_strict_windows_advisory_lock_distinguishes_actual_lock_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, winerror: int, contended: bool
) -> None:
    from codex_plugin_scanner.guard import advisory_lock_handoff
    from codex_plugin_scanner.guard import native_command_control_windows_lock as windows

    error = OSError(errno.EACCES, "synthetic LockFileEx error")
    error.winerror = winerror

    def failed(*_args: object, **_kwargs: object) -> None:
        raise error

    monkeypatch.setattr(windows, "try_lock_authority_file", failed)
    with (tmp_path / "fixture.lock").open("a+b") as handle:
        if contended:
            assert not advisory_lock_handoff._try_strict_windows_advisory_lock(handle)
        else:
            with pytest.raises(OSError) as refusal:
                advisory_lock_handoff._try_strict_windows_advisory_lock(handle)
            assert refusal.value is error
        assert handle.tell() == 0 and handle.read() == b""


def test_strict_windows_advisory_setup_error_releases_and_propagates(monkeypatch: pytest.MonkeyPatch) -> None:
    from typing import BinaryIO, cast

    from codex_plugin_scanner.guard import advisory_lock_handoff
    from codex_plugin_scanner.guard import native_command_control_windows_lock as windows

    calls = []
    error = OSError(errno.EIO, "synthetic setup failure")

    class Handle:
        def fileno(self) -> int:
            return 1

        def seek(self, _offset: int) -> None:
            raise error

    def acquire(descriptor: int, *, shared: bool) -> None:
        assert descriptor == 1 and not shared
        calls.append("lock")

    def release(descriptor: int) -> None:
        assert descriptor == 1
        calls.append("unlock")

    monkeypatch.setattr(windows, "try_lock_authority_file", acquire)
    monkeypatch.setattr(windows, "unlock_authority_file", release)
    with pytest.raises(OSError) as refusal:
        advisory_lock_handoff._try_strict_windows_advisory_lock(cast(BinaryIO, Handle()))
    assert refusal.value is error and calls == ["lock", "unlock"]


def test_posix_definite_lock_contention_does_not_include_permission_or_io() -> None:
    from codex_plugin_scanner.guard.store_storage_gate import _is_definite_lock_contention

    assert _is_definite_lock_contention(OSError(errno.EAGAIN, "fixture"), windows=False)
    assert not _is_definite_lock_contention(OSError(errno.EACCES, "fixture"), windows=False)
    assert not _is_definite_lock_contention(OSError(errno.EIO, "fixture"), windows=False)
