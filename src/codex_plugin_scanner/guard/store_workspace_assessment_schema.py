"""Storage for background workspace assessments.

One state row per admitted worktree carries its dirty generation; one run row
per assessment attempt carries the snapshot it was bound to, its lease and its
bounded result. A worktree watched only because a harness install registered
it is marked, so its admission ends with the install. An ended admission is
marked too, and its runs, findings and fix proposals stay. Customer source never
lands here: findings hold package coordinates and rule identifiers only. A fix proposal row binds one reviewed
manifest edit to the snapshot it was prepared against; it holds a bounded
diff of the edit and the byte offsets to apply it, never the manifest itself.
"""

from __future__ import annotations

import sqlite3
import stat
import time
from contextlib import closing
from pathlib import Path
from typing import Final

from .store_command_activity_schema import _validate_schema_object_sql
from .store_structural_sql import schema_sql as _schema_sql

WORKSPACE_ASSESSMENT_MIGRATION_VERSION: Final = 33
WORKSPACE_FIX_PROPOSAL_MIGRATION_VERSION: Final = 34

MAX_COVERAGE_JSON_BYTES: Final = 16 * 1024
MAX_FINDINGS_JSON_BYTES: Final = 256 * 1024
MAX_FINDINGS: Final = 500
# Leave room under the column bound for the list brackets and separators.
FINDINGS_BYTE_BUDGET: Final = MAX_FINDINGS_JSON_BYTES - 1024
MAX_FIX_DIFF_BYTES: Final = 64 * 1024
MAX_FIX_EDITS_JSON_BYTES: Final = 16 * 1024

_VERIFY_RUN_INDEX: Final = _schema_sql("WORKSPACE_WORKFLOW_WORKSPACE_8")
_VERIFY_PROPOSAL_INDEX: Final = _schema_sql("WORKSPACE_WORKFLOW_FIX_2")


_STATEMENTS: Final = (
    _schema_sql("WORKSPACE_WORKFLOW_WORKSPACE_0"),
    _schema_sql("WORKSPACE_WORKFLOW_WORKSPACE_1"),
    _schema_sql("WORKSPACE_WORKFLOW_WORKSPACE_2"),
    _schema_sql("WORKSPACE_WORKFLOW_WORKSPACE_3"),
    _schema_sql("WORKSPACE_WORKFLOW_WORKSPACE_4"),
    _schema_sql("WORKSPACE_WORKFLOW_WORKSPACE_5"),
    _schema_sql("WORKSPACE_WORKFLOW_WORKSPACE_6"),
    _schema_sql("WORKSPACE_WORKFLOW_WORKSPACE_7"),
    _VERIFY_RUN_INDEX,
)

_FIX_PROPOSAL_STATEMENTS: Final = (
    _schema_sql("WORKSPACE_WORKFLOW_FIX_0"),
    _schema_sql("WORKSPACE_WORKFLOW_FIX_1"),
    _VERIFY_PROPOSAL_INDEX,
)


def _canonical_index_sql(value: str) -> str:
    # Preserve the case of quoted state literals (SQLite compares them as
    # data); only DDL spelling and whitespace are case-insensitive.
    return "'".join(
        part if index % 2 else part.lower() for index, part in enumerate(" ".join(value.split()).split("'"))
    )


def _verification_index_matches(connection: sqlite3.Connection, name: str, statement: str) -> bool:
    row = connection.execute("select sql from sqlite_schema where type = 'index' and name = ?", (name,)).fetchone()
    return bool(
        row
        and isinstance(row[0], str)
        and _canonical_index_sql(row[0]) == _canonical_index_sql(statement.replace(" IF NOT EXISTS", "", 1))
    )


def workspace_fix_verification_schema_is_current(connection: sqlite3.Connection) -> bool:
    """Require both exact additive indexes before the existing schema fast path."""
    return _verification_index_matches(connection, "workspace_assessment_verify_newest", _VERIFY_RUN_INDEX) and (
        _verification_index_matches(connection, "workspace_fix_proposals_verify_eligible", _VERIFY_PROPOSAL_INDEX)
    )


def _store_identity(path: Path) -> tuple[int, int]:
    metadata = path.lstat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or getattr(metadata, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        or not metadata.st_ino
    ):
        raise OSError("Guard store is not a stable regular file")
    return metadata.st_dev, metadata.st_ino


def _repair_verification_indexes(connection: sqlite3.Connection) -> None:
    # This is a single schema-only transaction, not a general store
    # initializer; the old migration records and all rows stay untouched.
    versions = connection.execute(
        "select version from schema_migrations where version in (?, ?) order by version",
        (WORKSPACE_ASSESSMENT_MIGRATION_VERSION, WORKSPACE_FIX_PROPOSAL_MIGRATION_VERSION),
    ).fetchall()
    if versions != [(WORKSPACE_ASSESSMENT_MIGRATION_VERSION,), (WORKSPACE_FIX_PROPOSAL_MIGRATION_VERSION,)]:
        raise RuntimeError("incompatible workspace verification schema version")
    _validate_schema_object_sql(connection, _STATEMENTS[:-1], family_label="workspace assessment ", allow_unique=True)
    _validate_schema_object_sql(connection, _FIX_PROPOSAL_STATEMENTS[:-1], family_label="workspace fix proposal ")
    missing = []
    for name, statement in (
        ("workspace_assessment_verify_newest", _VERIFY_RUN_INDEX),
        ("workspace_fix_proposals_verify_eligible", _VERIFY_PROPOSAL_INDEX),
    ):
        row = connection.execute("select name from sqlite_schema where name = ? collate nocase", (name,)).fetchone()
        if row is None:
            missing.append(statement)
        elif row[0] != name or not _verification_index_matches(connection, name, statement):
            raise RuntimeError("incompatible workspace verification index")
    for statement in missing:
        connection.execute(statement)
    if not workspace_fix_verification_schema_is_current(connection):
        raise RuntimeError("incomplete workspace verification schema")


class _SchemaRepairContendedError(TimeoutError):
    """The optional schema lock was genuinely contended."""


def restore_missing_workspace_fix_verification_indexes(
    *, guard_home: Path, store_path: Path, try_only: bool = False
) -> bool | None:
    """Restore just the two indexes; None means an optional repair could not acquire a lock."""
    from . import store_storage_gate
    from .advisory_lock_handoff import hold_advisory_file_lock
    from .sqlite_deadline_connection import DeadlineConnection, connect_sqlite_with_deadline
    from .sqlite_errors import sqlite_error_is_busy_locked
    from .sqlite_tuning import sqlite_connect_timeout_seconds, sqlite_operation_deadline

    timeout = sqlite_connect_timeout_seconds()
    if timeout <= 0 or not guard_home.is_absolute() or not store_path.is_absolute():
        return False
    try:
        home = guard_home.resolve(strict=True)
        path = home / "guard.db"
        if store_path.name != path.name or store_path.parent.resolve(strict=True) != home:
            return False
        gate = (
            store_storage_gate.try_hold_storage_gate(home, exclusive=False, strict_contention=True)
            if try_only
            else store_storage_gate.hold_storage_gate(home, exclusive=False)
        )
        with (
            sqlite_operation_deadline(time.monotonic() + timeout),
            hold_advisory_file_lock(
                path=home / "schema-migration.lock",
                timeout_seconds=0.0 if try_only else timeout,
                poll_seconds=0.0 if try_only else 0.05,
                timeout_message="Timed out waiting for the Guard schema migration lock.",
                timeout_error=_SchemaRepairContendedError if try_only else TimeoutError,
                strict_contention=try_only,
            ),
            gate as acquired,
        ):
            if try_only and not acquired:
                return None
            # The existing storage gate excludes a legitimate recovery or
            # replacement while this non-creating connection is in use.
            identity = _store_identity(path)
            uri = path.as_uri() + "?mode=rw"
            # A listing can read committed rows while a WAL writer is busy.
            # Retain the existing operation deadline, but never wait for a
            # writer on an opportunistic repair (including DDL and commit).
            opener = (
                sqlite3.connect(uri, timeout=0, uri=True, factory=DeadlineConnection)
                if try_only
                else connect_sqlite_with_deadline(uri, timeout_seconds=timeout, uri=True)
            )
            with closing(opener) as connection, connection:
                if _store_identity(path) != identity:
                    return False
                connection.execute("BEGIN IMMEDIATE")
                _repair_verification_indexes(connection)
                if _store_identity(path) != identity:
                    raise OSError("Guard store identity changed during schema repair")
            return _store_identity(path) == identity
    except _SchemaRepairContendedError:
        return None
    except sqlite3.DatabaseError as error:
        # Only a genuine SQLite lock/busy error earns the optional deferral.
        # Preserve the old refusal for I/O, corruption and incompatible schemas.
        return None if try_only and sqlite_error_is_busy_locked(error) else False
    except (OSError, RuntimeError):
        # Refuse malformed schema or a replacement; no proposal write ran.
        return False


def ensure_workspace_assessment_schema(connection: sqlite3.Connection, *, applied_at: str) -> None:
    connection.execute("savepoint workspace_assessment_schema_v1")
    try:
        for statement in _STATEMENTS:
            connection.execute(statement)
        _validate_schema_object_sql(connection, _STATEMENTS, family_label="workspace assessment ", allow_unique=True)
        if not _verification_index_matches(connection, "workspace_assessment_verify_newest", _VERIFY_RUN_INDEX):
            raise RuntimeError("incompatible workspace assessment verification index")
        connection.execute(
            "insert or ignore into schema_migrations (version, applied_at) values (?, ?)",
            (WORKSPACE_ASSESSMENT_MIGRATION_VERSION, applied_at),
        )
    except BaseException:
        connection.execute("rollback to workspace_assessment_schema_v1")
        connection.execute("release workspace_assessment_schema_v1")
        raise
    connection.execute("release workspace_assessment_schema_v1")


def ensure_workspace_fix_proposal_schema(connection: sqlite3.Connection, *, applied_at: str) -> None:
    connection.execute("savepoint workspace_fix_proposal_schema_v1")
    try:
        for statement in _FIX_PROPOSAL_STATEMENTS:
            connection.execute(statement)
        _validate_schema_object_sql(connection, _FIX_PROPOSAL_STATEMENTS, family_label="workspace fix proposal ")
        if not _verification_index_matches(
            connection, "workspace_fix_proposals_verify_eligible", _VERIFY_PROPOSAL_INDEX
        ):
            raise RuntimeError("incompatible workspace fix proposal verification index")
        connection.execute(
            "insert or ignore into schema_migrations (version, applied_at) values (?, ?)",
            (WORKSPACE_FIX_PROPOSAL_MIGRATION_VERSION, applied_at),
        )
    except BaseException:
        connection.execute("rollback to workspace_fix_proposal_schema_v1")
        connection.execute("release workspace_fix_proposal_schema_v1")
        raise
    connection.execute("release workspace_fix_proposal_schema_v1")


__all__ = [
    "FINDINGS_BYTE_BUDGET",
    "MAX_COVERAGE_JSON_BYTES",
    "MAX_FINDINGS",
    "MAX_FINDINGS_JSON_BYTES",
    "MAX_FIX_DIFF_BYTES",
    "MAX_FIX_EDITS_JSON_BYTES",
    "WORKSPACE_ASSESSMENT_MIGRATION_VERSION",
    "WORKSPACE_FIX_PROPOSAL_MIGRATION_VERSION",
    "ensure_workspace_assessment_schema",
    "ensure_workspace_fix_proposal_schema",
    "restore_missing_workspace_fix_verification_indexes",
    "workspace_fix_verification_schema_is_current",
]
