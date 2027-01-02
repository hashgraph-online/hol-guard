"""Schema migration for privacy-safe command activity evidence."""

# pyright: reportUnusedCallResult=false

from __future__ import annotations

import re
import sqlite3
from typing import cast

from .store_structural_sql import schema_sql as _schema_sql

COMMAND_ACTIVITY_SCHEMA_MIGRATION_VERSION = 10


def command_activity_schema_statements() -> tuple[str, ...]:
    return (
        _schema_sql("COMMAND_ACTIVITY_MAIN_0"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_1"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_2"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_3"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_4"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_5"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_6"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_7"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_8"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_9"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_10"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_11"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_12"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_13"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_14"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_15"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_16"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_17"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_18"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_19"),
        _schema_sql("COMMAND_ACTIVITY_MAIN_20"),
    )


def ensure_command_activity_schema(connection: sqlite3.Connection, *, applied_at: str) -> None:
    """Apply and version the complete v1 schema as one crash-safe migration."""

    connection.execute("savepoint command_activity_schema_v1")
    try:
        for statement in command_activity_schema_statements():
            connection.execute(statement)
        _validate_command_activity_schema(connection, command_activity_schema_statements())
        connection.execute(
            "insert or ignore into schema_migrations (version, applied_at) values (?, ?)",
            (COMMAND_ACTIVITY_SCHEMA_MIGRATION_VERSION, applied_at),
        )
    except BaseException:
        connection.execute("rollback to command_activity_schema_v1")
        connection.execute("release command_activity_schema_v1")
        raise
    connection.execute("release command_activity_schema_v1")


def _validate_command_activity_schema(
    connection: sqlite3.Connection,
    statements: tuple[str, ...],
) -> None:
    expected_columns = {
        "command_activity": {
            "activity_id",
            "occurred_at",
            "harness",
            "hook_phase",
            "execution_status",
            "proof_level",
            "policy_action",
            "decision_reason_code",
            "controlling_rule_id",
            "parse_confidence",
            "uncertainty_class",
            "match_count",
            "prompted",
            "approval_reuse_status",
            "receipt_link_status",
            "receipt_id",
            "evaluation_latency_bucket",
            "persistence_latency_bucket",
            "schema_version",
        },
        "command_activity_matches": {
            "activity_id",
            "ordinal",
            "extension_id",
            "extension_version",
            "rule_id",
            "rule_version",
            "match_class",
            "severity",
            "default_floor",
            "safe_variant_id",
            "schema_version",
        },
        "command_activity_match_effects": {"activity_id", "ordinal", "effect_class"},
        "command_activity_correlations": {"activity_id", "kind", "harness", "key_id", "digest"},
        "command_activity_daily_totals": {"day", "total"},
        "command_activity_daily_rollups": {"day", "dimension", "dimension_value", "count"},
    }
    expected_primary_keys = {
        "command_activity": ("activity_id",),
        "command_activity_matches": ("activity_id", "ordinal"),
        "command_activity_match_effects": ("activity_id", "ordinal", "effect_class"),
        "command_activity_correlations": ("activity_id", "kind"),
        "command_activity_daily_totals": ("day",),
        "command_activity_daily_rollups": ("day", "dimension", "dimension_value"),
    }
    for table, expected in expected_columns.items():
        rows = cast(
            list[tuple[int, str, str, int, object | None, int]],
            connection.execute(f"pragma table_info({table})").fetchall(),
        )
        actual = {str(row[1]) for row in rows}
        if actual != expected:
            raise RuntimeError(f"incompatible {table} schema")
        primary_key = tuple(str(row[1]) for row in sorted(rows, key=lambda item: int(item[5])) if int(row[5]) > 0)
        if primary_key != expected_primary_keys[table]:
            raise RuntimeError(f"incompatible {table} primary key")
    expected_indexes = {
        "idx_command_activity_occurred_at": ("command_activity", ("occurred_at", "activity_id"), 0, 0),
        "idx_command_activity_harness_occurred_at": (
            "command_activity",
            ("harness", "occurred_at", "activity_id"),
            0,
            0,
        ),
        "idx_command_activity_match_rule": (
            "command_activity_matches",
            ("rule_id", "activity_id"),
            0,
            0,
        ),
        "idx_command_activity_match_extension": (
            "command_activity_matches",
            ("extension_id", "activity_id"),
            0,
            0,
        ),
        "idx_command_activity_correlation_lookup": (
            "command_activity_correlations",
            ("kind", "harness", "key_id", "digest"),
            0,
            0,
        ),
        "idx_command_activity_request_correlation_unique": (
            "command_activity_correlations",
            ("harness", "key_id", "digest"),
            1,
            1,
        ),
    }
    actual_indexes: dict[str, tuple[str, tuple[str, ...], int, int]] = {}
    for table in ("command_activity", "command_activity_matches", "command_activity_correlations"):
        rows = cast(
            list[tuple[int, str, int, str, int]],
            connection.execute(f"pragma index_list({table})").fetchall(),
        )
        for _, name, unique, _, partial in rows:
            columns = cast(
                list[tuple[int, int, str]],
                connection.execute(f"pragma index_info({name})").fetchall(),
            )
            actual_indexes[name] = (table, tuple(row[2] for row in columns), unique, partial)
    for name, expected in expected_indexes.items():
        if actual_indexes.get(name) != expected:
            raise RuntimeError(f"incompatible command activity index: {name}")
    _validate_schema_object_sql(connection, statements, allow_unique=True)


def _validate_schema_object_sql(
    connection: sqlite3.Connection,
    statements: tuple[str, ...],
    *,
    family_label: str = "",
    allow_unique: bool = False,
) -> None:
    unique_prefix = "(?:unique )?" if allow_unique else ""
    expected: dict[str, str] = {}
    for statement in statements:
        canonical = _canonical_sql(statement)
        match = re.match(rf"create {unique_prefix}(?:table|index|trigger) if not exists ([a-z0-9_]+)", canonical)
        if match is None:
            raise RuntimeError(f"unrecognized command activity {family_label}schema statement")
        expected[match.group(1)] = canonical.replace(" if not exists", "", 1)
    placeholders = ", ".join("?" for _ in expected)
    rows = cast(
        list[tuple[str, str]],
        connection.execute(
            f"select name, sql from sqlite_schema where name in ({placeholders})",
            tuple(expected),
        ).fetchall(),
    )
    actual = {name: _canonical_sql(sql) for name, sql in rows}
    for name, expected_sql in expected.items():
        if actual.get(name) != expected_sql:
            raise RuntimeError(f"incompatible command activity {family_label}schema object: {name}")


def _canonical_sql(value: str) -> str:
    return " ".join(value.strip().lower().split())
