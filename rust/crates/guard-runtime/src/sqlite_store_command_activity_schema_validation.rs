//! Structural and canonical SQL checks for the command activity schema.

use super::runtime;
use crate::guard_store_db::StoreResult;
use rusqlite::{Connection, OptionalExtension};
use std::collections::BTreeSet;

pub(super) struct Table {
    name: &'static str,
    columns: &'static [&'static str],
    key: &'static [&'static str],
}

pub(super) const MAIN_TABLES: &[Table] = &[
    Table {
        name: "command_activity",
        columns: &[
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
        ],
        key: &["activity_id"],
    },
    Table {
        name: "command_activity_matches",
        columns: &[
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
        ],
        key: &["activity_id", "ordinal"],
    },
    Table {
        name: "command_activity_match_effects",
        columns: &["activity_id", "ordinal", "effect_class"],
        key: &["activity_id", "ordinal", "effect_class"],
    },
    Table {
        name: "command_activity_correlations",
        columns: &["activity_id", "kind", "harness", "key_id", "digest"],
        key: &["activity_id", "kind"],
    },
    Table {
        name: "command_activity_daily_totals",
        columns: &["day", "total"],
        key: &["day"],
    },
    Table {
        name: "command_activity_daily_rollups",
        columns: &["day", "dimension", "dimension_value", "count"],
        key: &["day", "dimension", "dimension_value"],
    },
];

pub(super) const HEALTH: Table = Table {
    name: "command_activity_health",
    columns: &[
        "singleton",
        "dropped_event_count",
        "persistence_error_count",
        "last_error_code",
        "last_error_at",
        "schema_version",
    ],
    key: &["singleton"],
};
pub(super) const HEALTH_ACTIVE: Table = Table {
    name: "command_activity_health_active",
    columns: &[
        "singleton",
        "command_error_active",
        "shadow_error_active",
        "maintenance_error_active",
    ],
    key: &["singleton"],
};

pub(super) const MAINTENANCE_TABLES: &[Table] = &[
    Table {
        name: "command_activity_rollup_membership",
        columns: &[
            "activity_id",
            "day",
            "occurred_at",
            "rolled_at",
            "detail_present",
        ],
        key: &["activity_id"],
    },
    Table {
        name: "command_activity_maintenance",
        columns: &[
            "singleton",
            "last_completed_day",
            "last_run_at",
            "detail_compaction_started_at",
            "rollup_backfill_cursor_occurred_at",
            "rollup_backfill_cursor_activity_id",
            "rollup_backfill_complete",
            "last_backfilled_rows",
            "last_detail_rows_deleted",
            "last_correlation_rows_deleted",
            "last_aggregate_rows_deleted",
            "schema_version",
        ],
        key: &["singleton"],
    },
    Table {
        name: "command_activity_rollup_pending",
        columns: &["activity_id", "occurred_at"],
        key: &["activity_id"],
    },
];

pub(super) const API_TABLES: &[Table] = &[
    Table {
        name: "command_activity_feedback",
        columns: &[
            "activity_id",
            "label",
            "created_at",
            "updated_at",
            "schema_version",
        ],
        key: &["activity_id"],
    },
    Table {
        name: "command_activity_invalidations",
        columns: &["sequence", "activity_id"],
        key: &["sequence"],
    },
];

pub(super) const DISPLAY: Table = Table {
    name: "command_activity_invocation",
    columns: &["activity_id", "invocation_preview"],
    key: &["activity_id"],
};

struct Index {
    name: &'static str,
    table: &'static str,
    columns: &'static [&'static str],
    unique: i64,
    partial: i64,
}

const INDEXES: &[Index] = &[
    Index {
        name: "idx_command_activity_occurred_at",
        table: "command_activity",
        columns: &["occurred_at", "activity_id"],
        unique: 0,
        partial: 0,
    },
    Index {
        name: "idx_command_activity_harness_occurred_at",
        table: "command_activity",
        columns: &["harness", "occurred_at", "activity_id"],
        unique: 0,
        partial: 0,
    },
    Index {
        name: "idx_command_activity_match_rule",
        table: "command_activity_matches",
        columns: &["rule_id", "activity_id"],
        unique: 0,
        partial: 0,
    },
    Index {
        name: "idx_command_activity_match_extension",
        table: "command_activity_matches",
        columns: &["extension_id", "activity_id"],
        unique: 0,
        partial: 0,
    },
    Index {
        name: "idx_command_activity_correlation_lookup",
        table: "command_activity_correlations",
        columns: &["kind", "harness", "key_id", "digest"],
        unique: 0,
        partial: 0,
    },
    Index {
        name: "idx_command_activity_request_correlation_unique",
        table: "command_activity_correlations",
        columns: &["harness", "key_id", "digest"],
        unique: 1,
        partial: 1,
    },
];

pub(super) fn validate_table(connection: &Connection, table: &Table) -> StoreResult<()> {
    let mut statement = connection.prepare("select name,pk from pragma_table_info(?1)")?;
    let rows = statement
        .query_map([table.name], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let actual: BTreeSet<_> = rows.iter().map(|(name, _)| name.as_str()).collect();
    let expected: BTreeSet<_> = table.columns.iter().copied().collect();
    if actual != expected {
        return Err(runtime(format!("incompatible {} schema", table.name)));
    }
    let mut keys: Vec<_> = rows.iter().filter(|(_, pk)| *pk > 0).collect();
    keys.sort_by_key(|(_, pk)| *pk);
    let key: Vec<_> = keys.iter().map(|(name, _)| name.as_str()).collect();
    if key != table.key {
        return Err(runtime(format!("incompatible {} primary key", table.name)));
    }
    Ok(())
}

pub(super) fn validate_indexes(connection: &Connection) -> StoreResult<()> {
    for index in INDEXES {
        let attributes = connection
            .query_row(
                "select \"unique\",partial from pragma_index_list(?1) where name=?2",
                [index.table, index.name],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?;
        let mut statement =
            connection.prepare("select name from pragma_index_info(?1) order by seqno")?;
        let columns = statement
            .query_map([index.name], |row| row.get::<_, Option<String>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let columns: Vec<_> = columns.iter().map(Option::as_deref).collect();
        let expected: Vec<_> = index.columns.iter().copied().map(Some).collect();
        if attributes != Some((index.unique, index.partial)) || columns != expected {
            return Err(runtime(format!(
                "incompatible command activity index: {}",
                index.name
            )));
        }
    }
    Ok(())
}

/// Python's str.split() also includes the C0 information separators beyond
/// Unicode White_Space. Lowercasing and collapse match the old canonical SQL
/// validation; schema declarations are exact static SQL, never user input.
fn canonical_sql(value: &str) -> String {
    value
        .to_lowercase()
        .split(|c: char| c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}'))
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn declared_name(canonical: &str, allow_unique: bool) -> Option<&str> {
    let mut words = canonical.split(' ');
    if words.next() != Some("create") {
        return None;
    }
    let mut kind = words.next()?;
    if kind == "unique" && allow_unique {
        kind = words.next()?;
    }
    if !matches!(kind, "table" | "index" | "trigger")
        || words.next() != Some("if")
        || words.next() != Some("not")
        || words.next() != Some("exists")
    {
        return None;
    }
    let name = words.next()?;
    (!name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'))
    .then_some(name)
}

pub(super) fn validate_objects(
    connection: &Connection,
    statements: &[&str],
    family: &str,
    allow_unique: bool,
) -> StoreResult<()> {
    for statement in statements {
        let expected = canonical_sql(statement);
        let name = declared_name(&expected, allow_unique).ok_or_else(|| {
            runtime(format!(
                "unrecognized command activity {family}schema statement"
            ))
        })?;
        let actual: Option<String> = connection
            .query_row(
                "select sql from sqlite_schema where name=?",
                [name],
                |row| row.get(0),
            )
            .optional()?;
        if actual.as_deref().map(canonical_sql).as_deref()
            != Some(expected.replacen(" if not exists", "", 1).as_str())
        {
            return Err(runtime(format!(
                "incompatible command activity {family}schema object: {name}"
            )));
        }
    }
    Ok(())
}

pub(super) fn validate_health_object(
    connection: &Connection,
    table: &Table,
    declaration: &str,
) -> StoreResult<()> {
    validate_table(connection, table)?;
    let actual: Option<String> = connection
        .query_row(
            "select sql from sqlite_schema where type='table' and name=?",
            [table.name],
            |row| row.get(0),
        )
        .optional()?;
    if actual.as_deref().map(canonical_sql).as_deref()
        != Some(
            canonical_sql(declaration)
                .replacen(" if not exists", "", 1)
                .as_str(),
        )
    {
        return Err(runtime(format!(
            "incompatible {} schema object",
            table.name
        )));
    }
    Ok(())
}
