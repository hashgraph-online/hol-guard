//! The read-only store queries behind `hol-guard metrics`.
//!
//! Each query returns counts. Guard's own risk summary is read to sort an ask
//! into a family, then dropped; nothing row-level is returned.

use std::collections::BTreeMap;
use std::path::Path;

use rusqlite::{params, Connection, OpenFlags};
use serde_json::Value;

use super::classes;
use super::stages::StageSummary;
use super::Window;

/// How long before a contained run's start the sink may have asked the resident, in seconds. A
/// run's own receipt-only questions are logged as prevented calls; they are not the agent's
/// re-issues, so a receipt inside a run's window is not counted as one.
const RUN_ASK_SECONDS: f64 = 10.0;

/// Per-harness counts inside the window.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(in crate::friction_metrics_cli) struct HarnessCounts {
    pub(in crate::friction_metrics_cli) tool_calls: u64,
    pub(in crate::friction_metrics_cli) asks: u64,
    /// `PreToolUse` calls answered with a containment receipt (a
    /// `sandbox-required` deny) instead of being routed into the sink.
    pub(in crate::friction_metrics_cli) containment_receipts: u64,
    /// Asks that were a stop a protection case depends on.
    pub(in crate::friction_metrics_cli) protected_asks: u64,
}

/// Ask outcomes over the whole store up to the end of the window.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(in crate::friction_metrics_cli) struct AllTime {
    pub(in crate::friction_metrics_cli) asks: u64,
    /// Asks nobody answered: still pending, or expired by maintenance with
    /// no resolution.
    pub(in crate::friction_metrics_cli) unanswered: u64,
    pub(in crate::friction_metrics_cli) allow: u64,
    pub(in crate::friction_metrics_cli) block: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(in crate::friction_metrics_cli) struct Counts {
    pub(in crate::friction_metrics_cli) all_time: AllTime,
    pub(in crate::friction_metrics_cli) window_asks: u64,
    pub(in crate::friction_metrics_cli) distinct_hashes: u64,
    pub(in crate::friction_metrics_cli) distinct_ids: u64,
    pub(in crate::friction_metrics_cli) harnesses: BTreeMap<String, HarnessCounts>,
    pub(in crate::friction_metrics_cli) reuse_accepted: u64,
    pub(in crate::friction_metrics_cli) reuse_not_applicable: u64,
    pub(in crate::friction_metrics_cli) reuse_other: u64,
    pub(in crate::friction_metrics_cli) prevented_block: u64,
    pub(in crate::friction_metrics_cli) prevented_sandbox: u64,
    pub(in crate::friction_metrics_cli) prevented_other: u64,
    pub(in crate::friction_metrics_cli) contained_failures: u64,
    pub(in crate::friction_metrics_cli) retained: Retained,
    pub(in crate::friction_metrics_cli) contained_runs: ContainedRuns,
    pub(in crate::friction_metrics_cli) families: Vec<(&'static str, u64)>,
    /// Asks per class, in [`classes::CLASSES`] order.
    pub(in crate::friction_metrics_cli) classes: Vec<(&'static str, u64)>,
}

/// The oldest row each table still holds. Maintenance prunes receipts, asks
/// and activity on its own schedules, so a window that starts before one of
/// these is only partly covered and its rates are not complete history.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(in crate::friction_metrics_cli) struct Retained {
    pub(in crate::friction_metrics_cli) receipts_from: Option<String>,
    pub(in crate::friction_metrics_cli) asks_from: Option<String>,
    /// The earliest point maintenance may have pruned asks up to. It deletes
    /// answered or expired asks in order of when they were resolved, never
    /// pending ones, so the earliest resolution still held is the bound: a
    /// pending ask that is old but was never resolved proves nothing.
    pub(in crate::friction_metrics_cli) asks_pruned_to: Option<String>,
    pub(in crate::friction_metrics_cli) activity_from: Option<String>,
    /// The oldest event maintenance could have deleted, leaving out events it
    /// keeps because a workflow record points at them.
    pub(in crate::friction_metrics_cli) events_from: Option<String>,
}

/// Contained runs, from `contained_run_finished`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(in crate::friction_metrics_cli) struct ContainedRuns {
    /// Finished runs per exit class, in [`EXIT_CLASSES`] order.
    pub(in crate::friction_metrics_cli) by_class: Vec<(&'static str, u64)>,
    /// Runs that started and never reported an exit.
    pub(in crate::friction_metrics_cli) unfinished: u64,
    /// Finished runs whose denials the box's log captured.
    pub(in crate::friction_metrics_cli) captured: u64,
    /// Captured runs with at least one denial.
    pub(in crate::friction_metrics_cli) with_denials: u64,
    /// Captured runs that exited non-zero with at least one denial: the box
    /// may have caused the failure.
    pub(in crate::friction_metrics_cli) box_induced: u64,
    /// Nearest-rank duration percentiles, in milliseconds.
    pub(in crate::friction_metrics_cli) duration_p50_ms: Option<u64>,
    pub(in crate::friction_metrics_cli) duration_p95_ms: Option<u64>,
    /// How long each stage around the command took, per stage.
    pub(in crate::friction_metrics_cli) stages: Vec<StageSummary>,
    /// Captured denials summed over the finished runs, by operation class
    /// and by path class.
    pub(in crate::friction_metrics_cli) denials_by_operation: BTreeMap<String, u64>,
    pub(in crate::friction_metrics_cli) denials_by_path: BTreeMap<String, u64>,
    /// Network denials of the box-induced runs, by the client that made the
    /// connection: a tool that bypassed the box's proxy settings.
    pub(in crate::friction_metrics_cli) box_induced_network_by_client: BTreeMap<String, u64>,
}

/// The most distinct classes one breakdown holds; the collector names far
/// fewer, so a longer list was not written by it.
const MAX_DENIAL_CLASSES: usize = 32;

#[cfg(test)]
pub(in crate::friction_metrics_cli) fn add_classes_for_test(
    into: &mut BTreeMap<String, u64>,
    saved: Option<String>,
) {
    add_classes(into, saved);
}

/// Add the class counts in `saved`, a run's JSON breakdown, to `into`. Only
/// short lowercase class names the collector could have written are read.
fn add_classes(into: &mut BTreeMap<String, u64>, saved: Option<String>) {
    let Some(Ok(Value::Object(classes))) = saved.map(|text| serde_json::from_str(&text)) else {
        return;
    };
    for (class, count) in classes {
        let named = !class.is_empty()
            && class.len() <= 32
            && class
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'-' || byte == b'_');
        let Some(count) = count.as_u64().filter(|_| named) else {
            continue;
        };
        if into.len() >= MAX_DENIAL_CLASSES && !into.contains_key(&class) {
            continue;
        }
        let total = into.entry(class).or_default();
        *total = total.saturating_add(count);
    }
}

/// The exit classes a finished run is recorded with.
pub(in crate::friction_metrics_cli) const EXIT_CLASSES: [&str; 4] =
    ["success", "failure", "not_runnable", "signal"];
/// The class of a run that never reported its exit.
const UNFINISHED: &str = "unfinished";
/// The capture a run reports when its denials could not be counted.
const NOT_CAPTURED: &str = "unavailable";

/// The families an ask is sorted into, in report order. `other` is last.
pub(in crate::friction_metrics_cli) const FAMILIES: [&str; 9] = [
    "unproven_command",
    "package_policy",
    "secret_name_screen",
    "file_tool_review",
    "persistence",
    "git_context",
    "sandbox_cannot_run",
    "unreviewed_mcp_tool",
    "other",
];

/// Sort one ask by its artifact type and Guard's own risk summary wording.
pub(in crate::friction_metrics_cli) fn family(artifact_type: &str, summary: &str) -> &'static str {
    if artifact_type == "package_request" {
        return "package_policy";
    }
    let has = |needle: &str| summary.contains(needle);
    if has("could not be confirmed") || has("command chains") {
        "unproven_command"
    } else if has("policy's secret") {
        "secret_name_screen"
    } else if has("file action") || has("file read") {
        "file_tool_review"
    } else if has("policy's persist") {
        "persistence"
    } else if has("Git read may execute") {
        "git_context"
    } else if has("sandbox cannot run") {
        "sandbox_cannot_run"
    } else if has("policy's unreviewed") {
        "unreviewed_mcp_tool"
    } else {
        "other"
    }
}

const UNAVAILABLE: &str = "guard_store_unavailable";
const QUERY_FAILED: &str = "guard_store_query_failed";

/// Open the store read-only and collect every count.
#[cfg(test)]
pub(in crate::friction_metrics_cli) fn collect(
    path: &Path,
    window: &Window,
) -> Result<Counts, &'static str> {
    collect_path_with(path, window, |_| Ok(())).map(|(counts, ())| counts)
}

/// [`collect`], with `extra` read in the same transaction as the counts.
pub(in crate::friction_metrics_cli) fn collect_path_with<T>(
    path: &Path,
    window: &Window,
    extra: impl FnOnce(&Connection) -> rusqlite::Result<T>,
) -> Result<(Counts, T), &'static str> {
    if !path.is_file() {
        return Err(UNAVAILABLE);
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection = Connection::open_with_flags(path, flags).map_err(|_| UNAVAILABLE)?;
    connection
        .pragma_update(None, "query_only", true)
        .map_err(|_| UNAVAILABLE)?;
    collect_with(&connection, window, extra).map_err(|_| QUERY_FAILED)
}

#[cfg(test)]
pub(in crate::friction_metrics_cli) fn collect_from(
    connection: &Connection,
    window: &Window,
) -> rusqlite::Result<Counts> {
    collect_with(connection, window, |_| Ok(())).map(|(counts, ())| counts)
}

/// Every count for `window`, and whatever `extra` reads, from one snapshot of
/// the store: pruning between two reads cannot make them disagree.
pub(in crate::friction_metrics_cli) fn collect_with<T>(
    connection: &Connection,
    window: &Window,
    extra: impl FnOnce(&Connection) -> rusqlite::Result<T>,
) -> rusqlite::Result<(Counts, T)> {
    // One read transaction, so every count comes from the same snapshot and
    // the totals agree with each other while Guard keeps writing. It only
    // reads: it is dropped, and so rolled back, at the end.
    let snapshot = connection.unchecked_transaction()?;
    let connection: &Connection = &snapshot;
    let mut counts = Counts::default();
    let (since, until) = (window.since.as_str(), window.until.as_str());

    counts.all_time = connection.query_row(
        "select count(*),
                coalesce(sum(status in ('pending', 'expired') and resolution_action is null), 0),
                coalesce(sum(status = 'resolved' and resolution_action = 'allow'), 0),
                coalesce(sum(status = 'resolved' and resolution_action = 'block'), 0)
         from approval_requests where created_at < ?1",
        params![until],
        |row| {
            Ok(AllTime {
                asks: count(row, 0)?,
                unanswered: count(row, 1)?,
                allow: count(row, 2)?,
                block: count(row, 3)?,
            })
        },
    )?;

    let (asks, hashes, ids) = connection.query_row(
        "select count(*), count(distinct artifact_hash), count(distinct artifact_id)
         from approval_requests
         where created_at >= ?1 and created_at < ?2 and watch_only_observation = 0",
        params![since, until],
        |row| Ok((count(row, 0)?, count(row, 1)?, count(row, 2)?)),
    )?;
    counts.window_asks = asks;
    counts.distinct_hashes = hashes;
    counts.distinct_ids = ids;

    let mut statement = connection.prepare(
        "select harness, count(*) from native_hook_decision_receipts
         where recorded_at >= ?1 and recorded_at < ?2 and event_name = 'PreToolUse'
         group by harness",
    )?;
    let rows = statement.query_map(params![since, until], |row| {
        Ok((row.get::<_, String>(0)?, count(row, 1)?))
    })?;
    for row in rows {
        let (harness, calls) = row?;
        counts.harnesses.entry(harness).or_default().tool_calls = calls;
    }

    let mut families: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut classes: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut statement = connection.prepare(
        "select harness, coalesce(artifact_type, ''), coalesce(risk_summary, '')
         from approval_requests
         where created_at >= ?1 and created_at < ?2 and watch_only_observation = 0",
    )?;
    let mut rows = statement.query(params![since, until])?;
    while let Some(row) = rows.next()? {
        let harness: String = row.get(0)?;
        let artifact_type: String = row.get(1)?;
        let summary: String = row.get(2)?;
        let ask_class = classes::class(&artifact_type, &summary);
        let entry = counts.harnesses.entry(harness).or_default();
        entry.asks += 1;
        if ask_class == classes::PROTECTED {
            entry.protected_asks += 1;
        }
        *classes.entry(ask_class).or_default() += 1;
        *families
            .entry(family(&artifact_type, &summary))
            .or_default() += 1;
    }
    counts.classes = classes::CLASSES
        .iter()
        .map(|name| (*name, classes.get(name).copied().unwrap_or(0)))
        .collect();
    counts.families = FAMILIES
        .iter()
        .map(|name| (*name, families.get(name).copied().unwrap_or(0)))
        .collect();

    let mut statement = connection.prepare(
        "select approval_reuse_status, execution_status, coalesce(policy_action, ''), count(*)
         from command_activity where occurred_at >= ?1 and occurred_at < ?2
         group by 1, 2, 3",
    )?;
    let rows = statement.query_map(params![since, until], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            count(row, 3)?,
        ))
    })?;
    for row in rows {
        let (reuse, execution, action, count) = row?;
        match reuse.as_str() {
            "accepted" => counts.reuse_accepted += count,
            "not-applicable" => counts.reuse_not_applicable += count,
            _ => counts.reuse_other += count,
        }
        if execution == "prevented" {
            match action.as_str() {
                "block" => counts.prevented_block += count,
                "sandbox-required" => counts.prevented_sandbox += count,
                _ => counts.prevented_other += count,
            }
        }
    }

    let mut statement = connection.prepare(
        "select harness, count(*) from command_activity as activity
         where occurred_at >= ?1 and occurred_at < ?2 and hook_phase = 'pre'
           and execution_status = 'prevented' and policy_action = 'sandbox-required'
           and not exists (
             select 1 from guard_events as run
             where run.event_name in ('contained_run_finished', 'contained_run_failed')
               and json_extract(run.payload_json, '$.harness') = activity.harness
               and julianday(activity.occurred_at) between
                     julianday(run.occurred_at)
                       - coalesce(json_extract(run.payload_json, '$.duration_ms'), 0) / 86400000.0
                       - ?3 / 86400.0
                     and julianday(run.occurred_at) + 1.0 / 86400.0)
         group by harness",
    )?;
    let rows = statement.query_map(params![since, until, RUN_ASK_SECONDS], |row| {
        Ok((row.get::<_, String>(0)?, count(row, 1)?))
    })?;
    for row in rows {
        let (harness, receipts) = row?;
        counts
            .harnesses
            .entry(harness)
            .or_default()
            .containment_receipts = receipts;
    }

    counts.contained_failures = connection.query_row(
        "select count(*) from guard_events
         where event_name = 'contained_run_failed' and occurred_at >= ?1 and occurred_at < ?2",
        params![since, until],
        |row| count(row, 0),
    )?;
    counts.retained = Retained {
        receipts_from: oldest(connection, "native_hook_decision_receipts", "recorded_at")?,
        asks_from: oldest(connection, "approval_requests", "created_at")?,
        asks_pruned_to: asks_pruned_to(connection)?,
        activity_from: oldest(connection, "command_activity", "occurred_at")?,
        events_from: events_from(connection)?,
    };
    counts.contained_runs = contained_runs(connection, since, until)?;
    let extra = extra(connection)?;
    Ok((counts, extra))
}

/// See [`Retained::asks_pruned_to`]. The order is maintenance's own.
fn asks_pruned_to(connection: &Connection) -> rusqlite::Result<Option<String>> {
    let resolved = connection.query_row(
        "select count(*) from pragma_table_info('approval_requests') where name = 'resolved_at'",
        [],
        |row| row.get::<_, i64>(0),
    )? > 0;
    let key = if resolved {
        "coalesce(resolved_at, created_at)"
    } else {
        "created_at"
    };
    connection.query_row(
        &format!("select min({key}) from approval_requests where status != 'pending'"),
        [],
        |row| row.get(0),
    )
}

/// See [`Retained::events_from`].
fn events_from(connection: &Connection) -> rusqlite::Result<Option<String>> {
    let mut kept = Vec::new();
    for table in [
        "guard_workflow_capability_receipts",
        "guard_workflow_capability_authority_transitions",
    ] {
        let exists = connection.query_row(
            "select count(*) from sqlite_master where type = 'table' and name = ?1",
            params![table],
            |row| row.get::<_, i64>(0),
        )? > 0;
        if exists {
            kept.push(format!(
                " and not exists (select 1 from {table} as kept where kept.event_id = event.event_id)"
            ));
        }
    }
    connection.query_row(
        &format!(
            "select min(event.occurred_at) from guard_events as event where 1 = 1{}",
            kept.concat()
        ),
        [],
        |row| row.get(0),
    )
}

/// The oldest timestamp `table` still holds, or `None` when it is empty.
fn oldest(connection: &Connection, table: &str, column: &str) -> rusqlite::Result<Option<String>> {
    connection.query_row(&format!("select min({column}) from {table}"), [], |row| {
        row.get(0)
    })
}

pub(in crate::friction_metrics_cli) fn contained_runs(
    connection: &Connection,
    since: &str,
    until: &str,
) -> rusqlite::Result<ContainedRuns> {
    let mut statement = connection.prepare(
        "select json_extract(payload_json, '$.exit_class'),
                json_extract(payload_json, '$.duration_ms'),
                json_extract(payload_json, '$.denial_capture'),
                json_extract(payload_json, '$.denial_count'),
                json_extract(payload_json, '$.denials_by_operation'),
                json_extract(payload_json, '$.denials_by_path'),
                json_extract(payload_json, '$.network_denials_by_client')
         from guard_events
         where event_name = 'contained_run_finished' and occurred_at >= ?1 and occurred_at < ?2",
    )?;
    let mut runs = ContainedRuns {
        by_class: EXIT_CLASSES.iter().map(|class| (*class, 0)).collect(),
        ..ContainedRuns::default()
    };
    let mut durations = Vec::new();
    let mut rows = statement.query(params![since, until])?;
    while let Some(row) = rows.next()? {
        let class: Option<String> = row.get(0)?;
        if class.as_deref() == Some(UNFINISHED) {
            runs.unfinished += 1;
            continue;
        }
        // An unknown class is counted as a failure, never dropped.
        let index = class
            .as_deref()
            .and_then(|class| EXIT_CLASSES.iter().position(|known| *known == class))
            .unwrap_or(1);
        runs.by_class[index].1 += 1;
        if let Some(duration) = row.get::<_, Option<i64>>(1)? {
            durations.push(u64::try_from(duration).unwrap_or(0));
        }
        let capture: Option<String> = row.get(2)?;
        let denials = row.get::<_, Option<i64>>(3)?;
        if let (Some(capture), Some(denials)) = (capture, denials) {
            if capture != NOT_CAPTURED {
                runs.captured += 1;
                add_classes(&mut runs.denials_by_operation, row.get(4)?);
                add_classes(&mut runs.denials_by_path, row.get(5)?);
                if denials > 0 {
                    runs.with_denials += 1;
                    if index != 0 {
                        runs.box_induced += 1;
                        add_classes(&mut runs.box_induced_network_by_client, row.get(6)?);
                    }
                }
            }
        }
    }
    durations.sort_unstable();
    runs.duration_p50_ms = percentile(&durations, 50);
    runs.duration_p95_ms = percentile(&durations, 95);
    runs.stages = super::stages::summaries(connection, since, until)?;
    Ok(runs)
}

/// The nearest-rank `rank`th percentile of sorted `values`.
pub(in crate::friction_metrics_cli) fn percentile(values: &[u64], rank: usize) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    let position = (rank * values.len()).div_ceil(100).max(1);
    values.get(position - 1).copied()
}

/// SQLite counts are signed; a count is never negative, so clamp at zero.
fn count(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    row.get::<_, i64>(index)
        .map(|value| u64::try_from(value).unwrap_or(0))
}
