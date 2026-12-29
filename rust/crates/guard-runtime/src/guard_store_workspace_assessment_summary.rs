//! Local-only preparation of the receipts workspace summary, using the same
//! selected worktrees and existing paged read methods as the legacy bridge.
//! Unsupported stored JSON deliberately requests the legacy projection; no
//! raw finding or coverage leaves this operation.
use std::collections::BTreeMap;

use rusqlite::Connection;
use serde_json::{json, Map, Value};

use super::{latest, runs};
use crate::guard_store_args::Args;
use crate::guard_store_db::{value_error, StoreError, StoreResult};
use crate::guard_store_json::{dumps_default, py_prefix};

pub(crate) const FEATURE: &str = "guard-store-workspace-assessment-summary-v1";
pub(crate) const METHOD: &str = "workspace_assessment_summary";
const MAX_SELECTED: usize = 50;
const MAX_PAGES: usize = 4096;
const MAX_FINDINGS: usize = 100;
const SHARE: usize = 64 * 1024;
// The legacy runner call has an independent 4 MiB frame limit. The maximum
// ASCII canonical request plus slack for its fixed envelope is a conservative
// proof that the old request would fit; near-boundary requests stay legacy.
const MAX_FRAME: usize = 4 * 1024 * 1024;
const ENVELOPE_SLACK: usize = 128;
const TEXT_FIELDS: &[&str] = &[
    "source_kind",
    "detector",
    "severity",
    "decision",
    "ecosystem",
    "package_name",
    "package_version",
    "fix_version",
    "validation_state",
    "lifecycle_state",
];

fn legacy() -> Value {
    json!({"kind": "legacy_projection_required"})
}

fn invalid_row() -> StoreError {
    StoreError::Runtime("native workspace assessment read returned no answer".to_owned())
}

fn row(value: &Value, assessed: bool) -> StoreResult<&Map<String, Value>> {
    let obj = value.as_object().ok_or_else(invalid_row)?;
    let text = [
        "run_id",
        "codebase_key",
        "worktree_key",
        "kind",
        "trigger_kind",
        "state",
        "coverage_json",
    ];
    let optional_text = ["snapshot_digest", "error_code"];
    let integers = ["dirty_generation", "created_at_ms"];
    let optional_int = ["started_at_ms", "finished_at_ms"];
    if obj.len() != 14
        || text
            .iter()
            .any(|k| !obj.get(*k).is_some_and(Value::is_string))
        || optional_text
            .iter()
            .any(|k| !obj.get(*k).is_some_and(|v| v.is_null() || v.is_string()))
        || integers
            .iter()
            .any(|k| !obj.get(*k).is_some_and(Value::is_i64))
        || optional_int
            .iter()
            .any(|k| !obj.get(*k).is_some_and(|v| v.is_null() || v.is_i64()))
        || if assessed {
            !obj.get("findings_json").is_some_and(Value::is_string)
        } else {
            !obj.get("finding_count").is_some_and(Value::is_i64)
        }
    {
        return Err(invalid_row());
    }
    Ok(obj)
}

fn key(obj: &Map<String, Value>) -> StoreResult<(String, String)> {
    Ok((
        obj.get("codebase_key")
            .and_then(Value::as_str)
            .ok_or_else(invalid_row)?
            .to_owned(),
        obj.get("worktree_key")
            .and_then(Value::as_str)
            .ok_or_else(invalid_row)?
            .to_owned(),
    ))
}

// CPython normalizes integer lexemes and accepts additional JSON shapes.
// Stay in the shared exact encoder domain; floats, duplicate keys, orphaned
// surrogates, overly deep/wide inputs and other legacy spellings are handled
// by the old bridge, not silently reinterpreted by the current operation.
fn exact_values(value: &Value) -> bool {
    match value {
        Value::Number(n) => n
            .as_i64()
            .map(|i| i.to_string() == n.to_string())
            .or_else(|| n.as_u64().map(|i| i.to_string() == n.to_string()))
            .unwrap_or(false),
        Value::Array(items) => items.iter().all(exact_values),
        Value::Object(obj) => obj.values().all(exact_values),
        _ => true,
    }
}

fn stored(obj: &Map<String, Value>, name: &str) -> Option<Value> {
    let text = obj.get(name)?.as_str()?;
    let value = crate::strict_json::parse(text.as_bytes()).ok()?;
    exact_values(&value).then_some(value)
}

fn labels(value: Option<&Value>, width: usize) -> Value {
    match value.and_then(Value::as_array) {
        None => Value::Null,
        Some(items) => Value::Array(
            items
                .iter()
                .take(32)
                .map(|item| match item.as_str() {
                    Some(text) => Value::from(py_prefix(text, width)),
                    None => item.clone(),
                })
                .collect(),
        ),
    }
}

fn projected_finding(item: &Map<String, Value>) -> Value {
    let mut row = Map::new();
    row.insert(
        "finding_id".into(),
        item.get("finding_id").cloned().unwrap_or(Value::Null),
    );
    for name in TEXT_FIELDS {
        row.insert(
            (*name).into(),
            item.get(*name)
                .and_then(Value::as_str)
                .map(|v| Value::from(py_prefix(v, 256)))
                .unwrap_or(Value::Null),
        );
    }
    if item.get("source_kind").and_then(Value::as_str) == Some("agent_inventory") {
        if let Some(path) = item.get("path").and_then(Value::as_str) {
            row.insert("path".into(), Value::from(path));
        }
    }
    row.insert("rule_ids".into(), labels(item.get("rule_ids"), 128));
    row.insert("advisory_ids".into(), labels(item.get("advisory_ids"), 256));
    Value::Object(row)
}

fn projected_run(obj: &Map<String, Value>) -> Option<Value> {
    let mut output = Map::new();
    for key in [
        "run_id",
        "kind",
        "trigger_kind",
        "state",
        "snapshot_digest",
        "started_at_ms",
        "finished_at_ms",
    ] {
        output.insert(key.into(), obj.get(key)?.clone());
    }
    output.insert("coverage".into(), stored(obj, "coverage_json")?);
    let raw_findings = stored(obj, "findings_json")?;
    let mut findings = Vec::new();
    let mut size = 0;
    let mut truncated = false;
    if let Some(items) = raw_findings.as_array() {
        for item in items {
            if findings.len() > MAX_FINDINGS {
                break;
            }
            let Some(item) = item.as_object() else {
                continue;
            };
            if item
                .get("carried_from_run_id")
                .is_some_and(crate::cloud_request_text::py_truthy)
            {
                continue;
            }
            let finding = projected_finding(item);
            size += dumps_default(&finding)?.len();
            if size > SHARE {
                truncated = true;
                break;
            }
            findings.push(finding);
        }
    }
    output.insert("findings".into(), Value::Array(findings));
    output.insert("findings_truncated".into(), Value::Bool(truncated));
    Some(Value::Object(output))
}

fn page(value: &Value) -> StoreResult<(&[Value], &Value)> {
    let obj = value
        .as_object()
        .filter(|o| o.len() == 2)
        .ok_or_else(invalid_row)?;
    let items = obj
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(invalid_row)?;
    let next = obj
        .get("next")
        .filter(|v| v.is_null() || v.is_array())
        .ok_or_else(invalid_row)?;
    Ok((items, next))
}

fn exact_wire(args: &Value, guard_home: &str) -> bool {
    let request = json!({
        "schema": "guard-runner-authority-request.v1",
        "request_id": "00000000000000000000000000000000",
        "guard_home": guard_home,
        "kind": "workspace_assessment_build",
        "args": args,
    });
    let mut canonical = Vec::new();
    if crate::context_digest_json::write_canonical_json_with_limit(
        &request,
        &mut canonical,
        MAX_FRAME - ENVELOPE_SLACK,
    )
    .is_err()
        || canonical.len() > MAX_FRAME - ENVELOPE_SLACK
    {
        return false;
    }
    let envelope =
        json!({"operation": "runner_authority", "deadline_budget_ms": 60000, "request": request});
    serde_json::to_vec(&envelope)
        .is_ok_and(|wire| wire.len() <= MAX_FRAME && crate::strict_json::parse(&wire).is_ok())
}

pub(crate) fn summarize(
    connection: &Connection,
    args: &Args,
    guard_home: &str,
) -> StoreResult<Value> {
    if args.0.len() != 4
        || !args.raw("hash_key").is_some_and(Value::is_string)
        || !args.raw("now").is_some_and(Value::is_string)
    {
        return value_error("invalid summary arguments");
    }
    let max_bytes = args
        .raw("max_bytes")
        .and_then(Value::as_i64)
        .filter(|n| (0..=128 * 1024).contains(n));
    let Some(max_bytes) = max_bytes else {
        return Ok(legacy());
    };
    let worktrees = args
        .raw("worktrees")
        .and_then(Value::as_array)
        .filter(|rows| !rows.is_empty() && rows.len() <= MAX_SELECTED)
        .ok_or(StoreError::Invalid("native_guard_store_invalid"))?;
    let mut selected = Vec::with_capacity(worktrees.len());
    for value in worktrees {
        let obj = value.as_object().ok_or_else(invalid_row)?;
        if obj.len() != 6
            || ["dirty_generation", "last_completed_generation"]
                .iter()
                .any(|k| !obj.get(*k).is_some_and(Value::is_i64))
            || ["paused", "stale"]
                .iter()
                .any(|k| !obj.get(*k).is_some_and(Value::is_boolean))
        {
            return value_error("invalid selected worktree");
        }
        let pair = key(obj)?;
        if selected.contains(&pair) {
            return value_error("duplicate selected worktree");
        }
        selected.push(pair);
    }
    let mut assessed = BTreeMap::new();
    let mut query = json!({"keys": selected});
    let mut finished = false;
    for _ in 0..MAX_PAGES {
        let answer = latest::dispatch(
            connection,
            "list_latest_assessed_workspace_runs",
            &Args(query.as_object().ok_or_else(invalid_row)?),
        )?;
        let (items, next) = page(&answer)?;
        for item in items {
            let obj = row(item, true)?;
            let Some(projected) = projected_run(obj) else {
                return Ok(legacy());
            };
            assessed.insert(key(obj)?, projected);
        }
        if next.is_null() {
            finished = true;
            break;
        }
        if items.is_empty() || query.get("after") == Some(next) {
            return Err(invalid_row());
        }
        query["after"] = next.clone();
    }
    if !finished {
        return Err(invalid_row());
    }
    let mut latest_runs = Vec::with_capacity(selected.len());
    let mut assessed_runs = Vec::with_capacity(selected.len());
    for pair in selected {
        let query =
            json!({"mode": "recent", "limit": 1, "codebase_key": pair.0, "worktree_key": pair.1});
        let answer = runs(
            connection,
            &Args(query.as_object().ok_or_else(invalid_row)?),
        )?;
        let (items, next) = page(&answer)?;
        if !next.is_null() && items.is_empty() {
            return Err(invalid_row());
        }
        if let Some(item) = items.first() {
            let obj = row(item, false)?;
            // The old reader parsed the entire coverage even though only state
            // was used. An unsupported value must continue to that old owner.
            if stored(obj, "coverage_json").is_none() {
                return Ok(legacy());
            }
            latest_runs.push(json!({"state": obj["state"]}));
        } else {
            latest_runs.push(Value::Null);
        }
        assessed_runs.push(assessed.get(&pair).cloned().unwrap_or(Value::Null));
    }
    let delivery = crate::guard_store_sync_state::sync_delivery_rows::dispatch(
        connection,
        "workspace_assessment_delivery",
        &Args(&Map::new()),
    )?;
    if !exact_values(&delivery) {
        return Ok(legacy());
    }
    let build_args = json!({
        "worktrees": worktrees, "latest_runs": latest_runs, "assessed_runs": assessed_runs,
        "hash_key": args.str("hash_key")?, "now": args.str("now")?, "max_bytes": max_bytes,
        "delivery": delivery,
    });
    if !exact_wire(&build_args, guard_home) {
        return Ok(legacy());
    }
    let answer =
        crate::workspace_assessment_sync::dispatch("workspace_assessment_build", &build_args)
            .map_err(StoreError::Invalid)?;
    Ok(json!({"kind": "summary", "answer": answer}))
}

#[cfg(test)]
#[path = "guard_store_workspace_assessment_summary_tests.rs"]
mod tests;
