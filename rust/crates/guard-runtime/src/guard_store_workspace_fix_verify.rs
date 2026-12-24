//! Atomically verify applied workspace fixes against the newest assessed run.
//!
//! The old bridge fetched this run, paged proposals, asked runner authority,
//! and then compared and wrote the results in another store transaction.
//! A single write transaction now owns the complete operation. It uses the
//! same verdict function and the same guarded settlement. It does not edit
//! manifests, enqueue work or grant approval.

use guard_contracts::RUNNER_AUTHORITY_MAX_BYTES;
use rusqlite::Connection;
use serde_json::{json, Map, Value};

use crate::context_digest_json::write_canonical_json_with_limit;
use crate::guard_store_args::Args;
use crate::guard_store_db::{query_each, query_one, runtime_error, Row, StoreResult};

#[path = "guard_store_workspace_fix_verify_wire.rs"]
mod wire;
#[path = "guard_store_workspace_fix_verify_work.rs"]
mod work;

// A request that will not fit the historical runner frame can use the old
// transport after a bound, explicitly non-mutating response. Keep work inside
// the SQLite write transaction bounded; do not partially verify a page.
const MAX_ROWS: usize = 4096;
// Keep room for the prior envelope's actual host path and canonical escaping.
const FRAME_RESERVE: usize = 1024 * 1024;
const BUDGET: usize = RUNNER_AUTHORITY_MAX_BYTES - FRAME_RESERVE;

pub(crate) const FEATURE: &str = "workspace-fix-verification-store-v1";
const METHOD: &str = "verify_workspace_fix_proposals";

// Count every scoped row through the covering scope index before any
// state filter or sort. A long history selects the old verifier, outside
// this writer transaction, rather than blocking other storage writers.
pub(super) const RUN_SCOPE_SQL: &str =
    "select 1 from workspace_assessment_runs indexed by workspace_assessment_recent \
     where codebase_key = ? and worktree_key = ? limit ?";
pub(super) const PROPOSAL_SCOPE_SQL: &str =
    "select 1 from workspace_fix_proposals indexed by workspace_fix_proposals_recent \
     where codebase_key = ? and worktree_key = ? limit ?";
pub(super) const PROPOSALS_SQL: &str = "select proposal_id, ecosystem, package_name, fix_version, \
            advisory_ids_json as advisory_ids, rule_ids_json as rule_ids, snapshot_digest, \
            applied_at_ms, state, verification_run_id from workspace_fix_proposals \
       indexed by workspace_fix_proposals_recent \
       where codebase_key = ? and worktree_key = ? \
         and state in ('applied', 'still_present') limit ?";

pub(super) fn verify(connection: &Connection, args: &Args) -> StoreResult<Value> {
    let now = args.int("now_ms")?;
    let keys = super::keys(args)?;
    if !bounded_scope(connection, Scope::Runs, &keys)? {
        return Ok(Value::Bool(false));
    }
    // The same small id-only query chooses the run now and rechecks it
    // during settlement. The writer lock and bounded scope make both
    // searches bounded, even though finish order needs a small sort.
    if !scope_query_is_bounded(
        connection,
        super::NEWEST_RUN_SQL,
        &keys,
        Scope::Runs.index(),
        true,
    )? {
        return Ok(Value::Bool(false));
    }
    let Some(newest) = query_one(connection, super::NEWEST_RUN_SQL, &keys)? else {
        return Ok(Value::Bool(true));
    };
    let Some(run_id) = newest["run_id"].as_str() else {
        return Ok(Value::Bool(false));
    };
    let run_sql = super::super::workspace_assessment::assessed_by_id_sql();
    let run_params = [Value::from(run_id), keys[0].clone(), keys[1].clone()];
    if !by_id_query_is_bounded(connection, &run_sql, &run_params)? {
        return Ok(Value::Bool(false));
    }
    let Some(raw) = query_one(connection, &run_sql, &run_params)? else {
        return invalid();
    };
    let raw = Value::Object(raw);
    let Some(run) = checked_run(raw) else {
        // Malformed or unsupported rows go to the old strict decoder
        // without any proposal mutation.
        return Ok(Value::Bool(false));
    };
    let Some(run_id) = run["run_id"].as_str().map(str::to_owned) else {
        return invalid();
    };
    if !run["coverage"].is_object() || !run["findings"].is_array() {
        return Ok(Value::Bool(false));
    }
    let mut work = work::Budget::new(&run["findings"]);
    if !work.fits() {
        return Ok(Value::Bool(false));
    }
    let Some(mut bytes) = encoded_len(&Value::Object(run.clone()), BUDGET) else {
        return Ok(Value::Bool(false));
    };
    if !bounded_scope(connection, Scope::Proposals, &keys)? {
        return Ok(Value::Bool(false));
    }
    let mut proposals = Vec::new();
    let mut bounded = true;
    let mut params = keys.to_vec();
    params.push(Value::from((MAX_ROWS + 1) as u64));
    if !scope_query_is_bounded(
        connection,
        PROPOSALS_SQL,
        &params,
        Scope::Proposals.index(),
        false,
    )? {
        return Ok(Value::Bool(false));
    }
    query_each(connection, PROPOSALS_SQL, &params, |mut row: Row| {
        // Scope count bounds the index scan. Filter eligible state in
        // SQL, without sorting or materializing the excluded ID fields.
        // The old order is restored only after the byte/work cap below.
        if proposals.len() == MAX_ROWS {
            bounded = false;
            return Ok(false);
        }
        if !row["proposal_id"].is_string()
            || !row["state"].is_string()
            || !(row["verification_run_id"].is_null() || row["verification_run_id"].is_string())
        {
            return invalid();
        }
        if !decode(&mut row, "advisory_ids") || !decode(&mut row, "rule_ids") {
            bounded = false;
            return Ok(false);
        }
        if !work.add(&row) {
            bounded = false;
            return Ok(false);
        }
        let row = Value::Object(row);
        let Some(size) = encoded_len(&row, BUDGET.saturating_sub(bytes)) else {
            bounded = false;
            return Ok(false);
        };
        bytes = bytes.saturating_add(size).saturating_add(1);
        if bytes > BUDGET {
            bounded = false;
            return Ok(false);
        }
        proposals.push(row);
        Ok(true)
    })?;
    if !bounded {
        // No writes have taken place. The earlier runner path retains its
        // historical request limits and can decide whether a frame will fit.
        return Ok(Value::Bool(false));
    }
    if proposals.is_empty() {
        return Ok(Value::Bool(true));
    }
    // SQLite's default BINARY text order agrees with Rust's UTF-8 string
    // order. Sort only the admitted, byte-bounded rows, never all projected
    // history before the frame/work cap. Settlement order stays historical.
    proposals.sort_by(|left, right| {
        left["proposal_id"]
            .as_str()
            .cmp(&right["proposal_id"].as_str())
    });
    let inputs = json!({"run": run, "proposals": proposals});
    let Some(answer) = wire::answer(&inputs) else {
        // Same proof must fit the previous strict request and response
        // envelopes. No proposal writes have occurred.
        return Ok(Value::Bool(false));
    };
    let Some(updates) = answer["updates"].as_array() else {
        return invalid();
    };
    let Some(prior) = inputs["proposals"].as_array() else {
        return invalid();
    };
    // Inputs and results are both in this transaction. Retain the original
    // state-and-run comparison anyway, so the two settlement paths agree.
    let by_id: std::collections::HashMap<&str, &Value> = prior
        .iter()
        .filter_map(|proposal| Some((proposal["proposal_id"].as_str()?, proposal)))
        .collect();
    let verdicts = updates
        .iter()
        .map(|update| {
            let proposal = update["proposal_id"]
                .as_str()
                .and_then(|id| by_id.get(id))
                .ok_or_else(|| crate::guard_store_db::StoreError::Runtime(METHOD.to_owned()))?;
            Ok(json!({
                "proposal_id": proposal["proposal_id"],
                "state": update["state"],
                "prior_state": proposal["state"],
                "prior_verification_run_id": proposal["verification_run_id"],
            }))
        })
        .collect::<StoreResult<Vec<_>>>()?;
    let arguments = Map::from_iter([
        ("codebase_key".to_owned(), keys[0].clone()),
        ("worktree_key".to_owned(), keys[1].clone()),
        ("run_id".to_owned(), Value::from(run_id)),
        ("now_ms".to_owned(), Value::from(now)),
        ("updates".to_owned(), Value::Array(verdicts)),
    ]);
    let settled = super::settle(connection, &Args(&arguments))?;
    if settled != Value::Bool(true) {
        // Under the enclosing write transaction the newest run cannot
        // change. Do not turn a violated invariant into a retry.
        return invalid();
    }
    Ok(Value::Bool(true))
}

#[derive(Clone, Copy)]
enum Scope {
    Runs,
    Proposals,
}

impl Scope {
    fn table(self) -> &'static str {
        match self {
            Self::Runs => "workspace_assessment_runs",
            Self::Proposals => "workspace_fix_proposals",
        }
    }

    fn index(self) -> &'static str {
        match self {
            Self::Runs => "workspace_assessment_recent",
            Self::Proposals => "workspace_fix_proposals_recent",
        }
    }

    fn sql(self) -> &'static str {
        match self {
            Self::Runs => RUN_SCOPE_SQL,
            Self::Proposals => PROPOSAL_SCOPE_SQL,
        }
    }
}

fn bounded_scope(connection: &Connection, scope: Scope, keys: &[Value]) -> StoreResult<bool> {
    if !scope_index_is_valid(connection, scope)? {
        return Ok(false);
    }
    let mut params = keys.to_vec();
    params.push(Value::from((MAX_ROWS + 1) as u64));
    if !scope_query_is_bounded(connection, scope.sql(), &params, scope.index(), false)? {
        return Ok(false);
    }
    let mut count = 0usize;
    query_each(connection, scope.sql(), &params, |_| {
        count += 1;
        Ok(count <= MAX_ROWS)
    })?;
    Ok(count <= MAX_ROWS)
}

/// The schema's non-partial scope index guarantees a bounded range search.
/// A missing or modified index selects the old path rather than executing
/// an unexpectedly unbounded operation inside the writer transaction.
fn scope_index_is_valid(connection: &Connection, scope: Scope) -> StoreResult<bool> {
    let partial = query_one(
        connection,
        "select partial from pragma_index_list(?) where name = ?",
        &[Value::from(scope.table()), Value::from(scope.index())],
    )?;
    if partial.as_ref().and_then(|row| row["partial"].as_i64()) != Some(0) {
        return Ok(false);
    }
    let mut columns = Vec::new();
    query_each(
        connection,
        "select name, coll from pragma_index_xinfo(?) where key = 1 order by seqno",
        &[Value::from(scope.index())],
        |row| {
            columns.push((row["name"].clone(), row["coll"].clone()));
            Ok(columns.len() <= 3)
        },
    )?;
    Ok(columns
        == [
            (Value::from("codebase_key"), Value::from("BINARY")),
            (Value::from("worktree_key"), Value::from("BINARY")),
            (Value::from("created_at_ms"), Value::from("BINARY")),
        ])
}

fn scope_query_is_bounded(
    connection: &Connection,
    sql: &str,
    params: &[Value],
    index: &str,
    allow_sort: bool,
) -> StoreResult<bool> {
    let mut indexed_range = false;
    let mut sort = false;
    query_each(
        connection,
        &format!("explain query plan {sql}"),
        params,
        |row| {
            if let Some(detail) = row["detail"].as_str() {
                indexed_range |= detail.contains("SEARCH")
                    && detail.contains(index)
                    && detail.contains("codebase_key=? AND worktree_key=?");
                sort |= detail.contains("TEMP B-TREE");
            }
            Ok(true)
        },
    )?;
    Ok(indexed_range && (allow_sort || !sort))
}

fn by_id_query_is_bounded(
    connection: &Connection,
    sql: &str,
    params: &[Value],
) -> StoreResult<bool> {
    let mut primary_search = false;
    query_each(
        connection,
        &format!("explain query plan {sql}"),
        params,
        |row| {
            if let Some(detail) = row["detail"].as_str() {
                primary_search |= detail.contains("SEARCH")
                    && detail.contains("sqlite_autoindex_workspace_assessment_runs_1")
                    && detail.contains("run_id=?");
            }
            Ok(true)
        },
    )?;
    Ok(primary_search)
}

/// Match the complete existing Python `_RUN_FIELDS` row contract before
/// narrowing it to the verdict inputs. A SQLite INTEGER-affinity column
/// containing a REAL, for example, must not now authorize settlement.
fn checked_run(raw: Value) -> Option<Row> {
    let Value::Object(mut row) = raw else {
        return None;
    };
    let text = [
        "run_id",
        "codebase_key",
        "worktree_key",
        "kind",
        "trigger_kind",
        "state",
        "coverage_json",
        "findings_json",
    ];
    let optional_text = ["snapshot_digest", "error_code"];
    let ints = ["dirty_generation", "created_at_ms"];
    let optional_int = ["started_at_ms", "finished_at_ms"];
    if row.len() != text.len() + optional_text.len() + ints.len() + optional_int.len()
        || !text
            .iter()
            .all(|key| row.get(*key).is_some_and(Value::is_string))
        || !optional_text.iter().all(|key| {
            row.get(*key)
                .is_some_and(|value| value.is_null() || value.is_string())
        })
        || !ints
            .iter()
            .all(|key| row.get(*key).is_some_and(Value::is_i64))
        || !optional_int.iter().all(|key| {
            row.get(*key)
                .is_some_and(|value| value.is_null() || value.is_i64())
        })
    {
        return None;
    }
    if !decode(&mut row, "coverage_json") || !decode(&mut row, "findings_json") {
        return None;
    }
    let mut narrowed = Row::new();
    for key in ["run_id", "snapshot_digest", "started_at_ms"] {
        narrowed.insert(key.to_owned(), row.remove(key)?);
    }
    narrowed.insert("coverage".to_owned(), row.remove("coverage_json")?);
    narrowed.insert("findings".to_owned(), row.remove("findings_json")?);
    Some(narrowed)
}

fn decode(row: &mut Row, key: &str) -> bool {
    let Some(parsed) = row
        .get(key)
        .and_then(Value::as_str)
        .and_then(|raw| serde_json::from_str(raw).ok())
    else {
        // A legacy JSON spelling (including a non-scalar Unicode escape)
        // can be rejected by the Rust decoder before any mutation. Let the
        // historical path retain its exact failure/representation behavior.
        return false;
    };
    row.insert(key.to_owned(), parsed);
    true
}

fn encoded_len(value: &Value, limit: usize) -> Option<usize> {
    let mut bytes = Vec::new();
    write_canonical_json_with_limit(value, &mut bytes, limit).ok()?;
    (bytes.len() <= limit).then_some(bytes.len())
}

fn invalid<T>() -> StoreResult<T> {
    runtime_error("native verify_workspace_fix_proposals returned no answer")
}
