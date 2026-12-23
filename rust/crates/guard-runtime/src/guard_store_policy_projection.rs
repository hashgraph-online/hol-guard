//! Snapshot-bound read-side policy listing projection. The Python host still
//! owns keyring access, minting and generation refresh. A caller must hold
//! the policy-integrity generation lock across refresh and both calls; this
//! display-only method never authorizes an action, mints a key or refreshes
//! control state. Hosts must negotiate this feature before use.

use base64ct::{Base64UrlUnpadded, Encoding};
use guard_policy_snapshot::policy_integrity::is_remote_policy_source;
use rusqlite::Connection;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::guard_store_args::Args;
use crate::guard_store_db::{query_all, query_one, Row, StoreError, StoreResult};
use crate::guard_store_policy_source_context::policy_source_contexts;
use crate::package_authority_op::request_digest_with_limit;
use crate::policy_decision_lookup_op::{policy_integrity_result_for_row, policy_row_payload};

pub(crate) const FEATURE: &str = "guard-store-policy-decision-projection-v1";
pub(crate) const PLAN_METHOD: &str = "policy_decision_projection_plan";
pub(crate) const PROJECT_METHOD: &str = "policy_decision_projection";
const MAX_ROWS: usize = 1024;
const MAX_CONTEXT_ROWS: i64 = 4096;
const FRAME_BUDGET: i64 = 2 * 1024 * 1024 - 128 * 1024;
const MAX_CONTEXT_READ_BYTES: i64 = 16 * 1024 * 1024;
const ROW_FIXED: i64 = 2048;
const ESCAPE: i64 = 6;
const CONTEXT_COLUMNS: [(&str, &str); 3] = [
    ("runtime_receipts", "receipt_id, artifact_name, capabilities_summary, provenance_summary, source_scope, scanner_evidence_json, artifact_id, harness, artifact_hash, timestamp, approval_request_id"),
    ("artifact_inventory", "artifact_name, launch_command, source_scope, harness, artifact_id"),
    ("approval_requests", "request_id, artifact_name, launch_summary, launch_target, workspace, resolved_at, trigger_summary, resolution_scope, resolution_action, harness, artifact_id, artifact_hash"),
];
const INVALID: StoreError = StoreError::Invalid("native_guard_store_policy_projection_invalid");
const STALE: StoreError = StoreError::Invalid("native_guard_store_policy_projection_stale");
const BASE_COLUMNS: &str =
    "decision_id, harness, scope, artifact_id, artifact_hash, workspace, publisher,
    action, reason, owner, source, expires_at, updated_at";
const DOCUMENT_COLUMNS: &str =
    "policy_document_schema_version, policy_document_id, policy_document_digest,
    policy_rule_id, policy_provenance_json";
const INTEGRITY_COLUMNS: &str =
    "integrity_version, integrity_generation, payload_hash, payload_mac,
    integrity_key_id, signed_at";
const DOCUMENT_FIELDS: [&str; 5] = [
    "policy_document_schema_version",
    "policy_document_id",
    "policy_document_digest",
    "policy_rule_id",
    "policy_provenance_json",
];
const CONTEXT_KEYS: [&str; 5] = [
    "source_receipt_id",
    "remembered_command",
    "remembered_context",
    "workspace_label",
    "source_scope_path",
];

#[derive(Clone, Copy)]
enum Selection<'a> {
    List(Option<&'a str>),
    Get(i64),
}

impl<'a> Selection<'a> {
    fn parse(args: &Args<'a>) -> StoreResult<Self> {
        match args.str("selection")? {
            "list" if args.raw("decision_id").is_none() => Ok(Self::List(args.opt_str("harness")?)),
            "get" if args.raw("harness").is_none() => Ok(Self::Get(args.int("decision_id")?)),
            _ => Err(INVALID),
        }
    }

    fn wire(self) -> Value {
        match self {
            Self::List(harness) => json!({"selection": "list", "harness": harness}),
            Self::Get(decision_id) => json!({"selection": "get", "decision_id": decision_id}),
        }
    }

    fn needs_integrity(self, rows: &[Row]) -> bool {
        // Even an absent get refreshes with create_key=false in the old API.
        matches!(self, Self::Get(_)) || rows.iter().any(|row| !remote(row.get("source")))
    }

    fn rows(self, connection: &Connection) -> StoreResult<(Vec<Row>, i64, i64)> {
        let (document, suffix, params) = match self {
            Self::List(harness) => {
                let (suffix, params) = match harness {
                    Some(harness) => (
                        "and harness = ? order by updated_at desc",
                        vec![json!("approval-gate"), json!(harness)],
                    ),
                    None => ("order by updated_at desc", vec![json!("approval-gate")]),
                };
                (format!("{DOCUMENT_COLUMNS}, "), suffix, params)
            }
            Self::Get(decision_id) => (
                String::new(),
                "and decision_id = ?",
                vec![json!("approval-gate"), json!(decision_id)],
            ),
        };
        let sql = format!(
            "select {BASE_COLUMNS}, {document}{INTEGRITY_COLUMNS} from policy_decisions
             where not (source = ? and expires_at is not null) {suffix} limit 1025"
        );
        let columns = format!("{BASE_COLUMNS}, {document}{INTEGRITY_COLUMNS}");
        let (count, width, widest) = aggregate(connection, &columns, &sql, &params)?;
        let primary = width
            .saturating_mul(ESCAPE)
            .saturating_add(count.saturating_mul(ROW_FIXED));
        if count > MAX_ROWS as i64 || primary >= FRAME_BUDGET {
            return Err(INVALID);
        }
        let rows = query_all(connection, &sql, &params)?;
        Ok((rows, primary, widest))
    }
}

fn remote(source: Option<&Value>) -> bool {
    is_remote_policy_source(source.and_then(Value::as_str))
}

// Admission must be repeated by the native reader within the same snapshot
// as the selected rows. The host's separate preflight cannot bound a writer
// racing its RPC; all column and query fragments below are static SQL.
fn aggregate(
    connection: &Connection,
    columns: &str,
    query: &str,
    params: &[Value],
) -> StoreResult<(i64, i64, i64)> {
    let width = columns
        .split(',')
        .map(|column| format!("coalesce(length(cast({} as blob)),0)", column.trim()))
        .collect::<Vec<_>>()
        .join(" + ");
    let sql = format!(
        "select count(*) as n, coalesce(sum(width),0) as total, coalesce(max(width),0) as widest
         from (select {width} as width from ({query}))"
    );
    let row = query_one(connection, &sql, params)?.ok_or(INVALID)?;
    let read = |name| {
        row.get(name)
            .and_then(Value::as_i64)
            .filter(|v| *v >= 0)
            .ok_or(INVALID)
    };
    Ok((read("n")?, read("total")?, read("widest")?))
}

fn contexts_fit(
    connection: &Connection,
    count: i64,
    primary: i64,
    widest: i64,
) -> StoreResult<bool> {
    if count == 0 {
        return Ok(true);
    }
    let mut max_context = widest;
    let mut total = 0_i64;
    for (table, columns) in CONTEXT_COLUMNS {
        let query = format!(
            "select {columns} from {table} limit {}",
            MAX_CONTEXT_ROWS + 1
        );
        let (n, width, row_max) = match aggregate(connection, columns, &query, &[]) {
            Ok(result) => result,
            // Preserve the existing optional-context behavior if schema or
            // query is unavailable; do not read any context rows in that case.
            Err(StoreError::Sqlite(_)) => return Ok(false),
            Err(error) => return Err(error),
        };
        total = total.saturating_add(width);
        max_context = max_context.max(row_max);
        if n > MAX_CONTEXT_ROWS || total >= MAX_CONTEXT_READ_BYTES {
            return Err(INVALID);
        }
    }
    let context = count
        .saturating_mul(ESCAPE * 5)
        .saturating_mul(max_context.saturating_add(64));
    if primary.saturating_add(context) >= FRAME_BUDGET {
        return Err(INVALID);
    }
    Ok(true)
}

struct Snapshot {
    rows: Vec<Row>,
    needs_integrity: bool,
    state_marker: Option<String>,
    digest: String,
    contexts_fit: bool,
}

fn snapshot(connection: &Connection, selection: Selection<'_>) -> StoreResult<Snapshot> {
    let (rows, mut primary, widest) = selection.rows(connection)?;
    let needs_integrity = selection.needs_integrity(&rows);
    let state_marker = if needs_integrity {
        let marker_width = query_one(
            connection,
            "select length(cast(payload_json as blob)) as width from sync_state where state_key = 'policy_integrity'",
            &[],
        )?;
        if let Some(marker) = marker_width {
            let width = marker.get("width").and_then(Value::as_i64).ok_or(INVALID)?;
            // Mode and enforcement can be repeated on every projected row.
            primary = primary.saturating_add(
                width
                    .saturating_mul(ESCAPE)
                    .saturating_mul(rows.len() as i64 + 1),
            );
            if primary >= FRAME_BUDGET {
                return Err(INVALID);
            }
        }
        query_one(
            connection,
            "select payload_json from sync_state where state_key = 'policy_integrity'",
            &[],
        )?
        .map(|row| {
            row.get("payload_json")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or(INVALID)
        })
        .transpose()?
    } else {
        None
    };
    let contexts_fit = contexts_fit(connection, rows.len() as i64, primary, widest)?;
    // Bind the selected rows in display order, including all signed fields;
    // bind the raw marker, not merely its generation or a lossy parsed value.
    // No key bytes are in this digest. A limit error is explicit, never a
    // reason to accept a stale or partially projected list.
    let digest = request_digest_with_limit(
        &json!({"version": FEATURE, "selection": selection.wire(), "rows": &rows,
            "needs_integrity": needs_integrity, "state_marker": &state_marker}),
        guard_contracts::GUARD_STORE_MAX_REQUEST_BYTES,
    )
    .map_err(|_| INVALID)?;
    Ok(Snapshot {
        rows,
        needs_integrity,
        state_marker,
        digest,
        contexts_fit,
    })
}

pub(crate) fn plan(connection: &Connection, args: &Args<'_>) -> StoreResult<Value> {
    let snapshot = snapshot(connection, Selection::parse(args)?)?;
    Ok(json!({"snapshot_sha256": snapshot.digest, "needs_integrity": snapshot.needs_integrity}))
}

struct Evidence<'a> {
    state: &'a Value,
    mode: &'a str,
    key: Option<Zeroizing<Vec<u8>>>,
    key_id: Option<&'a str>,
    generation: Option<i64>,
}

impl<'a> Evidence<'a> {
    fn parse(args: &Args<'a>, snapshot: &Snapshot) -> StoreResult<Option<Self>> {
        let state = args.raw("integrity_state");
        let encoded = args.opt_str("integrity_key_b64")?;
        let key_id = args.opt_str("integrity_key_id")?;
        if !snapshot.needs_integrity {
            if state.is_some() || encoded.is_some() || key_id.is_some() {
                return Err(INVALID);
            }
            return Ok(None);
        }
        let state = state.filter(|state| state.is_object()).ok_or(INVALID)?;
        // Python computes this state through its current backend and refresh
        // lifecycle. Require exact agreement with the persisted marker in the
        // same snapshot. The host selects its compatibility lane before any
        // plan when the generation lock cannot be acquired; a deferred
        // refresh therefore cannot reach this method through the new lane.
        let persisted = snapshot.state_marker.as_deref().ok_or(STALE)?;
        let persisted: Value = serde_json::from_str(persisted).map_err(|_| STALE)?;
        if &persisted != state {
            return Err(STALE);
        }
        let mode = state
            .get("mode")
            .and_then(Value::as_str)
            .filter(|mode| matches!(*mode, "protected" | "degraded"))
            .ok_or(INVALID)?;
        let generation = match state.get("generation") {
            Some(Value::Null) => None,
            Some(value) => Some(
                value
                    .as_i64()
                    .filter(|generation| *generation >= 0)
                    .ok_or(INVALID)?,
            ),
            None => return Err(INVALID),
        };
        if state.get("enforcement").and_then(Value::as_str).is_none() {
            return Err(INVALID);
        }
        let state_key_id = match state.get("key_id") {
            Some(Value::Null) => None,
            Some(value) => Some(value.as_str().filter(|id| !id.is_empty()).ok_or(INVALID)?),
            None => return Err(INVALID),
        };
        let key = match (encoded, key_id) {
            (None, None) => None,
            (Some(encoded), Some(key_id)) if !key_id.is_empty() && Some(key_id) == state_key_id => {
                let decoded =
                    Zeroizing::new(Base64UrlUnpadded::decode_vec(encoded).map_err(|_| INVALID)?);
                if decoded.len() != 32 {
                    return Err(INVALID);
                }
                Some(decoded)
            }
            _ => return Err(STALE),
        };
        // Absence of a key is a diagnostic unknown_key/degraded result, not a
        // usable authorization. A different known ID must never be accepted.
        Ok(Some(Self {
            state,
            mode,
            key,
            key_id,
            generation,
        }))
    }
}

fn project_row(row: Row, evidence: Option<&Evidence<'_>>) -> StoreResult<Value> {
    let row = Value::Object(row);
    // Live schema uses integer affinity and text fields. An out-of-contract
    // corrupted row is rejected rather than silently changing Python's output.
    for field in ["decision_id", "integrity_version", "integrity_generation"] {
        if !row[field].is_null() && row[field].as_i64().is_none() {
            return Err(INVALID);
        }
    }
    for field in ["harness", "scope", "action", "source", "updated_at"] {
        if row[field].as_str().is_none() {
            return Err(INVALID);
        }
    }
    let remote = remote(row.get("source"));
    let evidence = if remote {
        None
    } else {
        Some(evidence.ok_or(INVALID)?)
    };
    let result = evidence.map(|e| {
        policy_integrity_result_for_row(
            &row,
            e.mode,
            e.key.as_ref().map(|key| key.as_slice()),
            e.key_id,
            e.generation,
        )
    });
    let mut projected = policy_row_payload(&row, result.as_ref(), evidence.map(|e| e.state));
    let fields = projected.as_object_mut().ok_or(INVALID)?;
    // Authorization-only flags are not part of the existing display API.
    fields.remove("fresh_local_approval");
    fields.remove("durable_exact_approval");
    for name in DOCUMENT_FIELDS {
        if let Some(value) = row.get(name).filter(|value| !value.is_null()) {
            if !value.is_string() {
                return Err(INVALID);
            }
            fields.insert(name.to_owned(), value.clone());
        }
    }
    Ok(projected)
}

fn attach_contexts(connection: &Connection, rows: &mut [Value]) -> bool {
    let request = json!({"items": rows.iter().map(|row| json!({
        "harness": row["harness"], "artifact_id": row["artifact_id"],
        "artifact_hash": row["artifact_hash"], "workspace": row["workspace"],
        "reason": row["reason"], "action": row["action"], "updated_at": row["updated_at"],
    })).collect::<Vec<_>>()});
    let Ok(contexts) =
        policy_source_contexts(connection, &Args(request.as_object().expect("object")))
    else {
        return false;
    };
    let Some(contexts) = contexts.as_array() else {
        return false;
    };
    if contexts.len() != rows.len()
        || contexts.iter().any(|context| {
            !context.is_null()
                && !context.as_object().is_some_and(|fields| {
                    !fields.is_empty()
                        && fields.iter().all(|(key, value)| {
                            CONTEXT_KEYS.contains(&key.as_str()) && value.is_string()
                        })
                })
        })
    {
        return false;
    }
    for (row, context) in rows.iter_mut().zip(contexts) {
        if let Some(fields) = context.as_object() {
            row.as_object_mut()
                .expect("projected object")
                .extend(fields.clone());
        }
    }
    true
}

pub(crate) fn project(connection: &Connection, args: &Args<'_>) -> StoreResult<Value> {
    let snapshot = snapshot(connection, Selection::parse(args)?)?;
    if args.str("snapshot_sha256")? != snapshot.digest {
        return Err(STALE);
    }
    let evidence = Evidence::parse(args, &snapshot)?;
    let mut rows = snapshot
        .rows
        .into_iter()
        .map(|row| project_row(row, evidence.as_ref()))
        .collect::<StoreResult<Vec<_>>>()?;
    let contexts_available = snapshot.contexts_fit && attach_contexts(connection, &mut rows);
    let result = json!({"snapshot_sha256": snapshot.digest, "rows": rows, "contexts_available": contexts_available});
    // Reserve the same framing margin as the host, and check the actual
    // serialized projection before the resident adds the response envelope.
    if serde_json::to_vec(&result).map_err(|_| INVALID)?.len() >= FRAME_BUDGET as usize {
        return Err(INVALID);
    }
    Ok(result)
}

#[cfg(test)]
#[path = "guard_store_policy_projection_tests.rs"]
mod tests;
