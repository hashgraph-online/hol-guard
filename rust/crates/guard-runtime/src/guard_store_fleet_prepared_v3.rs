//! Private stateless fleet preparation. No resident state, raw-row reply or expiry.
use guard_contracts::{RunnerAuthorityRequestV1, RUNNER_AUTHORITY_MAX_BYTES};
use rusqlite::Connection;
use serde_json::{json, Map, Value};

use crate::guard_store_args::Args;
use crate::guard_store_db::{StoreError, StoreResult};
use crate::runner_authority_op::{KindResult, ERR_INVALID, ERR_TOO_LARGE};
#[path = "guard_store_fleet_prepared_v3_transport.rs"]
mod transport;
use transport::{canonical_len, request_cost, utf8_len};
#[cfg(test)]
use transport::{legacy_request, old_result};
#[path = "guard_store_fleet_prepared_v3_rows.rs"]
mod rows;
use rows::{chunks, collect};
#[cfg(test)]
use rows::{read_table, AIBOM};

pub(crate) const PREPARE: &str = "fleet_inventory_prepare_v3";
pub(crate) const FINISH: &str = "fleet_inventory_finish_v3";
pub(crate) const FEATURE: &str = "native-fleet-posture-stateless-v3";
const CAPTURE_BYTES: usize = 1024 * 1024;
const INVALID: StoreError = StoreError::Invalid("native_guard_store_fleet_preparation_invalid");
const KNOWN: [&str; 6] = [
    "hash_key",
    "last",
    "now",
    "force_full",
    "detail",
    "max_payload_bytes",
];

fn known(args: &Map<String, Value>) -> Result<Map<String, Value>, &'static str> {
    let pairs = KNOWN
        .into_iter()
        .map(|key| Ok((key.to_owned(), args.get(key).cloned().ok_or(ERR_INVALID)?)));
    pairs.collect()
}

fn binding(home: &str, known: &Map<String, Value>) -> Option<String> {
    let mut bytes = Vec::new();
    let value = json!({"domain":"fleet-inventory-stateless-v3","home":home,"known":known});
    guard_contracts::write_canonical_json_with_limit(
        &value,
        &mut bytes,
        CAPTURE_BYTES,
        ERR_INVALID,
    )
    .ok()?;
    Some(guard_policy_snapshot::digest_bytes(&bytes))
}

fn legacy_required() -> Value {
    json!({"status":"legacy_required"})
}

pub(crate) fn prepare(connection: &Connection, home: &str, args: &Args) -> StoreResult<Value> {
    if args.0.len() != KNOWN.len() {
        return Err(INVALID);
    }
    let known = known(args.0).map_err(|_| INVALID)?;
    let Some(binding) = binding(home, &known) else {
        return Ok(legacy_required());
    };
    let Some(rows) = collect(connection, home)? else {
        return Ok(legacy_required());
    };
    let old_rows = chunks(&rows);
    let Some(old_rows_ascii) = canonical_len(&old_rows) else {
        return Ok(legacy_required());
    };
    let Some(old_rows_utf8) = utf8_len(&old_rows) else {
        return Ok(legacy_required());
    };
    let mut old_args = known.clone();
    old_args.insert("rows".to_owned(), old_rows);
    let id = "00000000000000000000000000000000";
    let Some(old_cost) = request_cost(home, "fleet_posture_build", &old_args, id) else {
        return Ok(legacy_required());
    };
    let Ok(data) = crate::fleet_posture_inventory::prepare_from_rows(&known, &rows) else {
        return Ok(legacy_required());
    };
    let prepared = json!({"schema":"fleet-inventory-prepared.v3","binding":binding,
        "old_rows_ascii":old_rows_ascii,"old_rows_utf8":old_rows_utf8,"data":data});
    // GuardStore prepare response is small enough for the enclosing 2MiB
    // transport result. Also require the replacement itself to be no larger
    // than the old rows request in BOTH encodings. Host sections are identical
    // later; the precise difference in overhead remains unchanged.
    if canonical_len(&prepared).is_none_or(|n| n > CAPTURE_BYTES) {
        return Ok(legacy_required());
    }
    let mut new_args = known;
    new_args.insert("prepared".to_owned(), prepared.clone());
    let Some(new_cost) = request_cost(home, FINISH, &new_args, id) else {
        return Ok(legacy_required());
    };
    if new_cost.0 > old_cost.0 || new_cost.1 > old_cost.1 {
        return Ok(legacy_required());
    }
    Ok(json!({"status":"prepared","prepared":prepared}))
}

fn rows_cost(prepared: &Map<String, Value>, key: &str) -> Result<usize, &'static str> {
    let value = prepared
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or(ERR_INVALID)?;
    if !(4..=RUNNER_AUTHORITY_MAX_BYTES).contains(&value) {
        return Err(ERR_INVALID);
    }
    Ok(value)
}

pub(crate) fn finish(request: &RunnerAuthorityRequestV1) -> KindResult {
    let args = request.args.as_object().ok_or(ERR_INVALID)?;
    if args.contains_key("rows") {
        return Err(ERR_INVALID);
    }
    let carrier = args.get("prepared").ok_or(ERR_INVALID)?;
    // Independently uphold the advertised carrier cap before decoding any
    // typed plan. A direct caller cannot rely on the prepare-side limit.
    let mut measured = Vec::new();
    guard_contracts::write_canonical_json_with_limit(
        carrier,
        &mut measured,
        CAPTURE_BYTES,
        ERR_TOO_LARGE,
    )?;
    if utf8_len(carrier).is_none_or(|n| n > CAPTURE_BYTES) {
        return Err(ERR_TOO_LARGE);
    }
    let prepared = carrier.as_object().ok_or(ERR_INVALID)?;
    if prepared.len() != 5
        || prepared.get("schema").and_then(Value::as_str) != Some("fleet-inventory-prepared.v3")
    {
        return Err(ERR_INVALID);
    }
    let known = known(args)?;
    let expected = binding(&request.guard_home, &known).ok_or(ERR_INVALID)?;
    if prepared.get("binding").and_then(Value::as_str) != Some(expected.as_str()) {
        return Err(ERR_INVALID);
    }
    let rows_ascii = rows_cost(prepared, "old_rows_ascii")?;
    let rows_utf8 = rows_cost(prepared, "old_rows_utf8")?;
    if rows_utf8 > rows_ascii {
        return Err(ERR_INVALID);
    }
    let mut old_args = args.clone();
    old_args.remove("prepared");
    old_args.insert("rows".to_owned(), Value::Null);
    // Exact old request with a four-byte placeholder and actual host fields.
    // The old rows shape was independently checked before returning the
    // prepared carrier, and actual host fields passed this same strict parser.
    let (ascii, utf8) = request_cost(
        &request.guard_home,
        "fleet_posture_build",
        &old_args,
        &request.request_id,
    )
    .ok_or(ERR_TOO_LARGE)?;
    if ascii.saturating_sub(4).saturating_add(rows_ascii) > RUNNER_AUTHORITY_MAX_BYTES
        || utf8.saturating_sub(4).saturating_add(rows_utf8) > RUNNER_AUTHORITY_MAX_BYTES
    {
        return Err(ERR_TOO_LARGE);
    }
    // Telemetry-only: no authority to execute/approve/commit. Direct callers
    // could already supply arbitrary raw rows; the actual request is still
    // independently bounded and the decoded carrier is strictly validated.
    crate::fleet_posture_inventory::build_prepared(args, prepared.get("data").ok_or(ERR_INVALID)?)
}

// Keep the existing request evaluator at its file limit. All old runner
// kinds still call the identical pure dispatch.
pub(crate) fn dispatch_or_finish(request: &RunnerAuthorityRequestV1) -> KindResult {
    if request.kind == FINISH {
        finish(request)
    } else {
        crate::runner_authority_op::dispatch(&request.kind, &request.args)
    }
}

#[cfg(test)]
#[path = "guard_store_fleet_prepared_v3_tests.rs"]
mod tests;
