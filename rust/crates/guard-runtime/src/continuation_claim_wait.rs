//! Observe a competing continuation claim without tying up a resident lane.

use std::time::{Duration, Instant};

use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::local_store_read::{
    open_read_only, require_store_path, schema_version, SUPPORTED_SCHEMA_VERSION,
};

pub(crate) const FEATURE: &str = "continuation-claim-wait-v1";
pub(crate) const COMMAND: &str = "continuation-claim-wait";
const REQUEST_SCHEMA: &str = "guard-continuation-claim-wait-request.v1";
const RESULT_SCHEMA: &str = "guard-continuation-claim-wait-result.v1";
const MAX_WAIT_MS: u64 = 500;
const READ_INTERVAL: Duration = Duration::from_millis(10);
const STORE_UNAVAILABLE: &str = "continuation_claim_wait_store_unavailable";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    request_id: String,
    guard_home: String,
    store_path: String,
    claim_request_id: String,
    offer: Value,
    action: String,
    wait_ms: u64,
}

pub(crate) fn run(input: &[u8]) -> Result<Value, String> {
    let request: Request = serde_json::from_slice(input)
        .map_err(|_| "continuation_claim_wait_invalid_request".to_owned())?;
    if request.schema != REQUEST_SCHEMA
        || request.request_id.is_empty()
        || request.request_id.len() > 128
        || request.claim_request_id.is_empty()
        || request.wait_ms > MAX_WAIT_MS
        || !matches!(request.action.as_str(), "allow_once" | "block")
    {
        return Err("continuation_claim_wait_invalid_request".to_owned());
    }
    let deadline = Instant::now() + Duration::from_millis(request.wait_ms);
    let path = require_store_path(&request.store_path, &request.guard_home)
        .map_err(|_| "continuation_claim_wait_invalid_path".to_owned())?;
    let connection = open_read_only(&path)
        .map_err(|_| STORE_UNAVAILABLE.to_owned())?
        .ok_or_else(|| STORE_UNAVAILABLE.to_owned())?;
    // Give the first look the same short SQLite lock budget as later looks.
    set_busy_budget(&connection, deadline)?;
    if schema_version(&connection)
        .map_err(|_| STORE_UNAVAILABLE.to_owned())?
        .is_some_and(|version| version > SUPPORTED_SCHEMA_VERSION)
    {
        return Err(STORE_UNAVAILABLE.to_owned());
    }
    let result = wait_for_result(&connection, &request, deadline)?;
    Ok(json!({"schema": RESULT_SCHEMA, "request_id": request.request_id, "result": result}))
}

fn set_busy_budget(connection: &Connection, deadline: Instant) -> Result<(), String> {
    connection
        .busy_timeout(READ_INTERVAL.min(deadline.saturating_duration_since(Instant::now())))
        .map_err(|_| STORE_UNAVAILABLE.to_owned())
}

fn wait_for_result(
    connection: &Connection,
    request: &Request,
    deadline: Instant,
) -> Result<Value, String> {
    let mut replay = json!({"offer": request.offer, "action": request.action});
    loop {
        set_busy_budget(connection, deadline)?;
        // No read transaction spans the sleep. Every query sees newly committed
        // rows, including a result written by a different resident or process.
        match crate::codex_request_resume_store::resume(connection, &request.claim_request_id) {
            Ok(prior) => {
                replay["prior"] = json!(prior);
                let mut plan = crate::continuation_authority_op::replay_plan(&replay)?;
                if !plan["result"].is_null() {
                    return Ok(plan["result"].take());
                }
            }
            Err(crate::guard_store_db::StoreError::Sqlite(rusqlite::Error::SqliteFailure(
                code,
                _,
            ))) if matches!(
                code.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            ) => {}
            Err(_) => return Err(STORE_UNAVAILABLE.to_owned()),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(Value::Null);
        }
        std::thread::sleep(READ_INTERVAL.min(remaining));
    }
}
