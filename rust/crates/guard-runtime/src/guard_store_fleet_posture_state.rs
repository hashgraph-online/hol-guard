//! `fleet_posture_state`, `set_fleet_posture_reporting`,
//! `request_full_fleet_inventory`, `commit_fleet_posture_sent`,
//! `fleet_posture_hash_key` and `stored_fleet_posture_hash_key`: the
//! `sync_state` rows that steer the fleet posture report.
//!
//! Port of the settings, full-inventory request and "last sent" bookkeeping
//! `runtime/fleet_posture.py` kept in Python. Python still collects the
//! posture and the native runner builds the payload; the store reads and
//! writes the rows that decide what the next report carries.

use rusqlite::Connection;
use serde_json::{json, Map, Value};

use crate::guard_store_args::Args;
use crate::guard_store_db::{value_error, StoreError, StoreResult};
use crate::guard_store_sync_state::{read_payload, write_encoded};

/// `LAST_SENT_STATE_KEY`.
const LAST_SENT_KEY: &str = "fleet_posture_last";
/// `SETTINGS_STATE_KEY`.
const SETTINGS_KEY: &str = "fleet_posture_settings";
/// `FORCE_FULL_STATE_KEY`.
const FORCE_FULL_KEY: &str = "fleet_posture_force_full";
pub(crate) const CLI_STATUS_FEATURE: &str = "guard-store-cloud-cli-status-v1";
pub(crate) const CLI_STATUS_METHOD: &str = "cloud_cli_status";

/// Whether `method` is one of the fleet posture state methods.
pub(crate) fn handles(method: &str) -> bool {
    matches!(
        method,
        "fleet_posture_state"
            | CLI_STATUS_METHOD
            | "set_fleet_posture_reporting"
            | "request_full_fleet_inventory"
            | "commit_fleet_posture_sent"
            | "fleet_posture_cached_diagnostics"
            | "record_fleet_posture_diagnostics"
            | "fleet_posture_cached_runtimes"
            | "record_fleet_posture_runtimes"
            | "fleet_posture_hash_key"
            | "stored_fleet_posture_hash_key"
    )
}

pub(crate) fn dispatch(
    connection: &Connection,
    method: &str,
    args: &Args<'_>,
) -> StoreResult<Value> {
    match method {
        "fleet_posture_state" => state_method(connection, args),
        CLI_STATUS_METHOD => cli_status_method(connection, args),
        "set_fleet_posture_reporting" => set_reporting_method(connection, args),
        "request_full_fleet_inventory" => request_full_method(connection, args),
        "commit_fleet_posture_sent" => commit_sent_method(connection, args),
        "fleet_posture_cached_diagnostics" => diagnostics::cached_method(connection, args),
        "record_fleet_posture_diagnostics" => diagnostics::record_method(connection, args),
        "fleet_posture_cached_runtimes" => runtimes::cached_method(connection, args),
        "record_fleet_posture_runtimes" => runtimes::record_method(connection, args),
        "fleet_posture_hash_key" => hash_key::method(connection, args),
        "stored_fleet_posture_hash_key" => hash_key::stored_method(connection),
        _ => Err(StoreError::Invalid("native_guard_store_method_unknown")),
    }
}

fn object_row(connection: &Connection, key: &str) -> StoreResult<Option<Map<String, Value>>> {
    Ok(match read_payload(connection, key)? {
        Some(Value::Object(row)) => Some(row),
        _ => None,
    })
}

fn write(connection: &Connection, key: &str, payload: &Value, now: &str) -> StoreResult<()> {
    let encoded =
        serde_json::to_string(payload).map_or_else(|_| value_error("invalid_payload"), Ok)?;
    write_encoded(connection, key, &encoded, now)
}

/// `full_inventory_requested`: the request row is a non-empty object.
fn full_inventory_requested(connection: &Connection) -> StoreResult<bool> {
    Ok(object_row(connection, FORCE_FULL_KEY)?.is_some_and(|row| !row.is_empty()))
}

struct FleetState {
    opted_out: bool,
    last_sent: Option<Map<String, Value>>,
    full: bool,
}

fn state_values(connection: &Connection) -> StoreResult<FleetState> {
    let opted_out = object_row(connection, SETTINGS_KEY)?
        .is_some_and(|row| row.get("enabled") == Some(&Value::Bool(false)));
    let last_sent = object_row(connection, LAST_SENT_KEY)?;
    let full = full_inventory_requested(connection)?;
    Ok(FleetState {
        opted_out,
        last_sent,
        full,
    })
}

/// `fleet_posture_state`: whether the user opted out of detailed reports,
/// whether a full inventory was requested, and the last accepted snapshot.
///
/// The opt-out holds only for a settings object whose `enabled` is `false`.
/// `last_sent` is the stored object, possibly empty, or `null`. The passive
/// status projection omits inventory items it does not display.
pub(crate) fn state_method(connection: &Connection, args: &Args<'_>) -> StoreResult<Value> {
    let FleetState {
        opted_out,
        last_sent,
        full,
    } = state_values(connection)?;
    let mut state = Map::new();
    state.insert("opted_out".into(), json!(opted_out));
    state.insert("full_inventory_requested".into(), json!(full));
    if args.raw("status_projection") == Some(&Value::Bool(true)) {
        state.insert(
            "last_sent_status".into(),
            last_sent_status(last_sent.as_ref()),
        );
    } else {
        state.insert(
            "last_sent".into(),
            last_sent.map_or(Value::Null, Value::Object),
        );
    }
    Ok(Value::Object(state))
}

/// A distinct method lets a foreign older resident refuse it by name.
/// The current client's existing isolated snapshot reader can then answer
/// locally without changing the older resident or trying a second view.
fn cli_status_method(connection: &Connection, args: &Args<'_>) -> StoreResult<Value> {
    if args.0.len() != 2 {
        return value_error("invalid_cli_status");
    }
    let (Some(managed), Some(now)) = (
        args.raw("managed").and_then(Value::as_bool),
        args.raw("generated_at").and_then(Value::as_str),
    ) else {
        return value_error("invalid_cli_status");
    };
    let FleetState {
        opted_out,
        last_sent,
        full,
    } = state_values(connection)?;
    // Reuse the existing Cloud row reader inside this same deferred
    // transaction. Its malformed/missing-row behavior is unchanged;
    // unrelated status rows never leave the resident in this view.
    let cloud = super::cloud_status_rows::rows_method(connection)?;
    Ok(json!({
        "generated_at": now,
        "last_sync_at": cloud["last_sync_at"],
        "fleet_posture": {
            "reporting": if opted_out && !managed { "minimal" } else { "full" },
            "managed": managed,
            "opt_out_ignored": opted_out && managed,
            "full_inventory_requested": full,
            "last_sent": last_sent_status(last_sent.as_ref()),
        },
    }))
}

fn last_sent_status(last_sent: Option<&Map<String, Value>>) -> Value {
    let Some(row) = last_sent.filter(|row| !row.is_empty()) else {
        return Value::Null;
    };
    let summary = row.get("summary").and_then(Value::as_object);
    let client = summary
        .and_then(|value| value.get("client"))
        .and_then(Value::as_object);
    let policy = summary
        .and_then(|value| value.get("policy"))
        .and_then(Value::as_object);
    json!({
        "sent_at": row.get("sentAt"),
        "inventory_mode": row.get("mode"),
        "inventory_digest": row.get("inventoryDigest"),
        "inventory_items_tracked": row.get("inventoryItemsTracked"),
        "payload_bytes": row.get("payloadBytes"),
        "client_version": client.and_then(|value| value.get("version")),
        "tools": row.get("tools").and_then(Value::as_object).cloned().unwrap_or_default(),
        "policy_status": policy.and_then(|value| value.get("status")),
        "policy_bundle_version": policy.and_then(|value| value.get("appliedBundleVersion")),
    })
}

/// `set_fleet_posture_reporting`: store the opt-out choice and return the
/// new settings record.
pub(crate) fn set_reporting_method(connection: &Connection, args: &Args<'_>) -> StoreResult<Value> {
    let enabled = args
        .raw("enabled")
        .and_then(Value::as_bool)
        .map_or_else(|| value_error("invalid_enabled"), Ok)?;
    let now = args.str("now")?;
    let record = json!({"enabled": enabled, "updatedAt": now});
    write(connection, SETTINGS_KEY, &record, now)?;
    Ok(json!({"record": record}))
}

/// `request_full_inventory`: make the next report carry the full inventory.
pub(crate) fn request_full_method(connection: &Connection, args: &Args<'_>) -> StoreResult<Value> {
    let source = args
        .opt_str("source")?
        .filter(|source| !source.is_empty())
        .map_or_else(|| value_error("invalid_source"), Ok)?;
    let now = args.str("now")?;
    write(
        connection,
        FORCE_FULL_KEY,
        &json!({"requestedAt": now, "source": source}),
        now,
    )?;
    Ok(Value::Null)
}

/// `commit_fleet_posture_sent`: record the snapshot Guard Cloud accepted and,
/// when that report advanced the inventory, clear a pending full-inventory
/// request. Both rows change in the same store transaction.
pub(crate) fn commit_sent_method(connection: &Connection, args: &Args<'_>) -> StoreResult<Value> {
    let Some(Value::Object(next_state)) = args.raw("next_state") else {
        return value_error("invalid_next_state");
    };
    let next_state = joined_items(next_state)?;
    let advanced = args.flag("advanced_inventory")?;
    let now = args.str("now")?;
    write(connection, LAST_SENT_KEY, &next_state, now)?;
    let cleared = advanced && full_inventory_requested(connection)?;
    if cleared {
        write(connection, FORCE_FULL_KEY, &json!({}), now)?;
    }
    Ok(json!({"cleared_full_inventory_request": cleared}))
}

/// The snapshot with its tracked `items` joined back into one object. The
/// request parser caps how many keys one object may hold, so Python sends a
/// large item map as a list of smaller objects.
fn joined_items(next_state: &Map<String, Value>) -> StoreResult<Value> {
    let mut state = next_state.clone();
    if let Some(Value::Array(chunks)) = next_state.get("items") {
        let mut items = Map::new();
        for chunk in chunks {
            let Value::Object(chunk) = chunk else {
                return value_error("invalid_next_state");
            };
            items.extend(chunk.clone());
        }
        state.insert("items".to_owned(), Value::Object(items));
    }
    Ok(Value::Object(state))
}

#[path = "guard_store_fleet_posture_diagnostics.rs"]
mod diagnostics;

#[path = "guard_store_fleet_posture_runtimes.rs"]
mod runtimes;

#[path = "guard_store_fleet_posture_hash_key.rs"]
mod hash_key;

#[cfg(test)]
#[path = "guard_store_fleet_posture_state_tests.rs"]
mod tests;
