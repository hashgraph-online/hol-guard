//! Read the complete consumer artifact history in one store snapshot.
//! Existing inventory, event, advisory and receipt readers own selection.
//! The legacy Python decoder still handles exceptional JSON representations;
//! an explicit no-write reply, never a transport failure, requests that path.

use guard_runtime_pyjson::read_string_fields;
use rusqlite::Connection;
use serde_json::{json, Value};

use crate::guard_store_args::Args;
use crate::guard_store_db::{StoreError, StoreResult};

pub(crate) const FEATURE: &str = "guard-store-consumer-history-v1";
const EVENT_LIMIT: usize = 1000;
const ADVISORY_LIMIT: usize = 200;
const MAX_OUTPUT_BYTES: usize = 512 * 1024;
// The old operations return each page (or inventory item) inside a full
// resident result envelope. Reserve more than that fixed overhead. A value
// near the frame boundary must take the exact legacy transport/decoder path,
// rather than become a successful projected read only because it is smaller.
const LEGACY_PAYLOAD_BYTES: usize = crate::MAX_NATIVE_RESPONSE_BYTES - 4096;
// Raw bytes before JSON quoting. Conservatively send larger first rows to
// the old reader before cloning them into this snapshot's page.
const ADVISORY_RAW_ROW_BYTES: i64 = 512 * 1024;
const INVALID: StoreError = StoreError::Invalid("native_guard_store_consumer_history_invalid");

struct DecodeLimits {
    max_int_digits: usize,
    validate_depth: usize,
}

fn decode(text: &str, limits: &DecodeLimits) -> Option<Value> {
    // Validate every stored row, even one later discarded by the publisher
    // or artifact filter. Python's integer and recursion limits apply before
    // filtering. The exact Python decoder handles unusual JSON/escaped
    // surrogates, rather than reporting an absent history.
    let parsed = read_string_fields::<0>(text, [], limits.max_int_digits).ok()?;
    if parsed.depth >= limits.validate_depth {
        return None;
    }
    serde_json::from_str(text).ok()
}

fn fits_legacy_response(value: &Value) -> bool {
    // Count without allocating a second escaped JSON buffer.
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(bytes.len());
            if self.0 > LEGACY_PAYLOAD_BYTES {
                return Err(std::io::Error::other("legacy response budget"));
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(&mut Count(0), value).is_ok()
}

fn field<'a>(row: &'a Value, key: &str) -> StoreResult<&'a str> {
    row.get(key).and_then(Value::as_str).ok_or(INVALID)
}

fn push_bounded(items: &mut Vec<Value>, used: &mut usize, item: Value) -> bool {
    let Ok(encoded) = serde_json::to_vec(&item) else {
        return false;
    };
    *used = (*used).saturating_add(encoded.len()).saturating_add(1);
    if *used > MAX_OUTPUT_BYTES {
        return false;
    }
    items.push(item);
    true
}

fn events(
    connection: &Connection,
    artifact_id: &str,
    limits: &DecodeLimits,
) -> StoreResult<Option<Vec<Value>>> {
    let mut names = Vec::new();
    let mut used = 0;
    let mut remaining = EVENT_LIMIT;
    let mut before = Value::Null;
    while remaining > 0 {
        // Preserve the previous global limit, ordering, cursor and row-size
        // masking. Never move the artifact filter ahead of this limit.
        let args = json!({"limit": remaining, "before": before});
        let page = crate::guard_store_cloud_events::list_log(
            connection,
            "list_events",
            &Args(args.as_object().ok_or(INVALID)?),
        )?;
        if !fits_legacy_response(&page) {
            return Ok(None);
        }
        let items = page["items"].as_array().ok_or(INVALID)?;
        let more = page["more"].as_bool().ok_or(INVALID)?;
        if items.len() > remaining || (more && items.is_empty()) {
            return Err(INVALID);
        }
        for row in items {
            let name = field(row, "event_name")?;
            let text = field(row, "payload_json")?;
            let Some(payload) = decode(text, limits) else {
                return Ok(None);
            };
            if payload.get("artifact_id").and_then(Value::as_str) == Some(artifact_id) {
                if !push_bounded(&mut names, &mut used, json!(name)) {
                    return Ok(None);
                }
            }
        }
        remaining -= items.len();
        if !more || remaining == 0 {
            break;
        }
        let last = items.last().ok_or(INVALID)?;
        let next = json!({"occurred_at": field(last, "occurred_at")?, "event_id": last["event_id"].as_i64().ok_or(INVALID)?});
        if before == next {
            return Err(INVALID);
        }
        before = next;
    }
    Ok(Some(names))
}

fn optional_bool(value: Option<&Value>) -> Option<bool> {
    match value {
        None | Some(Value::Null) => Some(false),
        Some(Value::Bool(value)) => Some(*value),
        // Python accepts truthy containers, nonfinite numbers and unusual
        // string values. Keep their exact old decoding on the legacy path.
        _ => None,
    }
}

fn advisory_projection(payload: &Value, publisher: &str) -> Option<Option<Value>> {
    if payload.get("publisher").and_then(Value::as_str) != Some(publisher) {
        return Some(None);
    }
    let severity = match payload.get("severity") {
        None => "",
        Some(Value::String(value)) => value.as_str(),
        // Python str() renders compound or noncanonical values differently.
        _ => return None,
    };
    let signature = optional_bool(payload.get("signatureVerified"))?;
    let attestation = optional_bool(payload.get("attestationVerified"))?;
    let advisory_id = payload
        .get("advisoryId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    Some(Some(json!({
        "severity": severity,
        "signature_verified": signature,
        "attestation_verified": attestation,
        "advisory_id": advisory_id,
    })))
}

fn advisories(
    connection: &Connection,
    publisher: Option<&str>,
    limits: &DecodeLimits,
) -> StoreResult<Option<Vec<Value>>> {
    let mut selected = Vec::new();
    let mut used = 0;
    let Some(publisher) = publisher else {
        return Ok(Some(selected));
    };
    // SQL measures the same globally capped raw set without transferring its
    // oversized cells into Rust. Do NOT filter by publisher before the cap.
    let oversized: bool = connection.query_row(
        "select exists(select 1 from (select length(cast(publisher_key as blob)) + \
         length(cast(payload_json as blob)) + length(cast(updated_at as blob)) as raw_bytes \
         from publisher_cache order by updated_at desc, rowid asc limit ?) \
         where raw_bytes > ?)",
        (ADVISORY_LIMIT as i64, ADVISORY_RAW_ROW_BYTES),
        |row| row.get(0),
    )?;
    if oversized {
        return Ok(None);
    }
    let mut remaining = ADVISORY_LIMIT;
    let mut after = Value::Null;
    while remaining > 0 {
        // Same raw pagination and tie ordering as list_cached_advisories.
        let args = json!({"limit": remaining, "after": after});
        let page = crate::guard_store_advisory_cache::cli_raw_page(
            connection,
            &Args(args.as_object().ok_or(INVALID)?),
        )?;
        if !fits_legacy_response(&page) {
            return Ok(None);
        }
        let rows = page["rows"].as_array().ok_or(INVALID)?;
        if rows.len() > remaining {
            return Err(INVALID);
        }
        for row in rows {
            let text = field(row, "payload_json")?;
            let Some(payload) = decode(text, limits) else {
                return Ok(None);
            };
            let Some(item) = advisory_projection(&payload, publisher) else {
                return Ok(None);
            };
            if let Some(item) = item {
                if !push_bounded(&mut selected, &mut used, item) {
                    return Ok(None);
                }
            }
        }
        remaining -= rows.len();
        let more = page["more"].as_bool().ok_or(INVALID)?;
        let next = &page["next"];
        if !more || rows.is_empty() || next.is_null() || remaining == 0 {
            break;
        }
        if &after == next {
            return Err(INVALID);
        }
        after = next.clone();
    }
    Ok(Some(selected))
}

fn legacy_decode() -> Value {
    json!({"outcome": "legacy_decode_required"})
}

/// The per-artifact history read. The dispatch layer owns the deferred
/// Snapshot transaction. Reads only; no authority or scoring is recomputed.
pub(crate) fn history(connection: &Connection, args: &Args<'_>) -> StoreResult<Value> {
    let artifact_id = args.str("artifact_id")?;
    let publisher = args.opt_str("publisher")?;
    let limits = DecodeLimits {
        max_int_digits: usize::try_from(args.int("max_int_digits")?).map_err(|_| INVALID)?,
        validate_depth: usize::try_from(args.int("validate_depth")?).map_err(|_| INVALID)?,
    };
    if !(1..=128).contains(&limits.validate_depth) {
        return Err(INVALID);
    }
    let item = crate::guard_store_inventory::find_inventory_item(connection, args)?;
    if !fits_legacy_response(&item) {
        return Ok(legacy_decode());
    }
    let item = if item.is_object() {
        json!({
            "first_seen_at": item["first_seen_at"].as_str(),
            "last_seen_at": item["last_seen_at"].as_str(),
        })
    } else {
        Value::Null
    };
    let Some(names) = events(connection, artifact_id, &limits)? else {
        return Ok(legacy_decode());
    };
    let Some(advisories) = advisories(connection, publisher, &limits)? else {
        return Ok(legacy_decode());
    };
    let decision_counts = crate::guard_store_receipt_reads::decision_counts(connection, args)?;
    let result = json!({"outcome":"history", "history":{
        "inventory_item": item, "decision_counts": decision_counts,
        "event_names": names, "advisories": advisories,
    }});
    if serde_json::to_vec(&result).map_err(|_| INVALID)?.len() > MAX_OUTPUT_BYTES {
        return Ok(legacy_decode());
    }
    Ok(result)
}

#[cfg(test)]
#[path = "guard_store_consumer_history_tests.rs"]
mod tests;
