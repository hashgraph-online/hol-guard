//! Native discovery placement validation and lease projection.
//!
//! The daemon's I/O-only adapter fetches a fixed-origin snapshot from Guard
//! Cloud and hands the raw bytes here. This module is the only place a
//! placement becomes renderable: it validates the untrusted payload against
//! the `guard.extensions.discovery.v1` or `.v2` contract (structure, bounds, safe
//! plain text, temporal invariants), projects a conservative remaining lease,
//! and re-serializes a data-only projection. It never fetches, never writes
//! catalog/policy/trust state, and never executes anything derived from the
//! payload. No validated native capability means no paid fallback.

use serde::Deserialize;
use serde_json::{json, Map, Value};

#[path = "discovery_placement_contract.rs"]
mod contract;
use contract::*;
pub use contract::{DISCOVERY_PROJECT_REQUEST_SCHEMA_V2, DISCOVERY_SNAPSHOT_SCHEMA_V2};

pub const DISCOVERY_PLACEMENT_FEATURE: &str = "discovery-placement-projection-v1";
pub const DISCOVERY_PROJECT_REQUEST_SCHEMA: &str = "guard-discovery-project-request.v1";
pub const DISCOVERY_PROJECT_RESULT_SCHEMA: &str = "guard-discovery-project-result.v1";
pub const DISCOVERY_SNAPSHOT_SCHEMA: &str = "guard.extensions.discovery.v1";
/// Maximum candidates in one snapshot (10 always + 5 time-slot + 4 sponsored).
pub const MAX_DISCOVERY_PLACEMENTS: usize = 19;
/// Absolute snapshot lease, measured from the Cloud eligibility observation.
pub const MAX_DISCOVERY_LEASE_MS: i64 = 30_000;
/// A server observation further in the future than this is rejected.
const FUTURE_TOLERANCE_MS: i64 = 5_000;
/// Maximum upstream JSON nesting depth accepted by the validator.
const MAX_JSON_DEPTH: usize = 12;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryPlacementProjectRequest {
    pub schema: String,
    /// Raw upstream JSON text (the adapter already bounded its size).
    pub body: String,
    /// Server `Date` header (epoch ms) captured from the HTTP response, when
    /// present: the trusted response-time anchor for future-observation
    /// checks. Local clocks alone are not trusted.
    pub server_date_ms: Option<i64>,
    /// Current local wall clock (epoch ms) at projection time.
    pub now_wall_ms: i64,
    /// Effective local sponsorship policy: false empties paid content.
    pub policy_allowed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiscoveryError {
    Request,
    Body,
    Snapshot,
}

impl DiscoveryError {
    fn code(self) -> &'static str {
        match self {
            Self::Request => "discovery_request_invalid",
            Self::Body => "discovery_body_invalid",
            Self::Snapshot => "discovery_snapshot_invalid",
        }
    }

    fn http_status(self) -> u16 {
        match self {
            Self::Request | Self::Body => 400,
            Self::Snapshot => 503,
        }
    }
}

fn error_frame(error: DiscoveryError) -> Value {
    json!({
        "schema": DISCOVERY_PROJECT_RESULT_SCHEMA,
        "outcome": "error",
        "http_status": error.http_status(),
        "etag": Value::Null,
        "body": Value::Null,
        "error_code": error.code(),
    })
}

fn validate_creative(object: &Map<String, Value>) -> Result<(), DiscoveryError> {
    let creative = object
        .get("creative")
        .and_then(Value::as_object)
        .ok_or(DiscoveryError::Snapshot)?;
    if creative.len() != 3 {
        return Err(DiscoveryError::Snapshot);
    }
    for (key, limit) in [("headline", 80usize), ("body", 160), ("brandName", 64)] {
        let value = field_str(creative, key).ok_or(DiscoveryError::Snapshot)?;
        if value.is_empty() || value.chars().count() > limit || !is_safe_text(value) {
            return Err(DiscoveryError::Snapshot);
        }
    }
    Ok(())
}

/// The placement's end and whether the contract renders it.
fn validate_placement(
    object: &Map<String, Value>,
    generated_ms: i64,
    seen_ids: &mut Vec<String>,
    contract: Contract,
) -> Result<(i64, bool), DiscoveryError> {
    const PLACEMENT_FIELDS: [&str; 9] = [
        "publicPlacementId",
        "extensionId",
        "product",
        "slotIndex",
        "windowIndex",
        "startsAt",
        "endsAt",
        "creativeVersion",
        "creative",
    ];
    if object.len() != PLACEMENT_FIELDS.len()
        || !PLACEMENT_FIELDS.iter().all(|key| object.contains_key(*key))
    {
        return Err(DiscoveryError::Snapshot);
    }
    let public_id = field_str(object, "publicPlacementId").ok_or(DiscoveryError::Snapshot)?;
    if !is_uuid_like(public_id) || seen_ids.iter().any(|seen| seen == public_id) {
        return Err(DiscoveryError::Snapshot);
    }
    seen_ids.push(public_id.to_owned());
    let extension_id = field_str(object, "extensionId").ok_or(DiscoveryError::Snapshot)?;
    let renderable = contract
        .admits(extension_id)
        .ok_or(DiscoveryError::Snapshot)?;
    let product = field_str(object, "product").ok_or(DiscoveryError::Snapshot)?;
    if !matches!(product, "always" | "time_slot" | "sponsored") {
        return Err(DiscoveryError::Snapshot);
    }
    let slot_index = object
        .get("slotIndex")
        .and_then(Value::as_i64)
        .ok_or(DiscoveryError::Snapshot)?;
    let slot_max = match product {
        "always" => 9,
        "time_slot" => 4,
        _ => 3,
    };
    if !(0..=slot_max).contains(&slot_index) {
        return Err(DiscoveryError::Snapshot);
    }
    let window = match object.get("windowIndex") {
        Some(Value::Number(number)) => {
            let window_index = number.as_i64().ok_or(DiscoveryError::Snapshot)?;
            if !(0..=11).contains(&window_index) {
                return Err(DiscoveryError::Snapshot);
            }
            Some(window_index)
        }
        Some(Value::Null) => None,
        _ => return Err(DiscoveryError::Snapshot),
    };
    match (product, window) {
        ("time_slot", Some(_)) => {}
        ("time_slot", None) | (_, Some(_)) => return Err(DiscoveryError::Snapshot),
        _ => {}
    }
    if product == "time_slot" {
        // The two-hour UTC window at the observation must match the carried
        // window index; a stale prior-window placement is not renderable.
        // Window index = floor(UTC hour / 2) over the 12 daily windows.
        let utc_hour = generated_ms / 3_600_000 % 24;
        let expected = utc_hour / 2;
        if window != Some(expected) {
            return Err(DiscoveryError::Snapshot);
        }
    }
    let starts = parse_utc_iso_ms(field_str(object, "startsAt").ok_or(DiscoveryError::Snapshot)?)
        .ok_or(DiscoveryError::Snapshot)?;
    let ends = parse_utc_iso_ms(field_str(object, "endsAt").ok_or(DiscoveryError::Snapshot)?)
        .ok_or(DiscoveryError::Snapshot)?;
    if ends <= starts || starts > generated_ms || ends <= generated_ms {
        return Err(DiscoveryError::Snapshot);
    }
    let creative_version = field_str(object, "creativeVersion").ok_or(DiscoveryError::Snapshot)?;
    if creative_version.is_empty()
        || creative_version.chars().count() > 64
        || !is_safe_text(creative_version)
    {
        return Err(DiscoveryError::Snapshot);
    }
    validate_creative(object)?;
    Ok((ends, renderable))
}

fn validate_offer(object: &Map<String, Value>) -> Result<(), DiscoveryError> {
    const OFFER_FIELDS: [&str; 6] = [
        "product",
        "availability",
        "indicativeAmountCents",
        "currency",
        "checkedAt",
        "quoteRequired",
    ];
    // Remaining inventory is optional, and only ever travels as a pair: a
    // count the dashboard shows a buyer must be complete and self-consistent,
    // so half a pair is a malformed snapshot rather than a partial answer.
    const OFFER_SLOT_FIELDS: [&str; 2] = ["openSlots", "totalSlots"];
    if !OFFER_FIELDS.iter().all(|key| object.contains_key(*key))
        || !object.keys().all(|key| {
            OFFER_FIELDS.contains(&key.as_str()) || OFFER_SLOT_FIELDS.contains(&key.as_str())
        })
    {
        return Err(DiscoveryError::Snapshot);
    }
    let slots_present = OFFER_SLOT_FIELDS
        .iter()
        .filter(|key| object.contains_key(**key))
        .count();
    if slots_present == 1 {
        return Err(DiscoveryError::Snapshot);
    }
    if object.get("quoteRequired") != Some(&Value::Bool(true)) {
        return Err(DiscoveryError::Snapshot);
    }
    let product = field_str(object, "product").ok_or(DiscoveryError::Snapshot)?;
    if !matches!(product, "always" | "time_slot" | "sponsored") {
        return Err(DiscoveryError::Snapshot);
    }
    let availability = field_str(object, "availability").ok_or(DiscoveryError::Snapshot)?;
    if !matches!(availability, "open" | "sold_out" | "unknown") {
        return Err(DiscoveryError::Snapshot);
    }
    let amount_null = matches!(object.get("indicativeAmountCents"), Some(Value::Null));
    let currency = field_str(object, "currency");
    let checked = field_str(object, "checkedAt");
    if availability == "unknown" {
        // An unknown offer knows nothing, inventory included.
        if !amount_null || currency.is_some() || checked.is_some() || slots_present != 0 {
            return Err(DiscoveryError::Snapshot);
        }
        return Ok(());
    }
    if slots_present == 2 {
        let open = object
            .get("openSlots")
            .and_then(Value::as_u64)
            .ok_or(DiscoveryError::Snapshot)?;
        let total = object
            .get("totalSlots")
            .and_then(Value::as_u64)
            .ok_or(DiscoveryError::Snapshot)?;
        if !(1..=10_000).contains(&total) || open > total {
            return Err(DiscoveryError::Snapshot);
        }
        // The count and the availability are two statements about the same
        // fact; a snapshot that disagrees with itself is not shown.
        if (availability == "open") != (open >= 1) {
            return Err(DiscoveryError::Snapshot);
        }
    }
    if amount_null || currency.is_none() || checked.is_none() {
        return Err(DiscoveryError::Snapshot);
    }
    let amount = object
        .get("indicativeAmountCents")
        .and_then(Value::as_i64)
        .ok_or(DiscoveryError::Snapshot)?;
    if !(1..=100_000_000).contains(&amount) {
        return Err(DiscoveryError::Snapshot);
    }
    let currency = currency.unwrap_or_default();
    if currency.len() != 3 || !currency.chars().all(|c| c.is_ascii_lowercase()) {
        return Err(DiscoveryError::Snapshot);
    }
    parse_utc_iso_ms(checked.unwrap_or_default()).ok_or(DiscoveryError::Snapshot)?;
    Ok(())
}

fn validate_snapshot(
    snapshot: &Map<String, Value>,
    request: &DiscoveryPlacementProjectRequest,
    contract: Contract,
) -> Result<i64, DiscoveryError> {
    const SNAPSHOT_FIELDS: [&str; 9] = [
        "schemaVersion",
        "snapshotId",
        "state",
        "enabled",
        "reasonCode",
        "generatedAt",
        "leaseExpiresAt",
        "placements",
        "offers",
    ];
    if snapshot.len() != SNAPSHOT_FIELDS.len()
        || !SNAPSHOT_FIELDS
            .iter()
            .all(|key| snapshot.contains_key(*key))
    {
        return Err(DiscoveryError::Snapshot);
    }
    if field_str(snapshot, "schemaVersion") != Some(contract.snapshot_schema) {
        return Err(DiscoveryError::Snapshot);
    }
    if !is_uuid_like(field_str(snapshot, "snapshotId").unwrap_or_default()) {
        return Err(DiscoveryError::Snapshot);
    }
    let state = field_str(snapshot, "state").ok_or(DiscoveryError::Snapshot)?;
    let enabled = matches!(snapshot.get("enabled"), Some(Value::Bool(true)));
    let reason = match snapshot.get("reasonCode") {
        Some(Value::Null) => None,
        Some(Value::String(code)) => Some(code.as_str()),
        _ => return Err(DiscoveryError::Snapshot),
    };
    if !matches!(state, "ready" | "unavailable") {
        return Err(DiscoveryError::Snapshot);
    }
    match reason {
        None | Some("disabled" | "source_unavailable" | "invalid_snapshot" | "rate_limited") => {}
        _ => return Err(DiscoveryError::Snapshot),
    }
    if state == "unavailable" {
        if enabled {
            return Err(DiscoveryError::Snapshot);
        }
        let terminal = matches!(
            reason,
            Some("source_unavailable" | "invalid_snapshot" | "rate_limited")
        );
        if !terminal {
            return Err(DiscoveryError::Snapshot);
        }
    } else if enabled != (reason.is_none()) || (!enabled && reason != Some("disabled")) {
        return Err(DiscoveryError::Snapshot);
    }

    let generated =
        parse_utc_iso_ms(field_str(snapshot, "generatedAt").ok_or(DiscoveryError::Snapshot)?)
            .ok_or(DiscoveryError::Snapshot)?;
    let lease =
        parse_utc_iso_ms(field_str(snapshot, "leaseExpiresAt").ok_or(DiscoveryError::Snapshot)?)
            .ok_or(DiscoveryError::Snapshot)?;
    if lease <= generated || lease - generated > MAX_DISCOVERY_LEASE_MS {
        return Err(DiscoveryError::Snapshot);
    }
    // A server observation unreasonably in the future is rejected. The HTTP
    // Date header is the trusted anchor when present; the local wall clock is
    // only a secondary bound.
    if let Some(server_date) = request.server_date_ms {
        if generated > server_date + FUTURE_TOLERANCE_MS {
            return Err(DiscoveryError::Snapshot);
        }
    }
    if generated > request.now_wall_ms + FUTURE_TOLERANCE_MS {
        return Err(DiscoveryError::Snapshot);
    }

    let placements = snapshot
        .get("placements")
        .and_then(Value::as_array)
        .ok_or(DiscoveryError::Snapshot)?;
    if placements.len() > MAX_DISCOVERY_PLACEMENTS {
        return Err(DiscoveryError::Snapshot);
    }
    if !enabled && !placements.is_empty() {
        return Err(DiscoveryError::Snapshot);
    }
    let mut earliest_item_end: Option<i64> = None;
    let mut seen_ids = Vec::new();
    for placement in placements {
        let object = placement.as_object().ok_or(DiscoveryError::Snapshot)?;
        let (ends, renderable) = validate_placement(object, generated, &mut seen_ids, contract)?;
        if !renderable {
            // Counted against the bounds above, but never shown, so it
            // cannot shorten the lease either.
            continue;
        }
        earliest_item_end = Some(match earliest_item_end {
            Some(current) => current.min(ends),
            None => ends,
        });
    }

    let offers = snapshot
        .get("offers")
        .and_then(Value::as_array)
        .ok_or(DiscoveryError::Snapshot)?;
    if offers.len() != 3 {
        return Err(DiscoveryError::Snapshot);
    }
    let mut products: Vec<&str> = Vec::with_capacity(3);
    for offer in offers {
        let object = offer.as_object().ok_or(DiscoveryError::Snapshot)?;
        validate_offer(object)?;
        products.push(field_str(object, "product").unwrap_or_default());
    }
    let distinct =
        products[0] != products[1] && products[0] != products[2] && products[1] != products[2];
    if products.iter().any(|product| product.is_empty()) || !distinct {
        return Err(DiscoveryError::Snapshot);
    }
    if state == "unavailable"
        && offers.iter().any(|offer| {
            let object = offer.as_object();
            field_str(object.unwrap_or(&Map::new()), "availability") != Some("unknown")
        })
    {
        return Err(DiscoveryError::Snapshot);
    }

    Ok(match earliest_item_end {
        Some(item_end) => lease.min(item_end),
        None => lease,
    })
}

/// Validate the upstream snapshot and project the Local response body.
/// Returns the resident result frame as encoded bytes; the Python adapter
/// writes `body` verbatim and never interprets placements.
pub fn evaluate_discovery_placement_project(
    request: &DiscoveryPlacementProjectRequest,
) -> Result<Vec<u8>, String> {
    let frame = match evaluate_discovery_placement_frame(request) {
        Ok(frame) => frame,
        Err(error) => error_frame(error),
    };
    serde_json::to_vec(&frame).map_err(|error| error.to_string())
}

fn evaluate_discovery_placement_frame(
    request: &DiscoveryPlacementProjectRequest,
) -> Result<Value, DiscoveryError> {
    let contract = contract_for(&request.schema).ok_or(DiscoveryError::Request)?;
    if request.body.len() > 131_072 || request.now_wall_ms <= 0 {
        return Err(DiscoveryError::Request);
    }
    let parsed: Value = match serde_json::from_str(&request.body) {
        Ok(parsed) => parsed,
        Err(_) => return Err(DiscoveryError::Body),
    };
    if json_depth(&parsed) > MAX_JSON_DEPTH {
        return Err(DiscoveryError::Body);
    }
    let snapshot = match parsed.as_object() {
        Some(object) => object,
        None => return Err(DiscoveryError::Body),
    };
    let authority_end = validate_snapshot(snapshot, request, contract)?;

    // The projection removes items that ended while the snapshot was cached;
    // it can never extend the upstream lease.
    let mut projected = snapshot.clone();
    let remaining_ms = (authority_end - request.now_wall_ms).clamp(0, MAX_DISCOVERY_LEASE_MS);
    if !request.policy_allowed {
        projected.insert("enabled".to_owned(), Value::Bool(false));
        projected.insert(
            "reasonCode".to_owned(),
            Value::String("disabled".to_owned()),
        );
        projected.insert("placements".to_owned(), Value::Array(Vec::new()));
    } else if remaining_ms == 0 {
        projected.insert("placements".to_owned(), Value::Array(Vec::new()));
    } else if let Some(placements) = snapshot.get("placements").and_then(Value::as_array) {
        let kept: Vec<Value> = placements
            .iter()
            .filter(|placement| {
                let Some(object) = placement.as_object() else {
                    return false;
                };
                let live = field_str(object, "endsAt")
                    .and_then(parse_utc_iso_ms)
                    .is_some_and(|ends| ends > request.now_wall_ms);
                live && field_str(object, "extensionId").is_some_and(|id| contract.renders(id))
            })
            .cloned()
            .collect();
        projected.insert("placements".to_owned(), Value::Array(kept));
    }
    let projection = json!({
        "snapshot": projected,
        "remainingLeaseMs": if request.policy_allowed { remaining_ms } else { 0 },
        "policyAllowed": request.policy_allowed,
    });
    let body = serde_json::to_string(&projection).map_err(|_| DiscoveryError::Body)?;
    Ok(json!({
        "schema": DISCOVERY_PROJECT_RESULT_SCHEMA,
        "outcome": "ok",
        "http_status": 200,
        "etag": Value::Null,
        "body": body,
        "error_code": Value::Null,
    }))
}

#[cfg(test)]
#[path = "discovery_placement_op_tests.rs"]
mod discovery_placement_op_tests;

#[cfg(test)]
#[path = "discovery_placement_v2_tests.rs"]
mod discovery_placement_v2_tests;
