//! The record of a browser driver the person connected, kept in the Guard
//! store's `sync_state` table under the key the package policy reads
//! (`guard_command::CONNECTED_BROWSER_DRIVERS_KEY`).
//!
//! Connecting writes an MCP server entry that starts the driver package at
//! one exact version. The package policy then treats a harness launch of
//! exactly that package and version as already reviewed, and keeps the
//! review, with a reason, for any other version. The record lives in the
//! package policy's own store, so removing it (or the Guard home) brings the
//! review back; nothing here allows a browser call or another package.

use std::path::Path;

use rusqlite::Connection;
use serde_json::{json, Value};

use crate::browser_driver_connect::Driver;
use crate::browser_driver_pin::Pin;
use crate::sync_state_ledger::{read_payload, write_payload, LedgerCodes, SyncStateLedger};

/// The `sync_state` key; the same text as the package policy's constant.
pub(crate) const CONNECTED_BROWSER_DRIVERS_KEY: &str =
    guard_command::supply_chain_package_eval::CONNECTED_BROWSER_DRIVERS_KEY;

const BUSY: &str = "store_busy";
const UNAVAILABLE: &str = "store_unavailable";

/// Record `driver` at `pin`. Returns `false` when the Guard store does not
/// exist yet, so nothing is created on the side.
pub(crate) fn record(
    guard_home: &Path,
    driver: &Driver,
    pin: &Pin,
    now: &str,
) -> Result<bool, String> {
    let ledger = SyncStateLedger::new(
        guard_home,
        LedgerCodes {
            busy: BUSY,
            unavailable: UNAVAILABLE,
        },
    );
    if !ledger.store_exists() {
        return Ok(false);
    }
    ledger.transact(|conn| save(conn, driver, pin, now))?;
    Ok(true)
}

/// Whether the store already holds `driver` at `pin`, integrity included: a
/// record of the same version with another integrity value is not this pin.
/// A missing or unreadable store counts as not recorded, so connecting offers
/// to record it rather than hiding the choice.
pub(crate) fn is_recorded(guard_home: &Path, driver: &Driver, pin: &Pin) -> bool {
    saved_drivers(guard_home).iter().any(|saved| {
        same_record(saved, driver.package(), &pin.version)
            && saved.get("integrity").and_then(Value::as_str) == Some(pin.integrity.as_str())
    })
}

/// The exact versions of `driver` Guard recorded.
pub(crate) fn recorded_versions(guard_home: &Path, driver: &Driver) -> Vec<String> {
    saved_drivers(guard_home)
        .iter()
        .filter(|saved| saved.get("package").and_then(Value::as_str) == Some(driver.package()))
        .filter_map(|saved| saved.get("version").and_then(Value::as_str))
        .map(str::to_owned)
        .collect()
}

/// The version of `driver` Guard recorded last, which is the version its
/// newest connect pinned; `None` when Guard never recorded it.
pub(crate) fn recorded_version(guard_home: &Path, driver: &Driver) -> Option<String> {
    saved_drivers(guard_home)
        .iter()
        .filter(|saved| {
            saved.get("driver").and_then(Value::as_str) == Some(driver.id)
                && saved.get("package").and_then(Value::as_str) == Some(driver.package())
        })
        .filter_map(|saved| {
            let at = saved.get("connected_at").and_then(Value::as_str)?;
            let version = saved.get("version").and_then(Value::as_str)?;
            Some((at.to_owned(), version.to_owned()))
        })
        .max()
        .map(|(_, version)| version)
}

/// The saved driver records; empty for a missing or unreadable store.
fn saved_drivers(guard_home: &Path) -> Vec<Value> {
    let ledger = SyncStateLedger::new(
        guard_home,
        LedgerCodes {
            busy: BUSY,
            unavailable: UNAVAILABLE,
        },
    );
    if !ledger.store_exists() {
        return Vec::new();
    }
    ledger
        .transact(|conn| {
            read_payload(conn, CONNECTED_BROWSER_DRIVERS_KEY).map_err(|()| UNAVAILABLE.to_owned())
        })
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|value| value.get("drivers").and_then(Value::as_array).cloned())
        .unwrap_or_default()
}

fn save(conn: &Connection, driver: &Driver, pin: &Pin, now: &str) -> Result<(), String> {
    let raw = read_payload(conn, CONNECTED_BROWSER_DRIVERS_KEY).map_err(|()| UNAVAILABLE)?;
    let payload = merged(raw.as_deref(), driver, pin, now);
    write_payload(conn, CONNECTED_BROWSER_DRIVERS_KEY, &payload, now)
        .map_err(|()| UNAVAILABLE.to_owned())
}

/// The saved drivers with `driver` added, replacing any earlier record of
/// the same package and version. Records of other versions stay, so a
/// launch still pinned to a version connected earlier keeps its allow. A
/// saved value that is not the expected shape starts over, which only ever
/// drops records and so only brings reviews back.
pub(crate) fn merged(raw: Option<&str>, driver: &Driver, pin: &Pin, now: &str) -> Value {
    let package = driver.package();
    let version = pin.version.as_str();
    let mut drivers: Vec<Value> = raw
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|value| value.get("drivers").and_then(Value::as_array).cloned())
        .unwrap_or_default()
        .into_iter()
        .filter(|saved| saved.is_object() && !same_record(saved, package, version))
        .collect();
    drivers.push(json!({
        "ecosystem": "npm",
        "package": package,
        "version": version,
        "integrity": pin.integrity,
        "driver": driver.id,
        "connected_at": now,
    }));
    json!({"drivers": drivers})
}

fn same_record(saved: &Value, package: &str, version: &str) -> bool {
    saved.get("package").and_then(Value::as_str) == Some(package)
        && saved.get("version").and_then(Value::as_str) == Some(version)
}

#[cfg(test)]
#[path = "browser_driver_record_tests.rs"]
mod tests;
