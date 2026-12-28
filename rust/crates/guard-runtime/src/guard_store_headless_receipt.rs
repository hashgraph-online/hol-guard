//! Compose one completed headless action receipt before the existing store write.
//! Inputs are the narrow facts already named by the old receipt; no raw action,
//! command, result object or cloud profile is accepted.
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256, Sha512};

use crate::guard_store_args::Args;
use crate::guard_store_db::{StoreError, StoreResult};
use crate::guard_store_json::{dumps_default, py_strip};
use crate::guard_store_receipt_decision::{action_value, normalized};
use rusqlite::Connection;

pub(crate) const FEATURE: &str = "guard-store-headless-receipt-v1";
pub(crate) const BOUND_LAUNCHER_FEATURE: &str = "guard-store-headless-bound-launcher-v1";

const KEY: &[u8] = b"hol-guard-stable-digest.v3";
const RESULT_KEY_NAMES: &str = include_str!(
    "../../../../src/codex_plugin_scanner/guard/contracts/headless-receipt-result-keys.v1.json"
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CursorFacts {
    surface: String,
    action: String,
    scope: String,
    status: String,
    error_reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Facts {
    harness: String,
    operation: String,
    location_id: Option<String>,
    workspace_id: Option<String>,
    result_key_ids: Vec<usize>,
    result_key_catalog: String,
    policy_decision: Option<String>,
    capabilities_summary: Option<String>,
    artifact_name: Option<String>,
    scanner_evidence_extra: Option<Map<String, Value>>,
    cursor: Option<CursorFacts>,
    receipt_id: String,
    timestamp: String,
}

fn catalog_digest(catalog: &str) -> String {
    // A Windows checkout embeds CRLF while the wheel carries LF. Normalize
    // line endings only, retaining exact public catalog bytes and order.
    hex::encode(Sha256::digest(catalog.replace("\r\n", "\n").as_bytes()))
}

fn invalid() -> StoreError {
    StoreError::Invalid("native_guard_store_headless_receipt_invalid")
}

fn nonempty(value: Option<String>) -> Option<String> {
    value.filter(|text| !text.is_empty())
}

fn stable_digest(material: &Value) -> StoreResult<String> {
    let encoded = dumps_default(material).ok_or_else(invalid)?;
    let mut mac = Hmac::<Sha512>::new_from_slice(KEY).map_err(|_| invalid())?;
    mac.update(encoded.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes())[..64].to_owned())
}

pub(super) struct Composed {
    pub(super) receipt: Map<String, Value>,
    pub(super) summary: Value,
}

pub(super) fn compose(value: &Value) -> StoreResult<Composed> {
    let facts: Facts = serde_json::from_value(value.clone()).map_err(|_| invalid())?;
    if (facts.harness == "cursor") != facts.cursor.is_some()
        || facts.receipt_id.is_empty()
        || facts.timestamp.is_empty()
        || facts.result_key_catalog != catalog_digest(RESULT_KEY_NAMES)
    {
        return Err(invalid());
    }
    let names: Vec<&str> = serde_json::from_str(RESULT_KEY_NAMES).map_err(|_| invalid())?;
    let mut result_keys = facts
        .result_key_ids
        .iter()
        .map(|id| names.get(*id).copied().ok_or_else(invalid))
        .collect::<StoreResult<Vec<_>>>()?;
    result_keys.sort_unstable();
    if result_keys.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(invalid());
    }
    let mut artifact_id = format!("headless:{}:{}", facts.harness, facts.operation);
    let mut artifact_name =
        nonempty(facts.artifact_name).unwrap_or_else(|| format!("Headless {}", facts.operation));
    let mut capability_summary = nonempty(facts.capabilities_summary)
        .unwrap_or_else(|| format!("Guard local daemon completed headless {}.", facts.operation));
    let mut source_scope = "local-daemon".to_owned();
    let mut changes = if matches!(facts.operation.as_str(), "status" | "scan") {
        Vec::new()
    } else {
        vec![facts.operation.clone()]
    };
    let mut evidence = json!({
        "operation": facts.operation,
        "location_id": facts.location_id,
        "workspace_id": facts.workspace_id,
        "status": "completed",
    })
    .as_object()
    .ok_or_else(invalid)?
    .clone();
    if let Some(extra) = facts.scanner_evidence_extra {
        evidence.extend(extra);
    }
    let mut summary = json!({
        "id": facts.receipt_id,
        "operation": facts.operation,
        "status": "completed",
        "timestamp": facts.timestamp,
    });
    let cursor = if let Some(cursor) = facts.cursor {
        // The Python projection supplies only the winning, stripped fields.
        // Refuse malformed DTOs rather than normalizing unrelated raw material.
        if [
            &cursor.surface,
            &cursor.action,
            &cursor.scope,
            &cursor.status,
        ]
        .iter()
        .any(|value| value.is_empty() || py_strip(value) != *value)
            || cursor
                .error_reason
                .as_deref()
                .is_some_and(|value| value.is_empty() || py_strip(value) != value)
        {
            return Err(invalid());
        }
        let label = if cursor.surface == "cli" {
            "CLI"
        } else {
            "editor"
        };
        artifact_id = cursor.scope;
        artifact_name = format!("Cursor {label} {}", cursor.action);
        capability_summary = format!(
            "Guard local daemon completed Cursor {label} {}.",
            cursor.action
        );
        source_scope = format!("cursor:{}", cursor.surface);
        let changed = format!("{}:{}", cursor.surface, cursor.action);
        changes = vec![changed.clone()];
        let cursor_evidence = json!({
            "action_scope": artifact_id,
            "cloud_sync_status": "pending",
            "cursor_status": cursor.status,
            "editor_or_cli": cursor.surface,
            "error_reason": cursor.error_reason,
        });
        evidence.extend(cursor_evidence.as_object().ok_or_else(invalid)?.clone());
        let cursor_summary = json!({
            "action_scope": artifact_id,
            "cloud_sync": {"status": "pending"},
            "editor_or_cli": cursor.surface,
        });
        summary
            .as_object_mut()
            .ok_or_else(invalid)?
            .extend(cursor_summary.as_object().ok_or_else(invalid)?.clone());
        json!({
            "action_scope": artifact_id,
            "artifact_name": artifact_name,
            "capabilities_summary": capability_summary,
            "changed_capability": changed,
            "scanner_evidence": cursor_evidence,
            "source_scope": source_scope,
            "summary": cursor_summary,
        })
    } else {
        Value::Null
    };
    let hash = stable_digest(&json!({
        "harness": facts.harness,
        "location_id": facts.location_id,
        "operation": facts.operation,
        "result_keys": result_keys,
        "cursor": cursor,
        "workspace_id": facts.workspace_id,
    }))?;
    let action = action_value(normalized(&json!(
        nonempty(facts.policy_decision).unwrap_or_else(|| "allow".into())
    )));
    let diff_summary = (!changes.is_empty()).then(|| {
        let suffix = if changes.len() > 3 { " ..." } else { "" };
        format!(
            "{} change(s): {}{suffix}",
            changes.len(),
            changes[..changes.len().min(3)].join(", ")
        )
    });
    let receipt = json!({
        "receipt_id": facts.receipt_id,
        "timestamp": facts.timestamp,
        "harness": facts.harness,
        "artifact_id": artifact_id,
        "artifact_hash": hash,
        "policy_decision": action,
        "capabilities_summary": capability_summary,
        "changed_capabilities": changes,
        "provenance_summary": "Guard Cloud local daemon API",
        "user_override": null,
        "artifact_name": artifact_name,
        "source_scope": source_scope,
        "scanner_evidence": [evidence],
        "diff_summary": diff_summary,
        "approval_source": "guard-cloud-headless",
        "approval_request_id": null,
        "raw_command_text": null,
    })
    .as_object()
    .ok_or_else(invalid)?
    .clone();
    Ok(Composed { receipt, summary })
}

/// The existing StoreReceipt write remains the only transaction owner.
/// No action envelope or grant is created by this headless receipt.
pub(crate) fn record(connection: &Connection, args: &Args<'_>) -> StoreResult<Value> {
    let composed = compose(&Value::Object(args.object("facts")?.clone()))?;
    super::insert_receipt(
        connection,
        &composed.receipt,
        None,
        &super::ReceiptContext {
            device_id: args.str("new_device_id")?,
            now: args.str("now")?,
            queue_limit: args.int("event_queue_limit")?,
        },
    )?;
    Ok(composed.summary)
}

#[cfg(test)]
#[path = "guard_store_headless_receipt_tests.rs"]
mod tests;
