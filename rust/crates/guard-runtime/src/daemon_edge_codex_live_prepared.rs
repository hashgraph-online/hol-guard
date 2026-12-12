//! Requests and store-effect notifications for the Codex continuation worker.

use std::path::Path;
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;

use super::super::super::super::{CodexOutboxWake, CodexOutboxWakeSlot};
use super::{
    library, CallError, NativeReads, ReadConfig, CODEX_LIVE_FORWARD_LIMIT, FRESH_REVIEW_BUDGET_MS,
};

pub(super) const CODEX_LIVE_PREPARED: &str = "hook.codex_live_prepared";
const CODEX_LIVE_PREPARED_DOMAIN: &[u8] = b"hol-guard:codex-live-prepared:v1\0";
const OUTBOX_WAKE_WAIT: Duration = Duration::from_secs(5);

/// Select the review inputs already bound to the waiting approval by the store.
/// An absent projection leaves older residents' preparation usable.
pub(super) fn codex_live_projected_review(prepared: &Value, request_id: &str) -> Option<Value> {
    let original = prepared.get("original_input")?;
    let projected = &prepared["precheck"];
    let facts = &projected["facts"];
    let precheck = &original["precheck"];
    let workspace = &projected["workspace"];
    let payload = &original["hook_payload"];
    let claimed_hash = &precheck["claimed_saved_allow_hash"];
    let claimed_id = &precheck["claimed_approval_request_id"];
    let valid_claim = (claimed_hash.is_null() && claimed_id.is_null())
        || (claimed_hash.as_str().is_some_and(|hash| !hash.is_empty())
            && claimed_id.as_str() == Some(request_id));
    if original.as_object().is_none_or(|fields| fields.len() != 2)
        || facts["request_id"] != request_id
        || facts["authority_resolved"] != prepared["authority_resolved"]
        || !(workspace.is_null() || workspace.is_string())
        || !payload.is_array()
        || precheck["review_required"] != true
        || !precheck.as_object().is_some_and(|fields| {
            fields.len() == 3
                && fields.contains_key("claimed_saved_allow_hash")
                && fields.contains_key("claimed_approval_request_id")
        })
        || !valid_claim
    {
        return Some(Value::Null);
    }
    Some(json!({
        "workspace": workspace,
        "claimed_saved_allow_hash": claimed_hash,
        "claimed_approval_request_id": claimed_id,
    }))
}

pub(super) fn signed_prepared_args(
    config: &ReadConfig,
    message: Value,
) -> Result<Value, CallError> {
    let encoded = serde_json::to_string(&message).map_err(|_| CallError::NoAnswer)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&config.token).map_err(|_| CallError::NoAnswer)?;
    mac.update(CODEX_LIVE_PREPARED_DOMAIN);
    mac.update(encoded.as_bytes());
    Ok(json!({"message": encoded, "signature": hex::encode(mac.finalize().into_bytes())}))
}

pub(super) fn call_codex_live_prepared(
    config: &ReadConfig,
    message: Value,
) -> Result<Value, CallError> {
    library::call_resident(
        config,
        CODEX_LIVE_PREPARED,
        signed_prepared_args(config, message)?,
    )
}

pub(super) fn queue_outbox_wake(reads: &NativeReads, config: &ReadConfig, generation: i64) -> bool {
    let Some(current) = reads
        .config()
        .filter(|current| std::ptr::eq(current.as_ref(), config))
    else {
        return false;
    };
    let wake = reads.codex_live_outbox_wake.get_or_init(|| {
        let (signal, ready) = mpsc::sync_channel(1);
        let pending: CodexOutboxWakeSlot = Arc::new(Mutex::new(None));
        let slot = Arc::clone(&pending);
        thread::Builder::new()
            .name("daemon-codex-live-outbox".to_owned())
            .spawn(move || {
                for () in ready {
                    let next = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
                    let Some((config, generation)) = next else {
                        continue;
                    };
                    let message = json!({"store_effects": true, "outbox_generation": generation});
                    if let Ok(args) = signed_prepared_args(&config, message) {
                        let _ = library::call_resident_within(
                            &config,
                            CODEX_LIVE_PREPARED,
                            args,
                            OUTBOX_WAKE_WAIT,
                        );
                    }
                }
            })
            .ok()?;
        Some(CodexOutboxWake { pending, signal })
    });
    if let Some(wake) = wake {
        // One pending notification is enough to read the durable outbox.
        // Request threads can enqueue out of commit order.
        let mut pending = wake.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if pending
            .as_ref()
            .is_none_or(|(config, queued)| !Arc::ptr_eq(config, &current) || generation > *queued)
        {
            *pending = Some((current, generation));
        }
        drop(pending);
        return !matches!(
            wake.signal.try_send(()),
            Err(mpsc::TrySendError::Disconnected(()))
        );
    }
    false
}

pub(super) fn review_only_request(continuation: &Value, projected_payload: Option<Value>) -> Value {
    let mut request = continuation.clone();
    request["review_only"] = Value::Bool(true);
    // The signed projection carries the claim and workspace needed for review.
    // Keep the prepared marker for older workers without forwarding store rows.
    if let Some(authority_resolved) = request["prepared"]["authority_resolved"].as_bool() {
        request["prepared"] = json!({"authority_resolved": authority_resolved});
    }
    if let Some(payload) = projected_payload.filter(Value::is_array) {
        let raw = std::mem::replace(
            &mut request["payload"],
            json!({
                "projected_hook_payload": payload,
                // The store only projects payloads that passed the Codex
                // PreToolUse precheck. The worker need not route them again.
                "event_name": "PreToolUse",
                "worker_route": crate::hook_worker_route::DEFAULT,
                "review_budget_ms": FRESH_REVIEW_BUDGET_MS,
                "workspace_policy_observed": false,
                "store_permissions_repaired": false,
            }),
        );
        // Decide before sending either request. The ordered wire can be larger
        // than the original JSON, particularly with many small fields.
        if !serde_json::to_string(&request)
            .and_then(|encoded| serde_json::to_string(&encoded))
            .is_ok_and(|encoded| encoded.len() <= CODEX_LIVE_FORWARD_LIMIT)
        {
            request["payload"] = raw;
        }
    }
    request
}

#[cfg(unix)]
pub(super) fn repair_prepared_store_permissions(guard_home: &Path) -> bool {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let repair_directory = || -> std::io::Result<()> {
        let directory = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(guard_home)?;
        if directory.metadata()?.permissions().mode() & 0o7777 != 0o700 {
            directory.set_permissions(std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    };
    if repair_directory().is_err() {
        return false;
    }
    crate::hook_direct::saved_decision::consume::repair_store_permissions(guard_home);
    true
}

#[cfg(windows)]
pub(super) fn repair_prepared_store_permissions(guard_home: &Path) -> bool {
    crate::resident_state::protect_windows_private_path(guard_home, true, guard_home).is_ok()
}
