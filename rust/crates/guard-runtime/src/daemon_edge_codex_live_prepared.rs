//! Requests and store-effect notifications for the Codex continuation worker.

use std::path::Path;
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use guard_contracts::{
    GuardStoreResultV1, GUARD_STORE_MAX_REQUEST_BYTES, GUARD_STORE_RESULT_SCHEMA,
};
use hmac::{Hmac, Mac};
use serde_json::{json, Map, Value};
use sha2::Sha256;

use super::super::super::super::{CodexOutboxWake, CodexOutboxWakeSlot};
use super::{
    library, CallError, NativeReads, ReadConfig, CODEX_LIVE_FORWARD_LIMIT, FRESH_REVIEW_BUDGET_MS,
};

pub(super) const CODEX_LIVE_PREPARED: &str = "hook.codex_live_prepared";
const CODEX_LIVE_PREPARED_DOMAIN: &[u8] = b"hol-guard:codex-live-prepared:v1\0";
const OUTBOX_WAKE_WAIT: Duration = Duration::from_secs(5);

pub(super) fn call_codex_live_store(
    config: &ReadConfig,
    reads: &NativeReads,
    method: &str,
    args: Map<String, Value>,
    deadline: Instant,
) -> Result<Option<GuardStoreResultV1>, ()> {
    let Ok(state) = std::fs::canonicalize(Path::new(&config.guard_home).join("native-runtime"))
    else {
        return Ok(None);
    };
    let deadline = deadline.min(Instant::now() + Duration::from_millis(config.busy_timeout_ms));
    let budget = deadline.saturating_duration_since(Instant::now());
    if budget.is_zero() {
        return Ok(None);
    }
    let Ok(_gate) =
        crate::hook_evidence_store_gate::hold_storage_gate(Path::new(&config.guard_home), budget)
    else {
        return Ok(None);
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Ok(None);
    }
    let timeout_ms = u64::try_from(remaining.as_micros().div_ceil(1_000)).map_err(|_| ())?;
    let request = reads.store_request(config, method, args, timeout_ms);
    let digest = crate::guard_store_op::request_digest(&request).map_err(|_| ())?;
    let encoded = serde_json::to_vec(&json!({
        "operation": "guard_store",
        "deadline_budget_ms": timeout_ms,
        "request": request,
    }))
    .map_err(|_| ())?;
    let Some(raw) = crate::managed_resident::request_existing_owner(&state, &encoded, deadline)
        .map_err(|_| ())?
    else {
        return Ok(None);
    };
    let wire = crate::strict_json_value(&raw).map_err(|_| ())?;
    let reply: GuardStoreResultV1 = serde_json::from_value(wire).map_err(|_| ())?;
    if reply.schema != GUARD_STORE_RESULT_SCHEMA
        || reply.request_id != request.request_id
        || reply.request_sha256 != digest
        || reply.outbox_generation.is_some_and(|value| value < 0)
    {
        return Err(());
    }
    Ok(Some(reply))
}

pub(super) fn admission_retry_args(continuation: &Value, now: &str) -> Option<Map<String, Value>> {
    let raw = continuation["payload"]["hook_input"].as_str()?;
    let home = continuation["original"]["home_dir"].as_str()?;
    let payload = crate::strict_json_value(raw.as_bytes()).ok()?;
    let args = crate::native_admitted_call::codex_review_admission_args(
        now,
        json!({
            "payload": payload,
            "workspace": continuation["projected_review"]["workspace"],
            "home_dir": home,
        }),
    )?;
    // The store needs room for its request metadata in addition to the relay
    // payload. Leave oversized input to the existing compatibility path.
    let encoded = serde_json::to_vec(&args).ok()?;
    (encoded.len() < GUARD_STORE_MAX_REQUEST_BYTES - 64 * 1024).then_some(args)
}

pub(super) fn native_admission_retry(
    config: &ReadConfig,
    reads: &NativeReads,
    continuation: &Value,
    now: &str,
    deadline: Instant,
) -> bool {
    let Some(args) = admission_retry_args(continuation, now) else {
        return false;
    };
    match call_codex_live_store(
        config,
        reads,
        crate::native_admitted_call::REVIEW_METHOD,
        args,
        deadline,
    ) {
        Ok(Some(reply)) => {
            if let Some(generation) = reply.outbox_generation {
                queue_outbox_wake(reads, config, generation);
            }
            reply.status != "error"
                || reply.code != "native_guard_store_invalid"
                || reply
                    .payload
                    .as_ref()
                    .is_none_or(|reason| reason["message"] != "native_guard_store_method_unknown")
        }
        Ok(None) => false,
        // A lost reply may follow a committed witness. The compatibility
        // worker must never retry that submission.
        Err(()) => true,
    }
}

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
    mut message: Value,
) -> Result<Value, CallError> {
    // Bind the step to this exact request. Omit it at the forwarding limit
    // just as an earlier producer would.
    if let Some(review) = message.get("projected_review") {
        let route = match (review.is_object(), message.get("fresh_review")) {
            (false, _) => "skip",
            (true, Some(_)) => "settle",
            (true, None) => "review",
        };
        message["worker_step"] = json!(route);
    }
    let mut encoded = serde_json::to_string(&message).map_err(|_| CallError::NoAnswer)?;
    if message.get("worker_step").is_some()
        && encoded.len() > (CODEX_LIVE_FORWARD_LIMIT - 2) / 2
        && serde_json::to_string(&encoded)
            .map_err(|_| CallError::NoAnswer)?
            .len()
            > CODEX_LIVE_FORWARD_LIMIT
    {
        message
            .as_object_mut()
            .ok_or(CallError::NoAnswer)?
            .remove("worker_step");
        encoded = serde_json::to_string(&message).map_err(|_| CallError::NoAnswer)?;
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(&config.token).map_err(|_| CallError::NoAnswer)?;
    mac.update(CODEX_LIVE_PREPARED_DOMAIN);
    mac.update(encoded.as_bytes());
    Ok(json!({"message": encoded, "signature": hex::encode(mac.finalize().into_bytes())}))
}

pub(super) fn call_codex_live_prepared(
    config: &ReadConfig,
    message: Value,
) -> Result<Value, CallError> {
    let projected_review =
        message["review_only"] == true && message["payload"]["projected_hook_payload"].is_array();
    let args = signed_prepared_args(config, message)?;
    if projected_review {
        return library::call_resident_within(
            config,
            CODEX_LIVE_PREPARED,
            args,
            Duration::from_millis(FRESH_REVIEW_BUDGET_MS),
        );
    }
    library::call_resident(config, CODEX_LIVE_PREPARED, args)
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
                "event_name": crate::daemon_edge::FRESH_REVIEW_EVENT,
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
