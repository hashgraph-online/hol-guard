//! Native preparation and worker handoff for a waiting Codex hook.

use std::path::Path;
use std::time::{Duration, Instant};

use guard_contracts::{
    GuardStoreResultV1, HookAdapterHostV1, GUARD_STORE_MAX_REQUEST_BYTES, GUARD_STORE_RESULT_SCHEMA,
};
use serde_json::{json, Map, Value};

use crate::hook_adapter_op::codex_live_input::MAX_STORE_INPUT_BYTES;

use super::super::super::records::now_isoformat;
use super::{library, reply, CallError, NativeReads, ReadConfig, DROPPED};

#[path = "daemon_edge_codex_live_prepared.rs"]
mod prepared;
#[cfg(any(unix, windows))]
use prepared::repair_prepared_store_permissions;
use prepared::{
    call_codex_live_prepared, codex_live_projected_review, queue_outbox_wake, review_only_request,
    signed_prepared_args, CODEX_LIVE_PREPARED,
};

pub(super) const CODEX_LIVE_DECISION: &str = "hook.codex_live_decision";
// Leave room below the library worker's line limit for the signed fresh reply.
const CODEX_LIVE_FORWARD_LIMIT: usize = 1_500_000;
const FRESH_REVIEW_BUDGET_MS: u64 = 1_450;
// Give an admission retry time to record the tool's relay binding without
// holding the HTTP reply for the normal library timeout.
const ADMISSION_RETRY_WAIT: Duration = Duration::from_secs(1);

fn dropped(config: &ReadConfig, phase: &'static str) -> Option<(u16, Value, bool)> {
    let _ = super::super::record_diagnostic(
        Path::new(&config.guard_home),
        "codex_live_decision_dropped",
        Some(phase),
    );
    Some((DROPPED, Value::Null, false))
}

fn codex_live_without_review(
    args: &Map<String, Value>,
    config: &ReadConfig,
    reads: &NativeReads,
) -> Option<(u16, Value, bool)> {
    let Some((id, now)) = args
        .get("request_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .zip(now_isoformat())
    else {
        return dropped(config, "request_clock_or_id_invalid");
    };
    let answer = reads.store_write(
        config,
        "complete_codex_live_decision",
        json!({
            "request_id": id,
            "now": now,
            "cwd": config.daemon_cwd.as_deref(),
            "fresh_allow_authorized": false,
        }),
    );
    match answer {
        Err(false) => None,
        Ok(body)
            if body["completed"] == false
                && body["error"] == "fresh_policy_revalidation_failed" =>
        {
            None
        }
        Ok(body) if body["completed"] == true && body["action"] == "block" => {
            Some((200, body, false))
        }
        Ok(body) if body["completed"] == false => Some((409, body, false)),
        // Completion may already have committed. Do not send a second write.
        _ => dropped(config, "reviewless_store_result_unavailable"),
    }
}

fn codex_live_input_context(
    args: &Map<String, Value>,
    payload: &Map<String, Value>,
    config: &ReadConfig,
) -> Option<Value> {
    let raw = payload.get("hook_input")?.as_str()?;
    if raw.len() > MAX_STORE_INPUT_BYTES {
        return None;
    }
    let environment = ["HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "PATH"]
        .into_iter()
        .filter_map(|key| std::env::var_os(key).map(|value| (key, value)))
        .map(|(key, value)| Some((key.to_owned(), value.into_string().ok()?)))
        .collect::<Option<_>>()?;
    let expanded = crate::hook_direct::saved_decision::review_request::expanded_home(&environment)?;
    let home = args
        .get("home_dir")
        .and_then(Value::as_str)
        .filter(|home| !home.is_empty())?;
    // The worker may start in the published daemon directory. Use the
    // observed cwd only when it also describes the worker.
    let cwd = std::env::current_dir()
        .ok()?
        .into_os_string()
        .into_string()
        .ok()?;
    if config
        .daemon_cwd
        .as_deref()
        .is_some_and(|configured| configured != cwd)
    {
        return None;
    }
    let tilde_home = (!expanded.starts_with('~')).then_some(expanded);
    let path = environment.get("PATH").filter(|value| !value.is_empty());
    let host = HookAdapterHostV1 {
        tilde_home: tilde_home.clone(),
        default_home: tilde_home,
        cwd: Some(cwd),
    };
    live_context_within_store_limit(raw, home, path.map(String::as_str), &host)
        .then(|| json!({"home_dir": home, "path_env": path, "host": host}))
}

fn live_context_within_store_limit(
    raw: &str,
    home: &str,
    path: Option<&str>,
    host: &HookAdapterHostV1,
) -> bool {
    // Bound the worker's ASCII JSON encoding, including the fixed object
    // syntax, and leave room for the rest of the store request.
    let escaped_bytes: usize = [
        Some(raw),
        Some(home),
        path,
        host.tilde_home.as_deref(),
        host.default_home.as_deref(),
        host.cwd.as_deref(),
    ]
    .into_iter()
    .flatten()
    .flat_map(str::chars)
    .map(|ch| match ch {
        '"' | '\\' => 2,
        ' '..='~' => 1,
        '\u{10000}'..=char::MAX => 12,
        _ => 6,
    })
    .sum();
    escaped_bytes < GUARD_STORE_MAX_REQUEST_BYTES - 64 * 1024 - 128
}

fn call_codex_live_store(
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

fn admission_retry_args(continuation: &Value, now: &str) -> Option<Map<String, Value>> {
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

fn native_admission_retry(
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

fn complete_prepared(
    config: &ReadConfig,
    reads: &NativeReads,
    continuation: &mut Value,
) -> Option<(u16, Value, bool)> {
    let Some(now) = now_isoformat() else {
        return dropped(config, "completion_clock_unavailable");
    };
    let mut args = Map::from_iter([
        ("request_id".to_owned(), continuation["request_id"].clone()),
        ("now".to_owned(), json!(now)),
        (
            "cwd".to_owned(),
            continuation["original"]["host"]["cwd"].clone(),
        ),
        ("native_evidence".to_owned(), Value::Bool(true)),
    ]);
    let fresh_review = &continuation["fresh_review"];
    let method = if fresh_review.is_null() {
        args.insert("fresh_allow_authorized".to_owned(), Value::Bool(false));
        "complete_codex_live_decision"
    } else {
        let mut encoded = Vec::new();
        guard_contracts::write_canonical_json_with_limit(
            fresh_review,
            &mut encoded,
            240 * 1024,
            "codex_live_fresh_review_unrepresentable",
        )
        .ok()?;
        let encoded = String::from_utf8(encoded).ok()?;
        args.insert("fresh_review_json".to_owned(), Value::String(encoded));
        let mut original = continuation["original"].clone();
        original["hook_input"] = continuation["payload"]["hook_input"].clone();
        let original_review_input = json!({
            "original": original,
            "workspace": continuation["projected_review"]["workspace"],
        });
        args.insert("original_review_input".to_owned(), original_review_input);
        if serde_json::to_vec(&args).ok()?.len() >= GUARD_STORE_MAX_REQUEST_BYTES - 64 * 1024 {
            // Settlement can still proceed. The worker can submit admission
            // separately if the original input exceeds the store envelope.
            args.remove("original_review_input");
        }
        "complete_codex_live_review"
    };
    let deadline = Instant::now() + Duration::from_millis(config.busy_timeout_ms);
    let result = match call_codex_live_store(config, reads, method, args, deadline) {
        Ok(Some(result)) => result,
        Ok(None) => return None,
        Err(()) => return dropped(config, "completion_store_result_unavailable"),
    };
    let generation = result
        .outbox_generation
        .max(continuation["outbox_generation"].as_i64());
    match (result.status.as_str(), result.code.as_str(), result.payload) {
        ("ok", "ok", Some(Value::Object(mut body))) => {
            if body.get("error").and_then(Value::as_str)
                == Some(crate::guard_store_codex_live_authority::EVIDENCE_REQUIRED)
            {
                // The resident refuses before reading or spending authority.
                return None;
            }
            // Settlement is durable. Deliver the process-local wake without
            // making the committed result depend on a Python worker's reply.
            crate::hook_direct::saved_decision::consume::repair_store_permissions(Path::new(
                &config.guard_home,
            ));
            let completed = body.get("completed") == Some(&Value::Bool(true));
            let needs_admission = completed
                && fresh_review["approval_reuse_status"] == "accepted"
                && body.get("action").and_then(Value::as_str) == Some("allow")
                && body.get("review_admission_handled") != Some(&Value::Bool(true));
            if let Some(generation) = generation {
                queue_outbox_wake(reads, config, generation);
            }
            if needs_admission {
                let deadline = Instant::now() + ADMISSION_RETRY_WAIT;
                if !native_admission_retry(config, reads, continuation, &now, deadline) {
                    continuation["settled"] = Value::Object(body.clone());
                    continuation["outbox_generation"] = Value::Null;
                    if let Ok(args) = signed_prepared_args(config, std::mem::take(continuation)) {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if !remaining.is_zero() {
                            let _ = library::call_resident_within(
                                config,
                                CODEX_LIVE_PREPARED,
                                args,
                                remaining,
                            );
                        }
                    }
                }
            }
            body.remove("review_admission_handled");
            Some((
                if completed { 200 } else { 409 },
                Value::Object(body),
                false,
            ))
        }
        ("error", "native_guard_store_invalid", Some(reason))
            if reason["message"] == "native_guard_store_method_unknown" =>
        {
            None
        }
        (
            "error",
            code @ ("native_guard_store_sqlite_corrupt" | "native_guard_store_sqlite_io"),
            _,
        ) => {
            let _ =
                call_codex_live_prepared(config, json!({"store_effects": true, "failure": code}));
            dropped(config, "completion_store_recovery_required")
        }
        _ => dropped(config, "completion_store_result_refused"),
    }
}

fn codex_live_with_native_preparation(
    config: &ReadConfig,
    reads: &NativeReads,
    args: &Map<String, Value>,
    payload: &Map<String, Value>,
    context: &Value,
) -> Option<(u16, Value, bool)> {
    let request_id = args
        .get("request_id")?
        .as_str()
        .filter(|id| !id.is_empty())?;
    let home = context.get("home_dir")?.as_str()?;
    let original = json!({
        "hook_input": payload.get("hook_input")?,
        "home_dir": home,
        "path_env": context.get("path_env")?,
        "host": context.get("host")?,
    });
    let forwarded = serde_json::to_string(&json!({
        "request_id": request_id,
        "payload": payload,
        "original": context,
    }))
    .ok()?;
    if serde_json::to_string(&forwarded).ok()?.len() > CODEX_LIVE_FORWARD_LIMIT {
        return None;
    }
    let probe = call_codex_live_prepared(config, json!({"home_dir": home, "probe": true})).ok()?;
    if probe["prepared_protocol"] != 1 || probe["cwd"] != original["host"]["cwd"] {
        return None;
    }
    let now = now_isoformat()?;
    let prepare = Map::from_iter([
        ("request_id".to_owned(), json!(request_id)),
        ("now".to_owned(), json!(now)),
        ("cwd".to_owned(), original["host"]["cwd"].clone()),
        ("precheck_projection".to_owned(), Value::Bool(true)),
        ("live_input".to_owned(), original),
    ]);
    let deadline = Instant::now() + Duration::from_millis(config.busy_timeout_ms);
    let result = match call_codex_live_store(
        config,
        reads,
        "prepare_codex_live_decision",
        prepare,
        deadline,
    ) {
        Ok(Some(reply)) => reply,
        Ok(None) => return None,
        // Preparation may have committed an authority audit before its reply was lost.
        Err(()) => return dropped(config, "preparation_store_result_unavailable"),
    };
    let (prepared, failure) = match (result.status.as_str(), result.code.as_str(), result.payload) {
        ("ok", "ok", Some(prepared)) if prepared["authority_resolved"].is_boolean() => {
            (prepared, None)
        }
        ("error", "native_guard_store_invalid", Some(reason))
            if reason["message"] == "native_guard_store_method_unknown"
                || reason["message"]
                    == crate::guard_store_codex_live_authority::NATIVE_EVIDENCE_REQUIRED =>
        {
            (Value::Null, None)
        }
        (
            "error",
            code @ ("native_guard_store_sqlite_corrupt" | "native_guard_store_sqlite_io"),
            _,
        ) => (Value::Null, Some(code)),
        _ => return dropped(config, "preparation_store_result_refused"),
    };
    let projected_review = codex_live_projected_review(&prepared, request_id);
    let mut continuation = json!({
        "request_id": request_id,
        "home_dir": home,
        "payload": payload,
        "now": now,
        "original": context,
        "prepared": prepared,
        "outbox_generation": result.outbox_generation,
        "failure": failure,
    });
    if let Some(review) = projected_review {
        let needs_review = review.is_object();
        continuation["projected_review"] = review;
        // Keep the authority metadata; the projected payload travels only once.
        let Some(metadata) = continuation["prepared"].as_object_mut() else {
            return dropped(config, "preparation_projection_invalid");
        };
        let original_input = metadata.remove("original_input");
        if needs_review {
            let projected_payload = original_input
                .filter(|_| probe["projected_hook_payload"] == true)
                .and_then(|mut original| original.as_object_mut()?.remove("hook_payload"));
            let mut request = review_only_request(&continuation, projected_payload);
            let projected = request["payload"]["projected_hook_payload"].is_array();
            #[cfg(any(unix, windows))]
            if projected && repair_prepared_store_permissions(Path::new(&config.guard_home)) {
                request["payload"]["store_permissions_repaired"] = Value::Bool(true);
            }
            #[cfg(any(unix, windows))]
            if projected
                && request["projected_review"]["workspace"]
                    .as_str()
                    .is_some_and(|workspace| {
                        library::readiness::workspace_ready(
                            config,
                            workspace,
                            Instant::now() + Duration::from_millis(FRESH_REVIEW_BUDGET_MS),
                        )
                    })
            {
                // The worker still re-reads the live binding before review.
                request["payload"]["workspace_policy_observed"] = Value::Bool(true);
            }
            if projected
                && request["failure"].is_null()
                && result
                    .outbox_generation
                    .is_some_and(|generation| queue_outbox_wake(reads, config, generation))
            {
                request["outbox_generation"] = Value::Null;
            }
            let Ok(answer) = call_codex_live_prepared(config, request) else {
                return dropped(config, "fresh_review_worker_unavailable");
            };
            let Some(fresh_review) = answer
                .get("fresh_review")
                .filter(|review| review.is_object() || review.is_null())
            else {
                return dropped(config, "fresh_review_worker_result_invalid");
            };
            continuation["fresh_review"] = fresh_review.clone();
            // The preparation wake was dispatched before this verdict.
            continuation["outbox_generation"] = Value::Null;
        }
        if let Some(answer) = complete_prepared(config, reads, &mut continuation) {
            return Some(answer);
        }
    }
    call_codex_live_prepared(config, continuation)
        .ok()
        .map(reply)
        .or_else(|| dropped(config, "continuation_worker_unavailable"))
}

pub(super) fn respond(
    config: &ReadConfig,
    reads: &NativeReads,
    mut args: Map<String, Value>,
    payload: &Map<String, Value>,
) -> Option<(u16, Value, bool)> {
    if let Some(answer) = codex_live_without_review(&args, config, reads) {
        return Some(answer);
    }
    if let Some(context) = codex_live_input_context(&args, payload, config) {
        if let Some(answer) =
            codex_live_with_native_preparation(config, reads, &args, payload, &context)
        {
            return Some(answer);
        }
        args.insert("live_input_context".to_owned(), context);
    }
    let answer = super::respond(args, payload, |args| {
        library::call_resident(config, CODEX_LIVE_DECISION, args)
    });
    if answer
        .as_ref()
        .is_some_and(|(status, _, _)| *status == DROPPED)
    {
        return dropped(config, "legacy_worker_result_unavailable");
    }
    answer
}

#[cfg(all(test, unix))]
#[path = "daemon_edge_codex_live_tests.rs"]
mod tests;
