//! Muse's bounded hook bridge and CLI hook output, and the approval wait
//! Qoder shares (`qoder_waited`).
//!
//! A `PreToolUse` review the daemon queued waits inside the hook for the
//! approvals it names, read back from the daemon: an approval lets the
//! identical call through and a denial keeps it blocked, so the user
//! approves once and the work continues without a manual retry. The
//! one-time approval binding still rejects a call whose arguments changed
//! while it waited. Qoder's resumed allow also spends the Allow once it
//! used, under the storage gate, so an identical retry cannot run the call a
//! second time on the same approval. `hook_approval_wait` plans and settles
//! the wait and `hook_responses::muse` renders the document, so nothing here
//! reads a verdict.

use std::path::Path;
use std::time::{Duration, Instant};

use guard_command::hook_responses::muse;
use guard_contracts::{GuardStoreRequestV1, GUARD_STORE_REQUEST_SCHEMA};
use serde_json::{json, Map, Value};

use super::DaemonTarget;
use crate::bounded_hook_bridge_grok_render::quote_component;
use crate::bounded_hook_bridge_render::Rendered;
use crate::claude_hook_bridge_http::remaining;
use crate::cloud_request_text::py_truthy;
use crate::guard_config_load::approval_wait_timeout_seconds;
use crate::hook_env_stamp::dumps;
use crate::local_store_read::STORE_FILE_NAME;
use crate::pyjson::{self, PyVal};

/// `_RENDER_RESERVE_SECONDS`: the time a wait leaves the render.
const RENDER_RESERVE_SECONDS: u64 = 2;
/// The longest one status read may take.
const POLL_TIMEOUT: Duration = Duration::from_secs(1);
const POLL_INTERVAL: Duration = Duration::from_millis(200);
/// Only these events decide whether something runs. The rest report on work
/// that already happened or on the session, so an answer that cannot be
/// read leaves them silent: exit 2 on `Stop` would keep the agent running.
const UNAVAILABLE_REASON: &str = "HOL Guard blocked this action.";

/// What Muse reads for the daemon's `response`: the document on stdout,
/// empty for an allow, and its exit status. `daemon` is where the approvals
/// a review names are read back while the hook waits for them.
pub(super) fn muse_answer(
    response: &[(String, PyVal)],
    event_name: &str,
    unmap: bool,
    guard_home: &Path,
    daemon: Option<&DaemonTarget>,
    deadline: Instant,
) -> Rendered {
    let Some(Value::Object(parsed)) = PyVal::Dict(response.to_vec()).to_json() else {
        return unavailable(event_name);
    };
    let answer = daemon
        .and_then(|daemon| waited("muse", &parsed, event_name, guard_home, daemon, deadline))
        .map(|(answer, _, _)| answer)
        .unwrap_or(parsed);
    render_muse_document(&answer, event_name, unmap)
}

/// Qoder's wait before the generic renderer: only a settled allow crosses
/// back, so a denial or an unresolved wait keeps the daemon's deny envelope
/// byte-identical and the saved approval answers the retry. The caller skips
/// this when a lone surrogate is present: the serde round-trip cannot carry
/// one.
pub(crate) fn qoder_waited(
    entries: &[(String, PyVal)],
    event_name: &str,
    guard_home: &Path,
    daemon: &DaemonTarget,
    deadline: Instant,
) -> Option<Vec<(String, PyVal)>> {
    let Value::Object(parsed) = PyVal::Dict(entries.to_vec()).to_json()? else {
        return None;
    };
    let (answer, settled, request_ids) =
        waited("qoder", &parsed, event_name, guard_home, daemon, deadline)?;
    if !settled || answer.get("decision").and_then(Value::as_str) != Some("allow") {
        return None;
    }
    // The rewrite is built before the claim, so an answer the bridge cannot
    // carry leaves the Allow unspent for the retry instead of burning it on a
    // deny.
    let text = serde_json::to_string(&Value::Object(answer)).ok()?;
    let PyVal::Dict(rewritten) = pyjson::parse(&text).ok()? else {
        return None;
    };
    // The live resume and an identical retry are two uses of one Allow once.
    // Claim every approval the wait settled on before the allow crosses back; a
    // claim that loses, or a store the bridge cannot write, keeps the daemon's
    // deny envelope so the call runs at most once and the saved approval still
    // answers the retry.
    if !spend_live_resume(guard_home, &request_ids, deadline) {
        return None;
    }
    Some(rewritten)
}

/// The bridge's claim of the retry authority the resumed allow spends, under
/// the same shared storage gate the resident's settle holds. `false` when the
/// approval was already spent, or the gate or store could not be used: the
/// caller keeps the deny rather than resume on an unclaimed approval. The
/// claim carries the hook deadline as `spend_before_ms`, so a store call that
/// outlasts it leaves the approval for the retry instead of spending it on an
/// answer the harness has stopped waiting for.
fn spend_live_resume(guard_home: &Path, request_ids: &[String], deadline: Instant) -> bool {
    let Ok(_gate) = crate::hook_direct::saved_decision::consume::storage_gate(guard_home) else {
        return false;
    };
    let Some(now) = crate::hook_direct::lifecycle::utc_now_isoformat() else {
        return false;
    };
    let now_ms = crate::guard_store_native_review_consume::unix_millis();
    let answer_by = claim_answer_by(now_ms, deadline);
    let mut args = Map::new();
    args.insert("request_ids".to_owned(), json!(request_ids));
    args.insert("now".to_owned(), json!(now));
    args.insert("spend_before_ms".to_owned(), json!(answer_by));
    // The bridge waited on a resolved allow, so a row the store can no longer
    // show was removed: the claim must refuse rather than resume on it.
    args.insert("one_time_observed".to_owned(), json!(true));
    let request = GuardStoreRequestV1 {
        schema: GUARD_STORE_REQUEST_SCHEMA.to_owned(),
        request_id: "qoder-hook-live-resume".to_owned(),
        store_path: guard_home
            .join(STORE_FILE_NAME)
            .to_string_lossy()
            .into_owned(),
        guard_home: guard_home.to_string_lossy().into_owned(),
        method: "spend_native_review_live_resume".to_owned(),
        source: "default".to_owned(),
        busy_timeout_ms: 250,
        args,
    };
    // The claim's spend is durable only when the write committed. The store op
    // reads the outbox generation after the commit, so a claim can fail with
    // its spend already durable; `evaluate_committing` reports the committed
    // payload without that post-commit read, so a committed spend resumes
    // instead of keeping a deny that burns the approval the retry can no
    // longer use. A claim that failed to commit keeps the deny.
    let (outcome, committed) = crate::guard_store_op::evaluate_committing(&request);
    let spent = committed && outcome.is_ok_and(|payload| payload == Value::Bool(true));
    crate::hook_direct::saved_decision::consume::repair_store_permissions(guard_home);
    spent
}

/// The claim's answer-by time: the hook deadline less the reserve the work
/// after a committed spend still needs — the store permission repair, the
/// render and the route's own deadline check. A claim that could only commit
/// inside that reserve is refused, so the approval stays with the retry
/// instead of being spent on an allow the hook can no longer deliver.
pub(crate) fn claim_answer_by(now_ms: i64, deadline: Instant) -> i64 {
    let left = remaining(deadline)
        .as_millis()
        .saturating_sub(u128::from(RENDER_RESERVE_SECONDS) * 1000);
    now_ms.saturating_add(i64::try_from(left).unwrap_or(i64::MAX))
}

/// Serialize a resolved daemon answer for Muse without starting an approval wait.
pub(crate) fn render_muse_document(
    response: &Map<String, Value>,
    event_name: &str,
    unmap: bool,
) -> Rendered {
    let (document, exit_code) = muse::bridge_response(response, event_name);
    let exit_code = i32::try_from(exit_code).unwrap_or(2);
    let Some(document) = document else {
        return Rendered {
            stdout: String::new(),
            stderr: String::new(),
            exit_code,
        };
    };
    let Some(stdout) = ascii_json(&document, unmap) else {
        return unavailable(event_name);
    };
    Rendered {
        stdout,
        stderr: String::new(),
        exit_code,
    }
}

/// Refuse an unreadable answer to a deciding call with Muse's exit 2 and stderr.
fn unavailable(event_name: &str) -> Rendered {
    if !crate::hook_failure_op::is_deciding_event(event_name) {
        return Rendered {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        };
    }
    Rendered {
        stdout: String::new(),
        stderr: UNAVAILABLE_REASON.to_owned(),
        exit_code: 2,
    }
}

/// `json.dumps(document, ensure_ascii=True, separators=(",", ":"))`.
fn ascii_json(document: &Map<String, Value>, unmap: bool) -> Option<String> {
    let text = serde_json::to_string(document).ok()?;
    let value = pyjson::parse(&text).ok()?;
    let mut rendered = String::new();
    dumps(&value, true, unmap, &mut rendered);
    Some(rendered)
}

/// `apply_muse_pretool_approval_wait`: the answer rewritten to how the
/// approvals it names were resolved, or `None` when it does not wait, whether
/// the wait settled on an allow or a block, and every request it waited on. A
/// wait that runs out leaves the review as the daemon gave it, so the saved
/// approval answers the retry.
fn waited(
    harness: &str,
    response: &Map<String, Value>,
    event_name: &str,
    guard_home: &Path,
    daemon: &DaemonTarget,
    deadline: Instant,
) -> Option<(Map<String, Value>, bool, Vec<String>)> {
    let configured = approval_wait_timeout_seconds(guard_home, None).ok()?;
    let left = remaining(deadline)
        .as_secs()
        .saturating_sub(RENDER_RESERVE_SECONDS);
    let timeout = configured.min(i64::try_from(left).unwrap_or(i64::MAX));
    if timeout <= 0 {
        return None;
    }
    let policy_action = response
        .get("policy_action")
        .and_then(Value::as_str)
        .unwrap_or("");
    let plan = crate::hook_approval_wait::dispatch(&json!({
        "op": "plan",
        "harness": harness,
        "event": event_name,
        "policy_action": policy_action,
        "timeout": timeout,
        "response": response,
    }))
    .ok()?;
    let request_ids: Vec<&str> = plan
        .get("request_ids")
        .and_then(Value::as_array)?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let seconds = plan.get("seconds").and_then(Value::as_u64).unwrap_or(0);
    let first = *request_ids.first()?;
    if seconds == 0 {
        return None;
    }
    let wait_deadline = deadline.min(Instant::now() + Duration::from_secs(seconds));
    let (resolved, rows) = wait_for_requests(daemon, &request_ids, wait_deadline);
    let settled = crate::hook_approval_wait::dispatch(&json!({
        "op": "settle",
        "harness": harness,
        "resolved": resolved,
        "rows": rows,
        "request_id": first,
    }))
    .ok()?;
    let mut answer = response.clone();
    let decided = matches!(
        settled.get("decision").and_then(Value::as_str),
        Some("allow" | "block")
    );
    if decided {
        if let Some(edits) = settled.get("edits").and_then(Value::as_object) {
            apply_edits(&mut answer, edits);
        }
    }
    for pair in settled
        .get("fields")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some([Value::String(key), value]) = pair.as_array().map(Vec::as_slice) {
            answer.insert(key.clone(), value.clone());
        }
    }
    Some((
        answer,
        decided,
        request_ids.iter().map(|id| (*id).to_owned()).collect(),
    ))
}

/// `wait_for_approval_requests`: whether every request was resolved before
/// `deadline`, and the resolution of each resolved one.
fn wait_for_requests(
    daemon: &DaemonTarget,
    request_ids: &[&str],
    deadline: Instant,
) -> (bool, Vec<Value>) {
    let mut actions: Vec<Option<Value>> = vec![None; request_ids.len()];
    loop {
        for (request_id, action) in request_ids.iter().zip(actions.iter_mut()) {
            if action.is_some() {
                continue;
            }
            let read_deadline = deadline.min(Instant::now() + POLL_TIMEOUT);
            let path = format!("/v1/requests/{}", quote_component(request_id));
            let Some(status) = daemon.get_object(&path, read_deadline) else {
                continue;
            };
            if status.get("status").and_then(Value::as_str) == Some("resolved") {
                let resolution = status
                    .get("resolution_action")
                    .cloned()
                    .unwrap_or(Value::Null);
                // `_leaf`: a string stays, anything else only by its truthiness.
                *action = Some(match resolution {
                    Value::String(_) => resolution,
                    other => Value::Bool(py_truthy(&other)),
                });
            }
        }
        let resolved: Vec<Value> = actions
            .iter()
            .flatten()
            .map(|action| json!({ "action": action }))
            .collect();
        if resolved.len() == request_ids.len() {
            return (true, resolved);
        }
        let now = Instant::now();
        if now >= deadline {
            return (false, resolved);
        }
        std::thread::sleep(POLL_INTERVAL.min(deadline - now));
    }
}

/// `rewrite_answer`: `set` and `drop` on the answer, `hook_set` and
/// `hook_drop` on its `hookSpecificOutput`.
fn apply_edits(answer: &mut Map<String, Value>, edits: &Map<String, Value>) {
    edited(answer, edits.get("set"), edits.get("drop"));
    if let Some(Value::Object(hook_specific)) = answer.get_mut("hookSpecificOutput") {
        edited(hook_specific, edits.get("hook_set"), edits.get("hook_drop"));
    }
}

fn edited(target: &mut Map<String, Value>, sets: Option<&Value>, drops: Option<&Value>) {
    for pair in sets.and_then(Value::as_array).into_iter().flatten() {
        if let Some([Value::String(key), value]) = pair.as_array().map(Vec::as_slice) {
            target.insert(key.clone(), value.clone());
        }
    }
    for key in drops.and_then(Value::as_array).into_iter().flatten() {
        if let Some(key) = key.as_str() {
            target.remove(key);
        }
    }
}
