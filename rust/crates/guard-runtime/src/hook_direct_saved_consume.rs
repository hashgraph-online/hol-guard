//! The daemon's approve-once retry for a reviewed `PreToolUse`.
//!
//! When no saved exact-action decision answers a review, the daemon spends a
//! one-hour "allow once" the user gave the same request in the approval
//! inbox: `native_review_settle` (`native_hook_review_binding.py`)
//! with the review identity the edge proves in `native_exact_action_op`
//! and the launch target of
//! `_native_review_launch_target` (`hook_native_review_approval.py`). The
//! resident runs the same `settle_native_review_reuse` store operation the
//! daemon asks it for, under the same shared storage gate: a matching Keep
//! blocked answers with the refusal, a spent approval with the allow. With
//! no approval to spend, the resident queues the review itself
//! (`hook_direct_review_queue.rs`); every other outcome defers to the daemon.

use super::query::{self, pre_tool_command, pre_tool_input, strip};
use super::{render, Context, HookDirectDefer};
use crate::hook_evidence_store_gate::StorageGateHold;
use crate::local_store_read::STORE_FILE_NAME;
use guard_command::hook_responses::Object;
use guard_contracts::{GuardStoreRequestV1, NativeExactActionQueryV1, GUARD_STORE_REQUEST_SCHEMA};
use serde_json::{json, Map, Value};
use std::cell::RefCell;
use std::fs::File;
use std::path::Path;

/// The block check and the approve-once spend, in one store transaction.
const SETTLE_METHOD: &str = "settle_native_review_reuse";
/// The storage gate every daemon store call holds shared; maintenance that
/// replaces the store holds it exclusively.
const STORAGE_GATE_FILE_NAME: &str = "storage-access.lock";
/// The store files the daemon keeps private after each store call.
#[cfg(unix)]
const STORE_FILE_SUFFIXES: [&str; 4] = ["", "-journal", "-shm", "-wal"];
/// A hook waits this long for a busy store before the daemon takes over.
const BUSY_TIMEOUT_MS: u64 = 250;
/// The longest one staged step (`native_admitted_call::record_for_hook`, the
/// relay's `Approved::record`) can wait for a busy store: both use 250 ms,
/// and each takes the store's write lock once, in one store call or one
/// immediate transaction, so a step waits for the lock at most once.
const STAGED_STEP_RESERVE: std::time::Duration = std::time::Duration::from_millis(BUSY_TIMEOUT_MS);
const LAUNCH_TARGET_FIELDS: [&str; 4] = ["url", "path", "file_path", "target"];

/// The accepted allow for a review the resident spent an approve-once for,
/// or `None` when the store had no approve-once to spend.
pub(super) fn answer(
    context: &Context<'_>,
    result: &Object,
    exact: &NativeExactActionQueryV1,
    receipt: Option<&Value>,
    artifact_id: &str,
) -> Result<Option<Value>, HookDirectDefer> {
    let NativeExactActionQueryV1::ExactAction { tool_name, .. } = exact else {
        return Err(HookDirectDefer::SavedDecision);
    };
    let identity = crate::native_exact_action_op::review_binding_for(
        exact,
        receipt,
        context
            .recorded_payload
            .get(crate::hook_direct::EXECUTION_ENVIRONMENT_FIELD),
    )
    .ok_or(HookDirectDefer::SavedDecision)?;
    let launch_target = launch_target(context.payload)?;
    // Rendered before the spend, so a spent approval always reaches the hook.
    let response = reuse_response(context.harness, result, "allowed", render)
        .ok_or(HookDirectDefer::SavedDecision)?;
    let guard_home = Path::new(context.guard_home);
    let _gate = storage_gate(guard_home)?;
    let mut args = Map::new();
    for (key, value) in [
        ("harness", context.harness),
        ("artifact_id", artifact_id),
        ("artifact_name", tool_name.as_str()),
        ("artifact_hash", identity.as_str()),
        ("launch_target", launch_target.as_str()),
        ("workspace", context.workspace),
    ] {
        args.insert(key.to_owned(), json!(value));
    }
    let now = super::super::lifecycle::utc_now_isoformat().ok_or(HookDirectDefer::SavedDecision)?;
    args.insert("now".to_owned(), json!(now));
    // Only a look: `SpendLedger::commit` spends it once the answer is final.
    args.insert("spend".to_owned(), json!(false));
    args.insert("peek".to_owned(), json!(true));
    let request = GuardStoreRequestV1 {
        schema: GUARD_STORE_REQUEST_SCHEMA.to_owned(),
        request_id: "direct-hook-review-consume".to_owned(),
        store_path: guard_home
            .join(STORE_FILE_NAME)
            .to_string_lossy()
            .into_owned(),
        guard_home: context.guard_home.to_owned(),
        method: SETTLE_METHOD.to_owned(),
        source: "default".to_owned(),
        busy_timeout_ms: BUSY_TIMEOUT_MS,
        args,
    };
    let blocked_response = reuse_response(context.harness, result, "blocked", render)
        .ok_or(HookDirectDefer::SavedDecision)?;
    let settled = crate::guard_store_op::evaluate(&request).map(|(payload, _)| payload);
    repair_store_permissions(guard_home);
    match settled {
        Ok(Value::Null) => Ok(None),
        Ok(Value::String(outcome)) if outcome == "blocked" => Ok(Some(blocked_response)),
        Ok(Value::String(outcome)) if outcome == "pending" => {
            let mut spend = request;
            spend.args.insert("spend".to_owned(), json!(true));
            spend.args.remove("peek");
            PENDING.with(|pending| *pending.borrow_mut() = Some(spend));
            Ok(Some(response))
        }
        _ => Err(HookDirectDefer::SavedDecision),
    }
}

thread_local! {
    /// The spend of the Allow once the answer this thread is building rests on.
    static PENDING: RefCell<Option<GuardStoreRequestV1>> = const { RefCell::new(None) };
    /// What an answer resting on that Allow once may do only once it is spent:
    /// recording the admitted call and handing it to the relay.
    static AFTER_SPEND: RefCell<Vec<Box<dyn FnOnce()>>> = const { RefCell::new(Vec::new()) };
}

/// Run `step` once the Allow once this answer rests on is spent, or now when
/// it rests on none. A spend the daemon wins, or an answer that defers, drops
/// it unrun, so a call the daemon answers is never handed over twice.
pub(crate) fn after_spend(step: impl FnOnce() + 'static) {
    if PENDING.with(|pending| pending.borrow().is_none()) {
        step();
    } else {
        AFTER_SPEND.with(|staged| staged.borrow_mut().push(Box::new(step)));
    }
}

fn forget_staged() {
    AFTER_SPEND.with(|staged| staged.borrow_mut().clear());
}

/// The Allow once a direct answer rests on, spent only once that answer is
/// final.
///
/// Steps after the settle (the custom rule check, the deadline, the evidence
/// offer) can still hand the hook to the daemon, and a direct call that
/// stalls lets the bridge start the daemon while it is still running. Had
/// the settle spent the approval, the daemon would find it spent and queue a
/// fresh review, so the user approves and is asked again for the identical
/// call. The settle therefore only looks, and the spend waits for the end of
/// the answer: whichever of the two lanes spends first answers, and the
/// other defers or is discarded.
///
/// The ledger lasts one direct attempt; dropping it forgets a spend the
/// attempt never made, which a deferred answer leaves to the daemon.
pub(crate) struct SpendLedger(());

impl SpendLedger {
    pub(crate) fn begin() -> Self {
        PENDING.with(|pending| pending.borrow_mut().take());
        forget_staged();
        Self(())
    }
}

impl Drop for SpendLedger {
    fn drop(&mut self) {
        PENDING.with(|pending| pending.borrow_mut().take());
        forget_staged();
    }
}

/// The answer is final: spend the Allow once it rests on, if any. False when
/// the approval was already spent elsewhere, or the spend could not run, so
/// the answer must defer instead. With `answer_by`, the store refuses a spend
/// whose write lock came after it, so an answer the bridge can no longer read
/// leaves the approval for the daemon's retry.
pub(crate) fn commit(answer_by: Option<std::time::Instant>) -> bool {
    let Some(request) = PENDING.with(|pending| pending.borrow_mut().take()) else {
        return true;
    };
    let staged = AFTER_SPEND.with(|staged| std::mem::take(&mut *staged.borrow_mut()));
    let spent = spend(request, spend_deadline(answer_by, staged.len()));
    if spent {
        staged.into_iter().for_each(|step| step());
    }
    spent
}

/// The latest moment the spend may commit. Each staged step is a store write
/// that runs after the spend and may wait up to its busy timeout for the
/// lock, so the spend leaves room for all of them before `answer_by`. A
/// spend with too little time left is refused and the answer defers with the
/// approval unspent, instead of spending it and then missing the bridge,
/// which would leave the daemon to find it spent and queue a fresh review.
pub(crate) fn spend_deadline(
    answer_by: Option<std::time::Instant>,
    staged_steps: usize,
) -> Option<std::time::Instant> {
    let answer_by = answer_by?;
    let steps = u32::try_from(staged_steps).unwrap_or(u32::MAX);
    let reserve = STAGED_STEP_RESERVE.saturating_mul(steps);
    // A reserve longer than the time on the clock leaves no room at all.
    Some(
        answer_by
            .checked_sub(reserve)
            .unwrap_or_else(std::time::Instant::now)
            .min(answer_by),
    )
}

fn spend(mut request: GuardStoreRequestV1, answer_by: Option<std::time::Instant>) -> bool {
    let Some(now) = super::super::lifecycle::utc_now_isoformat() else {
        return false;
    };
    request.args.insert("now".to_owned(), json!(now));
    if let Some(answer_by) = answer_by {
        // The wall clock is read first, so the time spent reading it counts
        // against the budget instead of extending it.
        let now_ms = crate::guard_store_native_review_consume::unix_millis();
        let left = answer_by.saturating_duration_since(std::time::Instant::now());
        let left = i64::try_from(left.as_millis()).unwrap_or(i64::MAX);
        request.args.insert(
            "spend_before_ms".to_owned(),
            json!(now_ms.saturating_add(left)),
        );
    }
    let guard_home = std::path::PathBuf::from(&request.guard_home);
    let Ok(_gate) = storage_gate(&guard_home) else {
        return false;
    };
    let settled = crate::guard_store_op::evaluate(&request).map(|(payload, _)| payload);
    repair_store_permissions(&guard_home);
    matches!(settled, Ok(Value::String(outcome)) if outcome == "allowed")
}

/// Queue a final answer's evidence, spending the Allow once the answer rests
/// on first. Room for the evidence is promised before the spend, so a full
/// queue defers with the approval unspent, and evidence is queued only for
/// an answer whose spend went through.
pub(crate) fn spend_and_offer(
    queue: &crate::hook_direct_evidence::DirectEvidenceQueue,
    guard_home: &Path,
    evidence: Value,
    record_activity: bool,
    answer_by: Option<std::time::Instant>,
) -> Result<(), HookDirectDefer> {
    let offer =
        |evidence| crate::edge_receipt::offer_direct(queue, guard_home, evidence, record_activity);
    if PENDING.with(|pending| pending.borrow().is_none()) {
        return offer(evidence)
            .then_some(())
            .ok_or(HookDirectDefer::EvidenceFull);
    }
    // A record no queue takes defers before the spend, not after it.
    let fits = serde_json::to_vec(&evidence)
        .is_ok_and(|encoded| encoded.len() <= crate::hook_direct_evidence::MAX_RECORD_BYTES);
    if !fits {
        return Err(HookDirectDefer::EvidenceFull);
    }
    let room = queue.reserve().ok_or(HookDirectDefer::EvidenceFull)?;
    if !commit(answer_by) {
        return Err(HookDirectDefer::SavedDecision);
    }
    // The promised room takes the record when the shared offer cannot.
    if offer(evidence.clone()) || room.offer(evidence, record_activity) {
        Ok(())
    } else {
        Err(HookDirectDefer::EvidenceFull)
    }
}

pub(crate) fn reuse_fields(outcome: &str) -> Option<(&'static str, &'static str, &'static str)> {
    match outcome {
        "allowed" => Some(("allow", "allow", "accepted")),
        "blocked" => Some(("deny", "block", "blocked")),
        _ => None,
    }
}

/// Render the native store's answer for a settled retry.
pub(crate) fn reuse_response(
    harness: &str,
    result: &Map<String, Value>,
    outcome: &str,
    render_response: impl FnOnce(&str, &Map<String, Value>, &str) -> Option<Value>,
) -> Option<Value> {
    let (decision, action, status) = reuse_fields(outcome)?;
    let mut verdict = result.clone();
    verdict.insert("decision".to_owned(), json!(decision));
    for key in ["minimum_action", "policy_action"] {
        verdict.insert(key.to_owned(), json!(action));
    }
    if action == "block" {
        verdict.insert("reason_code".to_owned(), json!("native_review_user_block"));
        verdict.insert("reason".to_owned(), json!("The user chose Keep blocked for this action. Do not retry it; continue with a permitted alternative."));
    }
    let mut response = render_response(harness, &verdict, status)?;
    if action == "block" {
        response
            .as_object_mut()?
            .insert("prompted".to_owned(), json!(false));
    }
    Some(response)
}

/// `_native_review_launch_target`: the command as sent, else the first
/// non-blank target field stripped, else the tool.
fn launch_target(payload: &Map<String, Value>) -> Result<String, HookDirectDefer> {
    if let Some(command) = pre_tool_command(payload)? {
        return Ok(command);
    }
    if let Some(input) = pre_tool_input(payload) {
        for key in LAUNCH_TARGET_FIELDS {
            if let Some(value) = input.get(key).and_then(Value::as_str) {
                if let Some(stripped) = strip(value)? {
                    return Ok(stripped.to_owned());
                }
            }
        }
    }
    Ok(format!("tool:{}", query::tool_name(payload)?))
}

/// The daemon's storage gate, held shared until the spend commits. A gate
/// the daemon has not created yet, or one held exclusively, defers.
pub(crate) fn storage_gate(guard_home: &Path) -> Result<StorageGateHold, HookDirectDefer> {
    let gate = open_no_follow(&guard_home.join(STORAGE_GATE_FILE_NAME))
        .ok_or(HookDirectDefer::SavedDecision)?;
    StorageGateHold::try_shared(gate, guard_home).map_err(|_| HookDirectDefer::SavedDecision)
}

#[cfg(unix)]
fn open_no_follow(path: &Path) -> Option<File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()
}

/// The gate opened without following a link at the leaf. Python takes the
/// same whole-file `LockFileEx` range, so this shared hold coexists with
/// Python's shared holds, as `flock` does on POSIX, and still defers to an
/// exclusive maintenance hold.
#[cfg(windows)]
fn open_no_follow(path: &Path) -> Option<File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    (metadata.is_file() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
        .then_some(file)
}

#[cfg(not(any(unix, windows)))]
fn open_no_follow(_path: &Path) -> Option<File> {
    None
}

/// `_repair_store_permissions`: the store files stay owner-only, including a
/// journal this connection created.
#[cfg(unix)]
pub(crate) fn repair_store_permissions(guard_home: &Path) {
    use std::os::unix::fs::PermissionsExt;
    for suffix in STORE_FILE_SUFFIXES {
        let path = guard_home.join(format!("{STORE_FILE_NAME}{suffix}"));
        if std::fs::symlink_metadata(&path).is_ok_and(|metadata| {
            metadata.is_file() && metadata.permissions().mode() & 0o7777 != 0o600
        }) {
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
    }
}

/// The daemon's `_set_private_mode` leaves Windows store files alone: they
/// inherit the private Guard home's DACL.
#[cfg(not(unix))]
pub(crate) fn repair_store_permissions(_guard_home: &Path) {}

#[cfg(test)]
#[path = "hook_direct_saved_consume_tests.rs"]
pub(super) mod tests;
