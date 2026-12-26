//! Submit settled daemon evidence to the native resident.

use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};

use crate::hook_evidence_writer_op::{
    HookEvidenceWriterActionV1, HookEvidenceWriterRequestV1, HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA,
    HOOK_EVIDENCE_WRITER_RESULT_SCHEMA, MAX_REQUEST_BYTES,
};
use crate::managed_resident::{request_evidence_owner, EVIDENCE_SUBMISSION_UNCERTAIN};
use crate::package_authority_op::request_digest_with_limit;
use crate::policy_integrity_resolver::existing_vault_material;
use crate::policy_store::VERIFIER_KEY_FILE_NAME;
use crate::policy_verifier_key_provision::provision_verifier_key;
use crate::sqlite_store_probe::start_evidence_store_recovery;

const WRITER_TIMEOUT: Duration = Duration::from_secs(5);
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);
static RECOVERIES: LazyLock<Mutex<HashMap<String, Recovery>>> = LazyLock::new(Mutex::default);
static INSPECTING_HOMES: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(Mutex::default);
static PROVISIONING_HOMES: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(Mutex::default);

struct StateAccessLease {
    home: PathBuf,
    active: &'static Mutex<HashSet<PathBuf>>,
}

impl StateAccessLease {
    fn acquire(home: &Path, active: &'static Mutex<HashSet<PathBuf>>) -> Option<Self> {
        active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(home.to_owned())
            .then(|| Self {
                home: home.to_owned(),
                active,
            })
    }
}

impl Drop for StateAccessLease {
    fn drop(&mut self) {
        self.active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.home);
    }
}

#[derive(Clone, PartialEq, Eq)]
struct RecoveryScope {
    fatal_id: String,
    store_key: String,
}

struct Recovery {
    scope: RecoveryScope,
    result: Option<mpsc::Receiver<bool>>,
}

fn poll_recovery(recoveries: &mut HashMap<String, Recovery>, home: &str) {
    let Some(recovery) = recoveries.get_mut(home) else {
        return;
    };
    let Some(result) = &recovery.result else {
        return;
    };
    match result.try_recv() {
        Ok(true) => recovery.result = None,
        Ok(false) | Err(mpsc::TryRecvError::Disconnected) => {
            recoveries.remove(home);
        }
        Err(mpsc::TryRecvError::Empty) => {}
    }
}

#[derive(Deserialize)]
pub(super) struct Fatal {
    pub(super) id: String,
    pub(super) code: String,
    store_key: Option<String>,
}

pub(super) enum Outcome {
    /// The complete post-tool envelope was too large. Neither part has been sent.
    Split([Vec<u8>; 2]),
    /// No request was delivered. The compatibility path may submit it.
    Forward,
    /// A bound reply affirmed that the writer queued this submission.
    Accepted,
    /// Not confirmed queued: refusal, recovery delegated, or an uncertain reply.
    /// Never use this outcome to release linked activity or retry the receipt.
    Complete,
    Recover(Fatal),
}

pub(super) struct Writer {
    #[cfg(test)]
    request_limit: usize,
    guard_home: String,
    source: String,
    observed_fatal: Option<RecoveryScope>,
}

impl Writer {
    pub(super) fn new(guard_home: &str, source: &str) -> Self {
        Self {
            #[cfg(test)]
            request_limit: MAX_REQUEST_BYTES,
            guard_home: guard_home.to_owned(),
            source: source.to_owned(),
            observed_fatal: None,
        }
    }

    pub(super) fn recover(&mut self, fatal: Fatal, timeout: Duration) {
        self.recover_with(
            fatal,
            timeout,
            crate::sqlite_store_probe::recover_evidence_store,
        );
    }

    fn recover_with(
        &mut self,
        fatal: Fatal,
        timeout: Duration,
        recover: impl FnOnce(&Path, &str, &str, Duration) -> bool + Send + 'static,
    ) {
        let Some(store_key) = fatal.store_key else {
            // Leave the notice pending in the resident. A prior observation
            // cannot authorize this unidentified store's repair or ACK.
            self.observed_fatal = None;
            return;
        };
        let scope = RecoveryScope {
            fatal_id: fatal.id,
            store_key,
        };
        let mut recoveries = RECOVERIES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        poll_recovery(&mut recoveries, &self.guard_home);
        let keep = recoveries
            .get(&self.guard_home)
            .is_some_and(|recovery| recovery.result.is_some() || recovery.scope == scope);
        if keep {
            self.observed_fatal = Some(scope);
            return;
        }
        let key = scope.store_key.clone();
        // Storage can stall inside an OS call. Never wait for it in the
        // evidence drain. Keep the result until the resident confirms the ack.
        if let Some(receiver) =
            start_evidence_store_recovery(Path::new(&self.guard_home), move |home| {
                recover(home, &fatal.code, &key, timeout)
            })
        {
            recoveries.insert(
                self.guard_home.clone(),
                Recovery {
                    scope: scope.clone(),
                    result: Some(receiver),
                },
            );
        }
        self.observed_fatal = Some(scope);
    }

    fn fatal_ack(&self) -> Option<String> {
        let scope = self.observed_fatal.as_ref()?;
        let mut recoveries = RECOVERIES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        poll_recovery(&mut recoveries, &self.guard_home);
        let recovery = recoveries.get(&self.guard_home)?;
        (recovery.result.is_none() && &recovery.scope == scope).then(|| scope.fatal_id.clone())
    }

    fn acknowledge_recovery(&mut self) {
        let Some(scope) = self.observed_fatal.take() else {
            return;
        };
        let mut recoveries = RECOVERIES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if recoveries
            .get(&self.guard_home)
            .is_some_and(|recovery| recovery.result.is_none() && recovery.scope == scope)
        {
            recoveries.remove(&self.guard_home);
        }
    }

    /// Start the resident's writer before the first evidence needs it.
    pub(super) fn start(&self) {
        let deadline = Instant::now() + WRITER_TIMEOUT;
        let request = self.request(HookEvidenceWriterActionV1::Start);
        let state = state_directory(Path::new(&self.guard_home), deadline);
        if let (Some((_, payload)), Some(state)) = (request, state) {
            let _ = request_evidence_owner(&state, &payload, deadline);
        }
    }

    fn request(
        &self,
        action: HookEvidenceWriterActionV1,
    ) -> Option<(HookEvidenceWriterRequestV1, Vec<u8>)> {
        let request = HookEvidenceWriterRequestV1 {
            schema: HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA.to_owned(),
            request_id: format!(
                "daemon-evidence-{}-{}",
                std::process::id(),
                NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed),
            ),
            guard_home: self.guard_home.clone(),
            source: self.source.clone(),
            store_fatal_ack: self.fatal_ack(),
            action,
        };
        let payload = json!({
            "operation": "hook_evidence_writer",
            "request": request,
            "deadline_budget_ms": WRITER_TIMEOUT.as_millis(),
        });
        Some((request, serde_json::to_vec(&payload).ok()?))
    }

    pub(super) fn submit(&mut self, call: &[u8]) -> Outcome {
        let Some((request, payload)) = action(call).and_then(|action| self.request(action)) else {
            return Outcome::Forward;
        };
        #[cfg(test)]
        let limit = self.request_limit.min(MAX_REQUEST_BYTES);
        #[cfg(not(test))]
        let limit = MAX_REQUEST_BYTES;
        if payload.len() > limit {
            return split_post_tool(call).map_or(Outcome::Forward, Outcome::Split);
        }
        let deadline = Instant::now() + WRITER_TIMEOUT;
        let Some(state) = state_directory(Path::new(&self.guard_home), deadline) else {
            return Outcome::Forward;
        };
        let Ok(digest) = request_digest_with_limit(&request, MAX_REQUEST_BYTES) else {
            return Outcome::Forward;
        };
        let Some(reply) = owner_before_deadline(deadline, Instant::now, || {
            request_evidence_owner(&state, &payload, deadline)
        }) else {
            return Outcome::Forward;
        };
        match reply {
            Ok(reply) => match reply_outcome(&reply, &request.request_id, &digest) {
                Ok(outcome) => {
                    if request.store_fatal_ack.is_some() {
                        self.acknowledge_recovery();
                    }
                    outcome
                }
                Err(code) => self.record_failure(code),
            },
            Err(error) if error == EVIDENCE_SUBMISSION_UNCERTAIN => {
                self.record_failure(EVIDENCE_SUBMISSION_UNCERTAIN)
            }
            Err(error) if error == "native_resident_owner_busy" => {
                split_post_tool(call).map_or(Outcome::Forward, Outcome::Split)
            }
            Err(_) => Outcome::Forward,
        }
    }

    fn record_failure(&self, code: &str) -> Outcome {
        let _ = super::super::super::reads::record_diagnostic(
            Path::new(&self.guard_home),
            "daemon_evidence_submission_failed",
            Some(code),
        );
        Outcome::Complete
    }
}

fn owner_before_deadline<T>(
    deadline: Instant,
    now: impl FnOnce() -> Instant,
    request: impl FnOnce() -> T,
) -> Option<T> {
    (now() < deadline).then(request)
}

fn state_directory(home: &Path, deadline: Instant) -> Option<PathBuf> {
    let StateDirectory {
        home,
        path,
        existing,
        needs_verifier,
    } = access_state_before(home, deadline, &INSPECTING_HOMES, inspect_state_directory)??;
    if !needs_verifier {
        return Some(path);
    }
    // Keep inspection separate from provisioning so a stalled write does
    // not prevent the next submission from reaching an existing resident.
    let state_to_provision = path.clone();
    let provisioned = access_state_before(&home, deadline, &PROVISIONING_HOMES, move |home| {
        let material = existing_vault_material(home);
        #[cfg(target_os = "linux")]
        let material = material.or_else(|| {
            crate::policy_integrity_resolver::mirrored_read::existing_material(home, deadline)
        });
        material.is_some_and(|material| {
            Instant::now() < deadline
                && provision_verifier_key(&state_to_provision, &material.raw_key).is_ok()
        })
    })
    .unwrap_or(false);
    (provisioned || existing).then_some(path)
}

struct StateDirectory {
    home: PathBuf,
    path: PathBuf,
    existing: bool,
    needs_verifier: bool,
}

fn inspect_state_directory(home: &Path) -> Option<StateDirectory> {
    let home = home.canonicalize().ok()?;
    let path = home.join("native-runtime");
    let existing = match path.symlink_metadata() {
        Ok(metadata) if metadata.is_dir() => true,
        Err(error) if error.kind() == ErrorKind::NotFound => false,
        _ => return None,
    };
    // A prior attempt may have created the directory before publishing the
    // verifier. Retry from the selected vault without replacing any key.
    let needs_verifier = !existing
        || matches!(
            path.join(VERIFIER_KEY_FILE_NAME).symlink_metadata(),
            Err(error) if error.kind() == ErrorKind::NotFound
        );
    Some(StateDirectory {
        home,
        path,
        existing,
        needs_verifier,
    })
}

fn access_state_before<T: Send + 'static>(
    home: &Path,
    deadline: Instant,
    active: &'static Mutex<HashSet<PathBuf>>,
    access: impl FnOnce(&Path) -> T + Send + 'static,
) -> Option<T> {
    if Instant::now() >= deadline {
        return None;
    }
    // Filesystem access can outlive the submission. Keep the lease in the
    // worker so subsequent submissions can fall back without queuing more work.
    let lease = StateAccessLease::acquire(home, active)?;
    let (sender, receiver) = mpsc::channel();
    std::thread::Builder::new()
        .name("guard-evidence-state".to_owned())
        .spawn(move || {
            let result = access(&lease.home);
            drop(lease);
            let _ = sender.send(result);
        })
        .ok()?;
    receiver
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .ok()
}

fn effect(call: &[u8]) -> Option<Value> {
    let body = call
        .strip_prefix(super::CALL_PREFIX)?
        .strip_suffix(b"}\n")?;
    crate::strict_json_value(body).ok()
}

// Keep the original effect format for each part. If no owner is reachable,
// the library can take that part alone without resending the other one.
fn split_post_tool(call: &[u8]) -> Option<[Vec<u8>; 2]> {
    let mut effect = effect(call)?;
    if effect["method"] != "submit_post_tool_edge_evidence" {
        return None;
    }
    let fields = effect.get_mut("fields")?.as_object_mut()?;
    if !fields.get("payload")?.is_object() || !fields.get("receipt")?.is_object() {
        return None;
    }
    let harness = fields.get("harness")?.as_str()?;
    let receipt = super::super::call_body(
        "hook.dispatch_evidence",
        &json!({
            "method": "submit_post_tool_edge_evidence",
            "fields": {"harness": harness, "receipt": fields.get("receipt")?, "payload": null},
        }),
    )?;
    fields.insert("receipt".to_owned(), Value::Null);
    let activity = super::super::call_body("hook.dispatch_evidence", &effect)?;
    Some([receipt, activity])
}

fn action(call: &[u8]) -> Option<HookEvidenceWriterActionV1> {
    let mut effect = effect(call)?;
    let method = effect.get_mut("method")?.take();
    let fields = effect.get_mut("fields")?.as_object_mut()?;
    let mut discovery_recorded = None;
    let name = match method.as_str()? {
        "submit_hook_edge_evidence" => {
            if let Some(response) = fields
                .get_mut("activity")
                .and_then(|activity| activity.get_mut("response"))
                .and_then(Value::as_object_mut)
            {
                response.retain(|key, _| {
                    matches!(
                        key.as_str(),
                        "policy_action" | "prompted" | "approval_reuse_status"
                    )
                });
            }
            "submit_hook_edge_evidence"
        }
        "submit_post_tool_edge_evidence" => {
            discovery_recorded = Some(
                fields
                    .remove("discovery_recorded")
                    .unwrap_or(Value::Bool(false))
                    .as_bool()?,
            );
            if fields.get("payload").is_none_or(Value::is_null) {
                fields.remove("harness");
            } else {
                fields.insert("event".to_owned(), json!("PostToolUse"));
            }
            "submit_post_tool_activity"
        }
        "submit_post_tool_activity" => "submit_post_tool_activity",
        _ => return None,
    };
    fields.insert("action".to_owned(), json!(name));
    let action = serde_json::from_value(effect.get_mut("fields")?.take()).ok()?;
    match (action, discovery_recorded) {
        (HookEvidenceWriterActionV1::SubmitPostToolActivity(activity), Some(recorded)) => {
            activity.into_submission(true, recorded)
        }
        (action, _) => Some(action),
    }
}

fn reply_outcome(reply: &[u8], request_id: &str, digest: &str) -> Result<Outcome, &'static str> {
    let reply = crate::strict_json_value(reply).map_err(|_| "invalid_writer_reply")?;
    if reply["schema"] != HOOK_EVIDENCE_WRITER_RESULT_SCHEMA
        || reply["request_id"] != request_id
        || reply["request_sha256"] != digest
    {
        return Err("invalid_writer_reply");
    }
    if reply["status"] == "error" {
        // Keep messages and arbitrary reply strings out of the daemon log.
        return Err(match reply["code"].as_str() {
            Some("invalid_schema") => "invalid_schema",
            Some("invalid_guard_home") => "invalid_guard_home",
            Some("writer_unavailable") => "writer_unavailable",
            _ => "writer_refused",
        });
    }
    if reply["status"] != "ok" || reply["code"] != "ok" || !reply["payload"]["queued"].is_boolean()
    {
        return Err("invalid_writer_reply");
    }
    let fatal = &reply["payload"]["store_fatal"];
    if fatal["recovery_owner"] == "resident" && fatal["store_key"].is_string() {
        return Ok(Outcome::Complete);
    }
    if let Ok(fatal) = serde_json::from_value(fatal.clone()) {
        return Ok(Outcome::Recover(fatal));
    }
    if fatal.is_null() && reply["payload"]["queued"] == true {
        return Ok(Outcome::Accepted);
    }
    Ok(Outcome::Complete)
}

#[cfg(test)]
#[path = "daemon_edge_library_evidence_writer_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "daemon_edge_library_evidence_owner_tests.rs"]
mod owner_tests;
