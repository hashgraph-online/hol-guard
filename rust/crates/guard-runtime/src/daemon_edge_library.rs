//! Guard library calls the daemon makes through the resident Guard CLI
//! process (`desktop library-serve`).
//!
//! The daemon owns every route; work that still lives in the Python library
//! (approval resolution, scope contracts, continuations) runs as one call:
//! `{"id": n, "call": name, "args": {...}}` on one line of standard input, and
//! `{"ok": value}` or `{"error": {"kind": ..., ...}}` on standard output. The daemon writes the
//! status and body from that answer.

use std::collections::HashMap;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

use super::reads::ReadConfig;
use crate::onefile_open_paths::{isolate_group, kill_group};

#[cfg(any(unix, windows))]
#[path = "daemon_edge_library_readiness.rs"]
pub(in crate::daemon_edge) mod readiness;

#[path = "daemon_edge_library_evidence.rs"]
mod evidence;
pub(super) use evidence::Dispatch as EvidenceDispatch;
#[path = "daemon_edge_library_legacy.rs"]
pub(crate) mod legacy;

#[path = "daemon_edge_library_host.rs"]
mod host;
#[cfg(all(test, unix))]
use host::MAX_HOST_PHASES;
#[cfg(all(test, unix))]
pub(in crate::daemon_edge) use host::{host_args, read_host_start};
pub(in crate::daemon_edge) use host::{
    restart_publishers, restart_requested_since, run_host, wait_or_restart,
};

#[path = "daemon_edge_library_transport.rs"]
mod transport;
#[cfg(all(test, unix))]
use transport::request_line;
use transport::{call_body, spawn_library};

const EVIDENCE_CALLS: [&str; 3] = [
    "hook.review",
    "hook.codex_live_decision",
    "hook.codex_live_prepared",
];
macro_rules! edge_version {
    () => {
        "fields-v1"
    };
}
const EDGE_HEADER: &str = concat!("\"accept_edge_facts\":\"", edge_version!(), "\",");

/// Project the daemon's framing contract for library hosts, including hosts
/// started by a previous daemon. They must not spawn a helper per reply.
pub(crate) fn evidence_protocol() -> Value {
    serde_json::json!({
        "calls": EVIDENCE_CALLS,
        "facts": edge_version!(),
        "dispatch": evidence::DISPATCH,
        "frame_limit": 2 * crate::hook_evidence_writer_op::MAX_REQUEST_BYTES + 4096,
        "pending": evidence::MAX_PENDING,
        "refusal": evidence::REFUSAL,
    })
}

/// How long one call may take: an approval may wait on the approval gate.
pub(in crate::daemon_edge) const CALL_TIMEOUT: Duration = Duration::from_secs(120);
/// Call bytes that may wait for the resident to read them. A resident that
/// stops reading fills this, and the next call replaces it rather than
/// letting abandoned calls pile up in memory.
const MAX_QUEUED_BYTES: usize = 64 * 1024 * 1024;

/// Why a library call gave no value.
#[derive(Debug, PartialEq)]
pub(in crate::daemon_edge) enum CallError {
    /// No CLI to run, or the call never reached it. Nothing has happened,
    /// so the request can be relayed.
    Unavailable,
    /// The call reached the library but no answer came back in time as one
    /// JSON object. It may have run, so the request must not be replayed.
    NoAnswer,
    /// The call raised: `{"kind", "type", "message", ...}`.
    Raised(Map<String, Value>),
}

impl CallError {
    /// An older library has no route for this call.
    pub(in crate::daemon_edge) fn is_unknown_call(&self) -> bool {
        matches!(self, Self::Raised(error)
            if error.get("type").and_then(Value::as_str) == Some("LibraryCallError")
                && error.get("message").and_then(Value::as_str) == Some("unknown_call"))
    }
}

#[cfg(test)]
impl CallError {
    /// The kind the library named for a raised error.
    pub(in crate::daemon_edge) fn kind(&self) -> Option<&str> {
        match self {
            Self::Unavailable | Self::NoAnswer => None,
            Self::Raised(error) => error.get("kind").and_then(Value::as_str),
        }
    }
}

/// Runs `call` with `args` and returns its value.
pub(in crate::daemon_edge) fn call(
    config: &ReadConfig,
    name: &str,
    args: Value,
) -> Result<Value, CallError> {
    call_resident(config, name, args)
}

/// The value or error one answer carries.
pub(in crate::daemon_edge) fn decode(answer: &[u8]) -> Result<Value, CallError> {
    let Ok(Value::Object(mut answer)) = serde_json::from_slice::<Value>(answer) else {
        return Err(CallError::NoAnswer);
    };
    if let Some(value) = answer.remove("ok") {
        return Ok(value);
    }
    match answer.remove("error") {
        Some(Value::Object(error)) => Err(CallError::Raised(error)),
        _ => Err(CallError::NoAnswer),
    }
}

/// The CLI arguments for the resident library process.
pub(in crate::daemon_edge) fn serve_args(guard_home: &str) -> [String; 4] {
    [
        "desktop".to_owned(),
        "library-serve".to_owned(),
        "--guard-home".to_owned(),
        guard_home.to_owned(),
    ]
}

/// One `desktop library-serve` child. Each call goes in as one line carrying
/// an `id`, and its answer comes back as one line with the same `id`, in
/// whatever order the calls finish, so a slow call (a browser sign-in
/// starting) never holds up the others. Call lines go to the process through
/// one writer thread, so a caller hands its line over and waits only on its
/// own deadline, never on the pipe: a burst of calls cannot hold every
/// connection thread in a write while the process catches up.
struct Resident {
    child: Mutex<Option<Child>>,
    input: mpsc::Sender<Queued>,
    queued_bytes: Arc<AtomicUsize>,
    pending: Arc<Mutex<Pending>>,
    next_id: AtomicU64,
    #[cfg(any(unix, windows))]
    workspace_publication: Mutex<Option<readiness::PublicationProof>>,
}

/// One call waiting for the writer. Its deadline travels with it: the writer
/// drops a call whose caller has already given up, and tells the process how
/// long is left when it writes the line, not when the call was queued.
struct Queued {
    id: u64,
    deadline: Instant,
    call: Vec<u8>,
}

/// The callers waiting on a resident's answers, by call id. `None` once its
/// output has ended, so a late caller is told at once.
type Pending = Option<HashMap<u64, mpsc::Sender<Vec<u8>>>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EnqueueError {
    /// Temporary backpressure: the resident is alive, but its input queue is full.
    QueueFull,
    /// The resident's input or output stream has closed.
    Closed,
}

impl Resident {
    fn enqueue(
        &self,
        id: u64,
        call: Vec<u8>,
        deadline: Instant,
    ) -> Result<mpsc::Receiver<Vec<u8>>, EnqueueError> {
        let (sender, receiver) = mpsc::channel();
        let Some(pending) = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
            .map(|pending| {
                pending.insert(id, sender);
            })
        else {
            return Err(EnqueueError::Closed);
        };
        let _ = pending;
        match self.send(Queued { id, deadline, call }) {
            Ok(()) => Ok(receiver),
            Err(error) => {
                if let Some(pending) = self
                    .pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_mut()
                {
                    pending.remove(&id);
                }
                Err(error)
            }
        }
    }

    fn send(&self, call: Queued) -> Result<(), EnqueueError> {
        let size = call.call.len();
        let room = self
            .queued_bytes
            .fetch_add(size, Ordering::SeqCst)
            .saturating_add(size)
            <= MAX_QUEUED_BYTES;
        if !room {
            self.queued_bytes.fetch_sub(size, Ordering::SeqCst);
            return Err(EnqueueError::QueueFull);
        }
        if self.input.send(call).is_ok() {
            return Ok(());
        }
        self.queued_bytes.fetch_sub(size, Ordering::SeqCst);
        Err(EnqueueError::Closed)
    }

    fn stop(&self) {
        let child = self
            .child
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(child) = child {
            stop(child);
        }
    }
}

/// The resident process for each Guard home this daemon has served.
fn residents() -> &'static Mutex<HashMap<String, Arc<Resident>>> {
    static RESIDENTS: OnceLock<Mutex<HashMap<String, Arc<Resident>>>> = OnceLock::new();
    RESIDENTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn retire_resident(guard_home: &str, resident: &Arc<Resident>, reason: &str) {
    let mut residents = residents()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    resident
        .pending
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    // Stop the old process before a new caller can start a replacement.
    resident.stop();
    let removed = residents
        .get(guard_home)
        .is_some_and(|current| Arc::ptr_eq(current, resident))
        && residents.remove(guard_home).is_some();
    drop(residents);
    if removed && reason != "stop_resident" {
        crate::daemon_edge::lifecycle::record(
            std::path::Path::new(guard_home),
            "resident_replaced",
            Some(reason),
            None,
            None,
        );
    }
}

/// Stops the resident serving `guard_home`; the next call starts another.
fn retire_current(guard_home: &str) {
    let current = residents()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(guard_home)
        .cloned();
    if let Some(resident) = current {
        retire_resident(guard_home, &resident, "stop_resident");
    }
}

/// Starts the resident's evidence writer behind the library's own start.
pub(super) fn start_evidence_writer(config: &ReadConfig) {
    evidence::start_writer(
        &config.guard_home().to_string_lossy(),
        config.store_source(),
    );
}

pub(super) fn has_pending_evidence(config: &ReadConfig) -> bool {
    config
        .evidence_dispatch
        .get()
        .is_some_and(EvidenceDispatch::has_pending)
}

/// Holds a tool's result until evidence queued before it reached the writer,
/// so the resident cannot record the result ahead of the tool's start.
pub(super) fn wait_for_evidence(config: &ReadConfig, event: &str, remaining: f64) {
    if let Some(dispatch) = config.evidence_dispatch.get() {
        dispatch.hold_result(event, remaining);
    }
}

/// Runs `call` with `args` in the resident library process, whose state
/// outlives one request: an extension-control preview's proof waits there for
/// its apply, and a Guard Cloud sign-in another request started is joined
/// rather than started twice. Calls run side by side. A process that does
/// not answer one in time is stopped and the next call starts another.
pub(in crate::daemon_edge) fn call_resident(
    config: &ReadConfig,
    name: &str,
    args: Value,
) -> Result<Value, CallError> {
    call_resident_within(config, name, args, CALL_TIMEOUT)
}

/// `call_resident` for a caller with its own deadline. A call that outlasts
/// a wait shorter than the usual one is given up on without stopping the
/// resident: the hook it served is answered fail-safe, and the process and
/// its caches stay for the next hook.
pub(in crate::daemon_edge) fn call_resident_within(
    config: &ReadConfig,
    name: &str,
    args: Value,
    wait: Duration,
) -> Result<Value, CallError> {
    // One budget covers both attempts, including the time either spends
    // finding or starting a process before it sends the call.
    let deadline = Instant::now() + wait;
    match call_resident_once(config, name, args.clone(), wait, deadline) {
        // The process was already gone, so the call never reached it. Under
        // host load a child that died (or was stopped by an earlier call that
        // gave up on it) is the usual reason the next hook found no resident;
        // the replacement starts here instead of failing this hook and
        // leaving the start to the one after it. A call that was delivered and
        // then lost its answer is not repeated: it may have run.
        Err(CallError::Unavailable) => {
            if Instant::now() >= deadline {
                return Err(CallError::Unavailable);
            }
            call_resident_once(config, name, args, wait, deadline)
        }
        other => other,
    }
}

fn call_resident_once(
    config: &ReadConfig,
    name: &str,
    args: Value,
    wait: Duration,
    deadline: Instant,
) -> Result<Value, CallError> {
    let (_, guard_home, _) = config.cli().ok_or(CallError::Unavailable)?;
    let guard_home = guard_home.to_owned();
    let resident = {
        let mut residents = residents()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match residents.get(&guard_home) {
            Some(resident) => Arc::clone(resident),
            None => {
                let resident = start_resident(config).ok_or(CallError::Unavailable)?;
                residents.insert(guard_home.clone(), Arc::clone(&resident));
                resident
            }
        }
    };
    let id = resident.next_id.fetch_add(1, Ordering::Relaxed);
    let call = call_body(name, &args).ok_or(CallError::Unavailable)?;
    let deadline = deadline.min(Instant::now() + CALL_TIMEOUT);
    let receiver = match resident.enqueue(id, call, deadline) {
        Ok(receiver) => receiver,
        // Shed load cleanly with NoAnswer (HTTP 503, non-retryable) on
        // short-budget calls without killing a healthy resident. A full-budget
        // caller that still hits a full queue retires a potentially stalled child.
        Err(EnqueueError::QueueFull) => {
            if wait < CALL_TIMEOUT {
                return Err(CallError::NoAnswer);
            }
            retire_resident(&guard_home, &resident, "queue_full");
            return Err(CallError::NoAnswer);
        }
        Err(EnqueueError::Closed) => {
            retire_resident(&guard_home, &resident, "closed_input");
            return Err(CallError::Unavailable);
        }
    };
    let received = receiver.recv_timeout(
        deadline
            .saturating_duration_since(Instant::now())
            .min(CALL_TIMEOUT),
    );
    let answer = received.as_ref().ok().map(|reply| decode(reply));
    #[cfg(any(unix, windows))]
    if matches!(name, "hook.ready" | "hook.prepare")
        && args.get("readiness_proof_version").and_then(Value::as_u64)
            == Some(readiness::PROOF_VERSION)
    {
        if let Some(workspace) = args.get("workspace").and_then(Value::as_str) {
            readiness::record(
                &resident,
                workspace,
                answer.as_ref().and_then(|result| result.as_ref().ok()),
            );
        }
    }
    match (received, answer) {
        (Ok(_), Some(result)) => result,
        (Err(mpsc::RecvTimeoutError::Disconnected), _) => {
            retire_resident(&guard_home, &resident, "stdout_closed");
            Err(CallError::NoAnswer)
        }
        (_, _) => {
            if let Some(pending) = resident
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_mut()
            {
                pending.remove(&id);
            }
            if wait < CALL_TIMEOUT {
                return Err(CallError::NoAnswer);
            }
            retire_resident(&guard_home, &resident, "call_timeout");
            Err(CallError::NoAnswer)
        }
    }
}

fn start_resident(config: &ReadConfig) -> Option<Arc<Resident>> {
    start_resident_with_evidence_timeout(config, evidence::DISPATCH_TIMEOUT)
}

fn start_resident_with_evidence_timeout(
    config: &ReadConfig,
    evidence_timeout: Duration,
) -> Option<Arc<Resident>> {
    let (argv, guard_home, cwd) = config.cli()?;
    let (program, prefix) = argv.split_first()?;
    let mut command = Command::new(program);
    command.args(prefix).args(serve_args(guard_home));
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    isolate_group(&mut command);
    let evidence = config
        .evidence_dispatch
        .get_or_init(|| EvidenceDispatch::start(guard_home, config.store_source()))
        .clone();
    spawn_library(command, evidence, evidence_timeout, 1, |_, _| true, || {})
}

fn stop(mut child: Child) {
    kill_group(&child);
    let _ = child.kill();
    thread::spawn(move || {
        let _ = child.wait();
    });
}

#[cfg(all(test, unix))]
#[path = "daemon_edge_library_tests.rs"]
mod tests;
