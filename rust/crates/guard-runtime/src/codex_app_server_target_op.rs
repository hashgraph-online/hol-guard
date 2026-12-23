//! `codex-app-server-target --stdin`: whether a recorded Codex target can be
//! continued in place, the retired Python `codex_app_server_target_reachable`.
//!
//! The request carries the stored operation metadata and the caller's own
//! home, temporary and working directories, which bound where a control
//! socket may live and how a relative one is read. The answer is
//! `{"reachable": bool}`; the check itself is
//! `codex_thread_continue_op::target_reachable`.

use std::io::Read;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::codex_thread_continue_op::{target_reachable, ContinueRequest};

const MAX_REQUEST_BYTES: u64 = 1024 * 1024;

pub(crate) fn is_command(command: &str) -> bool {
    command == "codex-app-server-target"
}

#[derive(Deserialize)]
struct Request {
    metadata: Map<String, Value>,
    #[serde(default)]
    home_dir: Option<String>,
    #[serde(default)]
    temp_dir: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
}

impl Request {
    fn reachable(&self, deadline: Option<Instant>) -> bool {
        let probe = ContinueRequest {
            approval_request_id: "",
            action: "",
            home_dir: self.home_dir.as_deref(),
            temp_dir: self.temp_dir.as_deref(),
            cwd: self.cwd.as_deref(),
            timeout_ms: 0,
        };
        target_reachable(&probe, &self.metadata, deadline)
    }
}

/// The legacy session map carries the thread aliases. Only use the thread
/// already selected for the opaque offer, never another ID from the probe.
pub(crate) fn offer_reachable(session: &str, target: &str) -> Option<bool> {
    #[derive(Deserialize)]
    struct Session {
        probe: Request,
    }

    if session.len() as u64 > MAX_REQUEST_BYTES {
        return Some(false);
    }
    let Ok(Session { mut probe }) = serde_json::from_str(session) else {
        return Some(false);
    };
    if probe.home_dir.is_none() || probe.temp_dir.is_none() || probe.cwd.is_none() {
        return Some(false);
    }
    probe
        .metadata
        .insert("codex_thread_id".into(), json!(target));
    bounded_probe(8, Duration::from_millis(500), move |deadline| {
        probe.reachable(Some(deadline))
    })
}

// Name service and filesystem lookups can block before the socket timeout
// starts. A timed-out lookup keeps its slot until it actually finishes.
// None asks the caller for isolated proof when no worker could start.
fn bounded_probe(
    limit: usize,
    budget: Duration,
    check: impl FnOnce(Instant) -> bool + Send + 'static,
) -> Option<bool> {
    static ACTIVE: AtomicUsize = AtomicUsize::new(0);
    struct Slot;
    impl Drop for Slot {
        fn drop(&mut self) {
            ACTIVE.fetch_sub(1, Ordering::Relaxed);
        }
    }

    let deadline = Instant::now() + budget;
    if ACTIVE
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
            (count < limit).then_some(count + 1)
        })
        .is_err()
    {
        return None;
    }
    let slot = Slot;
    let (tx, rx) = mpsc::sync_channel(1);
    let worker = std::thread::Builder::new()
        .name("continuation-probe".into())
        .spawn(move || {
            let _slot = slot;
            if Instant::now() < deadline {
                let _ = tx.send(check(deadline));
            }
        });
    worker.ok()?;
    Some(
        rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) == Ok(true)
            && Instant::now() < deadline,
    )
}

pub(crate) fn run_command(reader: impl Read) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "codex_app_server_target_request_unreadable".to_owned())?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err("codex_app_server_target_request_too_large".to_owned());
    }
    let request: Request = serde_json::from_slice(&bytes)
        .map_err(|_| "codex_app_server_target_request_invalid".to_owned())?;
    serde_json::to_vec(&json!({"reachable": request.reachable(None)}))
        .map_err(|_| "codex_app_server_target_response_encode_failed".to_owned())
}

#[cfg(all(test, unix))]
#[path = "codex_app_server_target_op_tests.rs"]
mod tests;
