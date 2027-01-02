//! Ordered evidence from settled hooks, independent of their response waiters.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant};

use super::{retire_resident, Resident, MAX_QUEUED_BYTES};

#[path = "daemon_edge_library_evidence_pending.rs"]
mod pending;
#[path = "daemon_edge_library_evidence_writer.rs"]
mod writer;

pub(super) const MAX_PENDING: usize = 1024;
pub(super) const REFUSAL: &str = "evidence_not_admitted";
// A split submission can make multiple five-second writer calls.
pub(super) const DISPATCH_TIMEOUT: Duration = Duration::from_secs(30);
// Receipt and activity may each fit the writer limit while their combined
// envelope needs the existing split-before-send path.
const MAX_CALL_BYTES: usize = 2 * crate::hook_evidence_writer_op::MAX_REQUEST_BYTES;
const FRAME_PREFIX: &[u8] = b"{\"hook_evidence\":";
macro_rules! dispatch_name {
    () => {
        "hook.dispatch_evidence"
    };
}
pub(super) const DISPATCH: &str = dispatch_name!();
const CALL_PREFIX: &[u8] = concat!("\"call\":\"", dispatch_name!(), "\",\"args\":").as_bytes();

#[derive(Clone)]
pub(in crate::daemon_edge) struct Dispatch {
    queue: mpsc::SyncSender<Submission>,
    bytes: Arc<AtomicUsize>,
    progress: Arc<Progress>,
}

/// How many submissions were admitted, and how many of those have finished.
#[derive(Default)]
struct Progress {
    counts: Mutex<(u64, u64)>,
    finished: Condvar,
}

impl Progress {
    /// Publishes and counts one submission in a single step, so no wait can
    /// see it finished but not admitted.
    fn admit(&self, publish: impl FnOnce() -> bool) -> bool {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let published = publish();
        counts.0 += u64::from(published);
        published
    }

    fn finish(&self) {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner).1 += 1;
        self.finished.notify_all();
    }

    /// Waits for the submissions admitted before this call, not later ones.
    fn wait(&self, limit: Duration) -> bool {
        let counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let admitted = counts.0;
        let (counts, _) = self
            .finished
            .wait_timeout_while(counts, limit, |counts| counts.1 < admitted)
            .unwrap_or_else(PoisonError::into_inner);
        counts.1 >= admitted
    }
}

struct Submission {
    body: Vec<u8>,
    // Only the originating library can handle compatibility delivery.
    origin: Weak<Resident>,
    fallback_timeout: Duration,
}

impl Dispatch {
    pub(in crate::daemon_edge) fn start(guard_home: &str, source: &str) -> Self {
        let (queue, calls) = mpsc::sync_channel::<Submission>(MAX_PENDING);
        let bytes = Arc::new(AtomicUsize::new(0));
        let draining_bytes = Arc::clone(&bytes);
        let progress = Arc::new(Progress::default());
        let draining = Arc::clone(&progress);
        let guard_home = guard_home.to_owned();
        let mut writer = writer::Writer::new(&guard_home, source);
        thread::spawn(move || {
            for submission in calls {
                let size = submission.body.len();
                let timeout = submission.fallback_timeout;
                dispatch_call(&mut writer, submission.body, timeout, |call| {
                    if let Some(resident) = submission.origin.upgrade() {
                        let _ = library_call(&resident, &guard_home, call, timeout);
                    }
                });
                draining_bytes.fetch_sub(size, Ordering::SeqCst);
                draining.finish();
            }
        });
        Self {
            queue,
            bytes,
            progress,
        }
    }

    /// A queue that never empties, for tests of a shutdown.
    #[cfg(test)]
    pub(in crate::daemon_edge) fn stuck() -> Self {
        Self {
            queue: mpsc::sync_channel(1).0,
            bytes: Arc::new(AtomicUsize::new(1)),
            progress: Arc::default(),
        }
    }

    /// Holds a tool's result behind evidence already admitted here. False
    /// when the wait ran out with that evidence still on its way.
    pub(super) fn hold_result(&self, event: &str, remaining: f64) -> bool {
        evidence_wait(event, remaining).is_none_or(|limit| self.progress.wait(limit))
    }

    pub(in crate::daemon_edge) fn has_pending(&self) -> bool {
        self.bytes.load(Ordering::SeqCst) > 0
    }

    /// A settled decision still owes evidence after its HTTP caller gives up.
    /// A rejected frame cannot authorize forwarding the paired hook reply.
    pub(super) fn take_frame(
        &self,
        line: &[u8],
        origin: &Weak<Resident>,
        fallback_timeout: Duration,
    ) -> Result<bool, ()> {
        let Some(effect) = line.strip_prefix(FRAME_PREFIX) else {
            return Ok(false);
        };
        let effect = effect.strip_suffix(b"}\n").ok_or(())?;
        if let Some((method, fields)) = pending::submission(effect)? {
            self.queue_call(method, fields, origin, fallback_timeout)?;
        }
        Ok(true)
    }

    fn queue_call(
        &self,
        method: &[u8],
        effect: &[u8],
        origin: &Weak<Resident>,
        fallback_timeout: Duration,
    ) -> Result<(), ()> {
        let size = CALL_PREFIX.len() + method.len() + effect.len() + 2;
        // Reserve space before copying a frame. A full queue never stalls
        // the answer reader or falls back inline and overtakes other work.
        // Refuse the paired decision rather than silently losing its evidence.
        if size > MAX_CALL_BYTES {
            return Err(());
        }
        let room = self
            .bytes
            .fetch_add(size, Ordering::SeqCst)
            .saturating_add(size)
            <= MAX_QUEUED_BYTES;
        if room {
            let mut call = Vec::with_capacity(size);
            call.extend_from_slice(CALL_PREFIX);
            call.extend_from_slice(method);
            call.extend_from_slice(effect);
            call.extend_from_slice(b"}\n");
            let submission = Submission {
                body: call,
                origin: origin.clone(),
                fallback_timeout,
            };
            if self
                .progress
                .admit(|| self.queue.try_send(submission).is_ok())
            {
                return Ok(());
            }
        }
        self.bytes.fetch_sub(size, Ordering::SeqCst);
        Err(())
    }
}

/// How long a tool's result waits for evidence queued before it. Past this
/// the result is reviewed anyway: an unpaired record beats a late answer.
const EVIDENCE_WAIT: Duration = Duration::from_secs(1);

/// Only a tool's result follows a record it must not overtake. It keeps at
/// least half of its deadline for the review itself.
fn evidence_wait(event: &str, remaining: f64) -> Option<Duration> {
    let half = Duration::try_from_secs_f64(remaining / 2.0).unwrap_or_default();
    event
        .starts_with("PostToolUse")
        .then(|| EVIDENCE_WAIT.min(half))
}

/// Starts the resident's writer apart from the queue, so a slow start holds
/// back no evidence.
pub(super) fn start_writer(guard_home: &str, source: &str) {
    writer::Writer::new(guard_home, source).start();
}

/// No caller-visible authorization can be released if its evidence failed
/// admission. The fixed error carries neither request text nor evidence data.
pub(super) fn refusal_line(id: u64) -> Vec<u8> {
    format!(
        "{{\"id\":{id},\"error\":{{\"kind\":\"library_worker\",\"type\":\"LibraryWorkerError\",\"message\":\"{REFUSAL}\"}}}}\n"
    ).into_bytes()
}

fn effect(call: &[u8]) -> Option<serde_json::Value> {
    let body = call.strip_prefix(CALL_PREFIX)?.strip_suffix(b"}\n")?;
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
    let receipt = super::call_body(
        DISPATCH,
        &serde_json::json!({
            "method": "submit_post_tool_edge_evidence",
            "fields": {"harness": harness, "receipt": fields.get("receipt")?, "payload": null},
        }),
    )?;
    fields.insert("receipt".to_owned(), serde_json::Value::Null);
    let activity = super::call_body(DISPATCH, &effect)?;
    Some([receipt, activity])
}

// Both parts stay in the original queue slot. Never put a split item back
// on the queue where it could be overtaken by the next hook.
fn dispatch_call(
    writer: &mut writer::Writer,
    call: Vec<u8>,
    timeout: Duration,
    forward: impl FnOnce(Vec<u8>),
) {
    let mut current = call;
    let mut outcome = writer.submit(&current);
    if let writer::Outcome::Split([receipt, activity]) = outcome {
        match writer.submit(&receipt) {
            // Neither part crossed the transport. Transfer the pair together
            // so a library restart cannot strand the second half.
            writer::Outcome::Forward => {
                forward(current);
                return;
            }
            writer::Outcome::Accepted => {}
            writer::Outcome::Recover(fatal) => {
                writer.recover(fatal, timeout);
                return;
            }
            writer::Outcome::Complete => return,
            writer::Outcome::Split(_) => unreachable!("receipt has no activity"),
        }
        // The bound receipt reply confirmed acceptance. Never forward the pair
        // again; only its remaining activity can still need delivery.
        current = activity;
        outcome = writer.submit(&current);
    }
    match outcome {
        writer::Outcome::Forward => {
            forward(current);
        }
        writer::Outcome::Accepted | writer::Outcome::Complete => {}
        writer::Outcome::Recover(fatal) => writer.recover(fatal, timeout),
        writer::Outcome::Split(_) => unreachable!("activity has no receipt"),
    }
}

fn library_call(
    resident: &Arc<Resident>,
    guard_home: &str,
    call: Vec<u8>,
    timeout: Duration,
) -> Option<serde_json::Value> {
    let id = resident.next_id.fetch_add(1, Ordering::Relaxed);
    let deadline = Instant::now() + timeout;
    let answer = resident.enqueue(id, call, deadline).ok()?;
    match answer.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(reply) => super::decode(&reply).ok(),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            // A submission may have reached the writer. Retire it before draining.
            retire_resident(guard_home, resident, "evidence_dispatch_timeout");
            None
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => None,
    }
}

#[cfg(test)]
#[path = "daemon_edge_library_evidence_tests.rs"]
mod tests;
