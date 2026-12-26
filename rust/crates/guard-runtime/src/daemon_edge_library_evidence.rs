//! Ordered evidence from settled hooks, independent of their response waiters.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Weak};
use std::thread;
use std::time::{Duration, Instant};

use super::{retire_resident, Resident, MAX_QUEUED_BYTES};

#[path = "daemon_edge_library_evidence_pending.rs"]
mod pending;
#[path = "daemon_edge_library_evidence_writer.rs"]
mod writer;

const MAX_PENDING: usize = 1024;
// A split submission can make multiple five-second writer calls.
pub(super) const DISPATCH_TIMEOUT: Duration = Duration::from_secs(30);
// Receipt and activity may each fit the writer limit while their combined
// envelope needs the existing split-before-send path.
const MAX_CALL_BYTES: usize = 2 * crate::hook_evidence_writer_op::MAX_REQUEST_BYTES;
const FRAME_PREFIX: &[u8] = b"{\"hook_evidence\":";
const CALL_PREFIX: &[u8] = b"\"call\":\"hook.dispatch_evidence\",\"args\":";

#[derive(Clone)]
pub(in crate::daemon_edge) struct Dispatch {
    queue: mpsc::SyncSender<Work>,
    bytes: Arc<AtomicUsize>,
}

enum Work {
    /// Start the resident's writer ahead of the first submission.
    StartWriter,
    Submit(Submission),
}

struct Submission {
    body: Vec<u8>,
    // Only the originating library can handle compatibility delivery.
    origin: Weak<Resident>,
    fallback_timeout: Duration,
}

impl Dispatch {
    pub(in crate::daemon_edge) fn start(guard_home: &str, source: &str) -> Self {
        let (queue, calls) = mpsc::sync_channel::<Work>(MAX_PENDING);
        let bytes = Arc::new(AtomicUsize::new(0));
        let draining_bytes = Arc::clone(&bytes);
        let guard_home = guard_home.to_owned();
        let mut writer = writer::Writer::new(&guard_home, source);
        thread::spawn(move || {
            for work in calls {
                let Work::Submit(submission) = work else {
                    writer.start();
                    continue;
                };
                let size = submission.body.len();
                let timeout = submission.fallback_timeout;
                dispatch_call(&mut writer, submission.body, timeout, |call| {
                    if let Some(resident) = submission.origin.upgrade() {
                        let _ = library_call(&resident, &guard_home, call, timeout);
                    }
                });
                draining_bytes.fetch_sub(size, Ordering::SeqCst);
            }
        });
        Self { queue, bytes }
    }

    /// A queue that never empties, for tests of a shutdown.
    #[cfg(test)]
    pub(in crate::daemon_edge) fn stuck() -> Self {
        Self {
            queue: mpsc::sync_channel(1).0,
            bytes: Arc::new(AtomicUsize::new(1)),
        }
    }

    /// Queued like a submission, so it can never overtake or repeat one. It
    /// holds no evidence, so neither a hook nor a shutdown waits for it.
    pub(super) fn start_writer(&self) {
        let _ = self.queue.try_send(Work::StartWriter);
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
            if self.queue.try_send(Work::Submit(submission)).is_ok() {
                return Ok(());
            }
        }
        self.bytes.fetch_sub(size, Ordering::SeqCst);
        Err(())
    }
}

/// No caller-visible authorization can be released if its evidence failed
/// admission. The fixed error carries neither request text nor evidence data.
pub(super) fn refusal_line(id: u64) -> Vec<u8> {
    format!(
        "{{\"id\":{id},\"error\":{{\"kind\":\"library_worker\",\"type\":\"LibraryWorkerError\",\"message\":\"evidence_not_admitted\"}}}}\n"
    ).into_bytes()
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
    let answer = resident.enqueue(id, call, deadline)?;
    match answer.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(reply) => super::decode(&reply).ok(),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            // A submission may have reached the writer. Retire it before draining.
            retire_resident(guard_home, resident);
            None
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => None,
    }
}

#[cfg(test)]
#[path = "daemon_edge_library_evidence_tests.rs"]
mod tests;
