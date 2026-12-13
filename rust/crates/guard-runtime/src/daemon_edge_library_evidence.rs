//! Ordered evidence from settled hooks, independent of their response waiters.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use super::{retire_resident, Resident, MAX_QUEUED_BYTES};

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

pub(super) struct Dispatch {
    queue: mpsc::SyncSender<Vec<u8>>,
    bytes: Arc<AtomicUsize>,
}

impl Dispatch {
    pub(super) fn start(
        resident: &Arc<Resident>,
        bytes: Arc<AtomicUsize>,
        guard_home: &str,
        source: &str,
        timeout: Duration,
    ) -> Self {
        let (queue, calls) = mpsc::sync_channel::<Vec<u8>>(MAX_PENDING);
        let owner = Arc::downgrade(resident);
        let draining_bytes = Arc::clone(&bytes);
        let guard_home = guard_home.to_owned();
        let mut writer = writer::Writer::new(&guard_home, source);
        thread::spawn(move || {
            for call in calls {
                let size = call.len();
                if let Some(resident) = owner.upgrade() {
                    let active = resident
                        .pending
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .is_some();
                    if active {
                        match writer.submit(&call) {
                            writer::Outcome::Forward => {
                                let _ = library_call(&resident, &guard_home, call, timeout);
                            }
                            writer::Outcome::Complete => {}
                            writer::Outcome::Recover(fatal) => {
                                if let Some(call) = recovery_call(&fatal) {
                                    let answer =
                                        library_call(&resident, &guard_home, call, timeout);
                                    if answer.as_ref().and_then(serde_json::Value::as_str)
                                        == Some(fatal.id.as_str())
                                    {
                                        writer.acknowledge(fatal.id);
                                    }
                                }
                            }
                        }
                    }
                }
                draining_bytes.fetch_sub(size, Ordering::SeqCst);
            }
        });
        Self { queue, bytes }
    }

    /// A settled decision still owes evidence after its HTTP caller gives up.
    pub(super) fn take_frame(&self, line: &[u8]) -> bool {
        let Some(effect) = line.strip_prefix(FRAME_PREFIX) else {
            return false;
        };
        if let Some(effect) = effect.strip_suffix(b"}\n") {
            self.queue_call(effect);
        }
        true
    }

    fn queue_call(&self, effect: &[u8]) {
        let size = CALL_PREFIX.len() + effect.len() + 2;
        // Reserve space before copying a frame. A full queue never stalls
        // the answer reader or falls back inline and overtakes other work.
        if size > MAX_CALL_BYTES {
            return;
        }
        let room = self
            .bytes
            .fetch_add(size, Ordering::SeqCst)
            .saturating_add(size)
            <= MAX_QUEUED_BYTES;
        if room {
            let mut call = Vec::with_capacity(size);
            call.extend_from_slice(CALL_PREFIX);
            call.extend_from_slice(effect);
            call.extend_from_slice(b"}\n");
            if self.queue.try_send(call).is_ok() {
                return;
            }
        }
        self.bytes.fetch_sub(size, Ordering::SeqCst);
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

fn recovery_call(fatal: &writer::Fatal) -> Option<Vec<u8>> {
    super::call_body(
        "hook.recover_evidence_store",
        &serde_json::to_value(fatal).ok()?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwards_a_pair_that_needs_the_writers_split_submission() {
        let (queue, calls) = mpsc::sync_channel(1);
        let dispatch = Dispatch {
            queue,
            bytes: Arc::new(AtomicUsize::new(0)),
        };
        let part = "x".repeat(3 * 1024 * 1024);
        let frame = format!(
            "{{\"hook_evidence\":{{\"method\":\"submit_post_tool_edge_evidence\",\"fields\":{{\"receipt\":{{\"data\":\"{part}\"}},\"payload\":{{\"data\":\"{part}\"}}}}}}}}\n"
        );
        assert!(dispatch.take_frame(frame.as_bytes()));
        let call = calls.try_recv().unwrap();
        assert!(call.starts_with(CALL_PREFIX));
        assert!(call.len() > crate::hook_evidence_writer_op::MAX_REQUEST_BYTES);
    }
}
