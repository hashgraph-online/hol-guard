//! Ordered evidence from settled hooks, independent of their response waiters.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;

use super::{Resident, MAX_QUEUED_BYTES};

const MAX_PENDING: usize = 1024;
// The library leaves space for framing around the writer's envelope.
const MAX_CALL_BYTES: usize = crate::hook_evidence_writer_op::MAX_REQUEST_BYTES;
const FRAME_PREFIX: &[u8] = b"{\"hook_evidence\":";
const CALL_PREFIX: &[u8] = b"\"call\":\"hook.dispatch_evidence\",\"args\":";

pub(super) struct Dispatch {
    queue: mpsc::SyncSender<Vec<u8>>,
    bytes: Arc<AtomicUsize>,
}

impl Dispatch {
    pub(super) fn start(resident: &Arc<Resident>, bytes: Arc<AtomicUsize>) -> Self {
        let (queue, calls) = mpsc::sync_channel::<Vec<u8>>(MAX_PENDING);
        let owner = Arc::downgrade(resident);
        let draining_bytes = Arc::clone(&bytes);
        thread::spawn(move || {
            for call in calls {
                let size = call.len();
                if let Some(resident) = owner.upgrade() {
                    let id = resident.next_id.fetch_add(1, Ordering::Relaxed);
                    if let Some(answer) = resident.enqueue(id, call, None) {
                        // Never overtake or retry a submission which may still be running.
                        let _ = answer.recv();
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
