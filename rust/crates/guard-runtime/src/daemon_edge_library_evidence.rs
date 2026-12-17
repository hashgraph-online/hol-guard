//! Ordered evidence from settled hooks, independent of their response waiters.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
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
                        dispatch_call(&resident, &guard_home, &mut writer, call, timeout);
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
            // A settled edge must never displace pending evidence in the
            // bounded queue. Bound the input before decoding and the
            // normalized submission again before reserving queue bytes.
            // Raw ownership flags share the host frame allowance. Only the
            // normalized bytes count against the original call limit.
            if line.len() <= MAX_CALL_BYTES + 4096 {
                if let Some(submission) = pending::submission(effect) {
                    self.queue_call(&submission);
                }
            }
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

// Both parts stay in the original queue slot. Never put a split item back
// on the queue where it could be overtaken by the next hook.
fn dispatch_call(
    resident: &Arc<Resident>,
    guard_home: &str,
    writer: &mut writer::Writer,
    call: Vec<u8>,
    timeout: Duration,
) {
    let mut current = call;
    let mut outcome = writer.submit(&current);
    if let writer::Outcome::Split([receipt, activity]) = outcome {
        match writer.submit(&receipt) {
            // Neither part crossed the transport. Transfer the pair together
            // so a library restart cannot strand the second half.
            writer::Outcome::Forward => {
                let _ = library_call(resident, guard_home, current, timeout);
                return;
            }
            writer::Outcome::Recover(fatal) => {
                recover(resident, guard_home, writer, fatal, timeout)
            }
            writer::Outcome::Complete => {}
            writer::Outcome::Split(_) => unreachable!("receipt has no activity"),
        }
        // The receipt may have arrived. Never forward the original pair now.
        // Native delivery is independent of the library's lifetime.
        current = activity;
        outcome = writer.submit(&current);
    }
    match outcome {
        writer::Outcome::Forward => {
            let _ = library_call(resident, guard_home, current, timeout);
        }
        writer::Outcome::Complete => {}
        writer::Outcome::Recover(fatal) => recover(resident, guard_home, writer, fatal, timeout),
        writer::Outcome::Split(_) => unreachable!("activity has no receipt"),
    }
}

fn recover(
    resident: &Arc<Resident>,
    guard_home: &str,
    writer: &mut writer::Writer,
    fatal: writer::Fatal,
    timeout: Duration,
) {
    if let Some(call) = recovery_call(&fatal) {
        let answer = library_call(resident, guard_home, call, timeout);
        if answer.as_ref().and_then(serde_json::Value::as_str) == Some(fatal.id.as_str()) {
            writer.acknowledge(fatal.id);
        }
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

    pub(super) fn library() -> (Arc<Resident>, mpsc::Receiver<super::super::Queued>) {
        use std::sync::{atomic::AtomicU64, Mutex};
        let (input, requests) = mpsc::channel();
        let resident = Arc::new(Resident {
            child: Mutex::new(None),
            input,
            queued_bytes: Arc::default(),
            pending: Arc::new(Mutex::new(Some(Default::default()))),
            next_id: AtomicU64::new(1),
            evidence_bytes: Arc::default(),
            #[cfg(any(unix, windows))]
            workspace_publication: Mutex::new(None),
        });
        (resident, requests)
    }

    #[test]
    fn settled_edges_leave_the_last_queue_slot_for_pending_evidence() {
        let (queue, calls) = mpsc::sync_channel(1);
        let dispatch = Dispatch {
            queue,
            bytes: Arc::default(),
        };
        for line in [
            r#"{"hook_evidence":{"edge":"pre","receipt":{},"receipt_recorded":true,"activity_recorded":false}}"#,
            r#"{"hook_evidence":{"edge":"post","harness":"codex","receipt_recorded":false,"activity_recorded":true,"discovery_recorded":true}}"#,
        ] {
            assert!(dispatch.take_frame(format!("{line}\n").as_bytes()));
            assert_eq!(dispatch.bytes.load(Ordering::SeqCst), 0);
        }
        let pending = r#"{"hook_evidence":{"edge":"pre","receipt":{"decision_id":"pending"},"receipt_recorded":false,"activity_recorded":true}}"#;
        assert!(dispatch.take_frame(format!("{pending}\n").as_bytes()));
        let call = calls.try_recv().unwrap();
        assert_eq!(dispatch.bytes.load(Ordering::SeqCst), call.len());
        let envelope: serde_json::Value =
            serde_json::from_slice(&[&b"{"[..], &call[..]].concat()).unwrap();
        assert_eq!(
            envelope["args"]["fields"]["receipt"]["decision_id"],
            "pending"
        );
    }

    #[test]
    fn an_absent_owner_hands_both_parts_to_one_library_call() {
        use serde_json::json;
        let home = tempfile::tempdir().unwrap();
        let guard_home = home.path().to_str().unwrap();
        let (resident, requests) = library();
        let pending = Arc::clone(&resident.pending);
        let reader = thread::spawn(move || {
            let request = requests.recv_timeout(DISPATCH_TIMEOUT).unwrap();
            let effect = crate::strict_json_value(
                request
                    .call
                    .strip_prefix(CALL_PREFIX)
                    .unwrap()
                    .strip_suffix(b"}\n")
                    .unwrap(),
            )
            .unwrap();
            let fields = &effect["fields"];
            assert!(fields["receipt"].is_object());
            assert!(fields["payload"].is_object());
            assert_eq!(fields["discovery_recorded"], true);
            let mut pending = pending.lock().unwrap().take().unwrap();
            pending
                .remove(&request.id)
                .unwrap()
                .send(br#"{"ok":null}"#.to_vec())
                .unwrap();
        });
        let data = "x".repeat(crate::hook_evidence_writer_op::MAX_REQUEST_BYTES / 2);
        let effect = json!({"method":"submit_post_tool_edge_evidence", "fields":{
            "receipt":{"data":data}, "payload":{"data":data}, "harness":"codex", "discovery_recorded":true,
        }});
        let call = super::super::call_body("hook.dispatch_evidence", &effect).unwrap();
        let mut writer = writer::Writer::new(guard_home, "guard");
        dispatch_call(&resident, guard_home, &mut writer, call, DISPATCH_TIMEOUT);
        reader.join().unwrap();
        assert_eq!(resident.next_id.load(Ordering::Relaxed), 2);
    }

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
