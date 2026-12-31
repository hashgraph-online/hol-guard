//! Bounded, nonblocking handoff of probe input to the pipe writer.
//!
//! This is a controller memory/backpressure bound, not a guarantee that an
//! untrusted child or any descendants have been terminated. Child cleanup
//! remains the responsibility of the process supervisor.

use std::io::Write;
use std::process::ChildStdin;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    mpsc, Arc,
};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::{MCP_PROBE_OUTPUT_LIMIT, _MAX_PAGES, _MAX_QUEUE};

/// The inbound drain accepts at most _MAX_QUEUE messages total. Each can
/// produce one reply, plus discover/initialize/initialized, at most eight
/// tool-list requests and eight skill-list requests. No conforming exchange
/// within those existing limits needs a larger outgoing queue.
const MAX_OUTBOX: usize = _MAX_QUEUE + 3 + 2 * _MAX_PAGES;
/// A returned opaque cursor or ID already fits the inbound wire budget.
/// Allow extra space for the trusted wrapper fields, not a smaller
/// arbitrary cursor/ID limit.
const MAX_OUTBOUND_FRAME: usize = MCP_PROBE_OUTPUT_LIMIT + 65_536;

pub(super) struct ProbeOutbox {
    sender: mpsc::SyncSender<Vec<u8>>,
    failed: Arc<AtomicBool>,
    pending: Arc<AtomicUsize>,
}

impl ProbeOutbox {
    pub(super) fn spawn(mut stdin: ChildStdin) -> Option<Self> {
        let (sender, outgoing) = mpsc::sync_channel::<Vec<u8>>(MAX_OUTBOX);
        let failed = Arc::new(AtomicBool::new(false));
        let writer_failed = Arc::clone(&failed);
        let pending = Arc::new(AtomicUsize::new(0));
        let writer_pending = Arc::clone(&pending);
        let _writer = thread::Builder::new()
            .spawn(move || {
                while let Ok(framed) = outgoing.recv() {
                    if writer_failed.load(Ordering::Acquire) {
                        break;
                    }
                    if stdin
                        .write_all(&framed)
                        .and_then(|()| stdin.flush())
                        .is_err()
                    {
                        writer_failed.store(true, Ordering::Release);
                        break;
                    }
                    // Enqueue is not a completion receipt. Only a successful
                    // full write + flush settles this frame.
                    record_flushed(&writer_pending);
                }
            })
            .ok()?;
        Some(Self {
            sender,
            failed,
            pending,
        })
    }

    pub(super) fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    /// Queue a frame without ever blocking the controller. A full or closed
    /// queue or invalid frame leaves sticky incomplete evidence.
    pub(super) fn write(&self, message: &Value) {
        if self.failed() {
            return;
        }
        let Some(framed) = outbound_frame(message) else {
            self.failed.store(true, Ordering::Release);
            return;
        };
        // Publish the pending count before the consumer can receive the frame.
        self.pending.fetch_add(1, Ordering::AcqRel);
        if self.sender.try_send(framed).is_err() {
            self.failed.store(true, Ordering::Release);
            self.pending.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Wait only within the existing probe budget for previously queued bytes
    /// to be written and flushed. This is not a receipt that a peer consumed
    /// the bytes, or that its process tree is contained.
    pub(super) fn finish(&self, deadline: Instant, cancellation: &AtomicBool) -> bool {
        loop {
            if self.failed() || cancellation.load(Ordering::Acquire) {
                return false;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            if self.pending.load(Ordering::Acquire) == 0 {
                // A failed enqueue records failure before dropping its pending
                // count. Recheck failure, cancellation and the original
                // deadline after observing zero, not just before it.
                return !self.failed()
                    && !cancellation.load(Ordering::Acquire)
                    && Instant::now() < deadline;
            }
            thread::sleep(remaining.min(Duration::from_millis(5)));
        }
    }
}

fn record_flushed(pending: &AtomicUsize) {
    pending.fetch_sub(1, Ordering::AcqRel);
}

fn outbound_frame(message: &Value) -> Option<Vec<u8>> {
    let mut framed = serde_json::to_vec(message).ok()?;
    if framed.len() >= MAX_OUTBOUND_FRAME {
        return None;
    }
    framed.push(b'\n');
    Some(framed)
}

/// Preserve an opaque valid cursor without normalizing it. The existing
/// inbound byte limit supplies its upper bound.
pub(super) fn bounded_cursor(value: Option<&Value>) -> Result<Option<String>, ()> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(cursor)) if cursor.len() <= MCP_PROBE_OUTPUT_LIMIT => {
            Ok(Some(cursor.clone()))
        }
        _ => Err(()),
    }
}

/// Retain the existing reply-id shapes and non-null requirement, but never
/// echo a value whose encoded bytes exceed the inbound wire bound.
pub(super) fn bounded_reply_id(value: Option<&Value>) -> Option<Value> {
    let id = value?;
    if id.is_null() || serde_json::to_vec(id).ok()?.len() > MCP_PROBE_OUTPUT_LIMIT {
        return None;
    }
    Some(id.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn full_or_closed_queue_never_waits_and_failure_is_sticky() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let outbox = ProbeOutbox {
            sender,
            failed: Arc::new(AtomicBool::new(false)),
            pending: Arc::new(AtomicUsize::new(0)),
        };
        outbox.write(&json!({"id": 1}));
        assert!(!outbox.failed());
        outbox.write(&json!({"id": 2}));
        assert!(outbox.failed());
        assert_eq!(receiver.try_recv().unwrap().as_slice(), b"{\"id\":1}\n");
        outbox.write(&json!({"id": 3}));
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));

        let (sender, receiver) = mpsc::sync_channel(1);
        drop(receiver);
        let outbox = ProbeOutbox {
            sender,
            failed: Arc::new(AtomicBool::new(false)),
            pending: Arc::new(AtomicUsize::new(0)),
        };
        outbox.write(&json!({"id": 4}));
        assert!(outbox.failed());
    }

    #[test]
    fn an_enqueued_or_received_frame_is_not_yet_a_flush_receipt() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let outbox = ProbeOutbox {
            sender,
            failed: Arc::new(AtomicBool::new(false)),
            pending: Arc::new(AtomicUsize::new(0)),
        };
        let cancellation = AtomicBool::new(false);
        outbox.write(&json!({"id": 1}));
        assert!(!outbox.finish(Instant::now(), &cancellation));
        assert_eq!(receiver.try_recv().unwrap().as_slice(), b"{\"id\":1}\n");
        assert!(!outbox.finish(Instant::now(), &cancellation));
        record_flushed(&outbox.pending);
        let tools_receipt = outbox.finish(Instant::now() + Duration::from_secs(1), &cancellation);
        assert!(tools_receipt);
        // An already flushed frame cannot establish completeness after the
        // original deadline, even though no further waiting would be needed.
        assert!(!outbox.finish(Instant::now(), &cancellation));
        cancellation.store(true, Ordering::Release);
        assert!(!outbox.finish(Instant::now() + Duration::from_secs(1), &cancellation));
        cancellation.store(false, Ordering::Release);
        outbox.write(&json!({"id": 2}));
        assert!(receiver.try_recv().is_ok());
        outbox.failed.store(true, Ordering::Release);
        let skills_receipt = outbox.finish(Instant::now() + Duration::from_secs(1), &cancellation);
        assert!(!skills_receipt);
        // A later optional stage cannot turn the tool receipt into a claim
        // that the whole exchange (including skills) completed.
        assert!(tools_receipt);
        assert!(!(tools_receipt && skills_receipt));
    }

    #[test]
    fn cursor_and_id_bounds_preserve_existing_valid_wire_values() {
        assert_eq!(bounded_cursor(None), Ok(None));
        assert_eq!(bounded_cursor(Some(&Value::Null)), Ok(None));
        let cursor = "x".repeat(MCP_PROBE_OUTPUT_LIMIT);
        assert_eq!(
            bounded_cursor(Some(&json!(cursor))),
            Ok(Some(cursor.clone()))
        );
        assert!(outbound_frame(
            &json!({"id": 2, "method":"tools/list","params":{"cursor":cursor}})
        )
        .is_some());
        assert!(bounded_cursor(Some(&json!("x".repeat(MCP_PROBE_OUTPUT_LIMIT + 1)))).is_err());
        assert!(bounded_cursor(Some(&json!({"cursor":"x"}))).is_err());
        for id in [json!(1), json!(""), json!("opaque-🌟")] {
            assert_eq!(bounded_reply_id(Some(&id)), Some(id));
        }
        assert!(bounded_reply_id(Some(&Value::Null)).is_none());
        assert!(bounded_reply_id(Some(&json!("x".repeat(MCP_PROBE_OUTPUT_LIMIT)))).is_none());
        assert!(outbound_frame(&json!({"text": "x".repeat(MAX_OUTBOUND_FRAME)})).is_none());
    }
}
