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
    queue: mpsc::SyncSender<Submission>,
    bytes: Arc<AtomicUsize>,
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
            }
        });
        Self { queue, bytes }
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
            if self.queue.try_send(submission).is_ok() {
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
            r#"{"hook_evidence":{"edge":"pre","fields":{"receipt_recorded":true,"activity_recorded":false,"activity":null,"receipt":{}}}}"#,
            r#"{"hook_evidence":{"edge":"post","fields":{"payload":null,"receipt":null,"harness":"codex"}}}"#,
        ] {
            assert!(
                dispatch.take_frame(
                    format!("{line}\n").as_bytes(),
                    &Weak::new(),
                    DISPATCH_TIMEOUT
                ) == Ok(true)
            );
            assert_eq!(dispatch.bytes.load(Ordering::SeqCst), 0);
        }
        let pending = r#"{"hook_evidence":{"edge":"pre","fields":{"receipt_recorded":false,"activity_recorded":true,"activity":null,"receipt":{"decision_id":"pending"}}}}"#;
        assert!(
            dispatch.take_frame(
                format!("{pending}\n").as_bytes(),
                &Weak::new(),
                DISPATCH_TIMEOUT
            ) == Ok(true)
        );
        let call = calls.try_recv().unwrap().body;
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
        dispatch_call(&mut writer, call, DISPATCH_TIMEOUT, |call| {
            let _ = library_call(&resident, guard_home, call, DISPATCH_TIMEOUT);
        });
        reader.join().unwrap();
        assert_eq!(resident.next_id.load(Ordering::Relaxed), 2);
    }

    #[cfg(unix)]
    #[test]
    fn accepted_evidence_stays_in_order_when_the_library_is_replaced() {
        use serde_json::json;

        let home = tempfile::tempdir().unwrap();
        let script = r#"
            read -r line
            printf '%s\n' '{"hook_evidence":{"method":"submit_hook_edge_evidence","fields":{"receipt":{"decision_id":"settled"}}}}'
            printf '%s\n' '{"id":1,"ok":"settled"}'
            read -r line
        "#;
        let config = super::super::ReadConfig::from_line(
            &serde_json::to_vec(&json!({
                "schema": crate::daemon_edge::reads::HANDSHAKE_SCHEMA,
                "auth_token": "library-test-value",
                "guard_home": home.path(),
                "store_path": home.path().join("guard.db"),
                "source": "default",
                "busy_timeout_ms": 2000,
                "cli_command": ["/bin/sh", "-c", script, "sh"],
            }))
            .unwrap(),
        )
        .unwrap();
        let (queue, calls) = mpsc::sync_channel(2);
        let dispatch = config.evidence_dispatch.get_or_init(|| Dispatch {
            queue,
            bytes: Arc::default(),
        });
        let settle = |resident: &Arc<Resident>| {
            let call = super::super::call_body("hook.review", &json!({})).unwrap();
            let wait = Duration::from_secs(5);
            let response = resident
                .enqueue(1, call, Instant::now() + wait)
                .unwrap()
                .recv_timeout(wait)
                .unwrap();
            assert_eq!(super::super::decode(&response), Ok(json!("settled")));
        };

        let first = super::super::start_resident(&config).unwrap();
        settle(&first);
        first.stop();
        drop(first);
        assert!(super::super::has_pending_evidence(&config));

        let replacement = super::super::start_resident(&config).unwrap();
        settle(&replacement);
        let oldest = calls.recv_timeout(Duration::from_secs(5)).unwrap();
        let newest = calls.recv_timeout(Duration::from_secs(5)).unwrap();
        replacement.stop();

        assert!(oldest.origin.upgrade().is_none());
        assert!(newest
            .origin
            .upgrade()
            .is_some_and(|origin| Arc::ptr_eq(&origin, &replacement)));
        assert_eq!(
            dispatch.bytes.load(Ordering::SeqCst),
            oldest.body.len() + newest.body.len()
        );
    }

    #[cfg(unix)]
    #[test]
    fn full_queue_refuses_only_the_paired_library_reply() {
        use std::process::Command;

        let (queue, calls) = mpsc::sync_channel(1);
        let dispatch = Dispatch {
            queue,
            bytes: Arc::default(),
        };
        let pending = br#"{"hook_evidence":{"method":"submit_hook_edge_evidence","fields":{"receipt":{"decision_id":"first"}}}}
"#;
        assert_eq!(
            dispatch.take_frame(pending, &Weak::new(), DISPATCH_TIMEOUT),
            Ok(true)
        );
        let size = dispatch.bytes.load(Ordering::SeqCst);
        let script = r#"
            read -r line
            printf '%s\n' '{"hook_evidence":{"method":"submit_hook_edge_evidence","fields":{"receipt":{"decision_id":"unadmitted"}}}}'
            printf '%s\n' '{"id":1,"ok":{"policy_action":"allow"}}'
            read -r line
            printf '%s\n' '{"id":2,"ok":"unrelated"}'
        "#;
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        super::super::isolate_group(&mut command);
        let resident = super::super::spawn_library(
            command,
            dispatch.clone(),
            DISPATCH_TIMEOUT,
            1,
            |_, _| true,
            || {},
        )
        .unwrap();
        let call = || super::super::call_body("hook.review", &serde_json::json!({})).unwrap();
        let wait = Duration::from_secs(5);
        let first = resident
            .enqueue(1, call(), Instant::now() + wait)
            .unwrap()
            .recv_timeout(wait)
            .unwrap();
        let answer: serde_json::Value = serde_json::from_slice(&first).unwrap();
        assert_eq!(answer["id"], 1);
        assert_eq!(answer["error"]["message"], "evidence_not_admitted");
        assert!(answer.get("ok").is_none());
        assert!(matches!(
            super::super::decode(&first),
            Err(super::super::CallError::Raised(_))
        ));
        let unrelated = resident
            .enqueue(2, call(), Instant::now() + wait)
            .unwrap()
            .recv_timeout(wait)
            .unwrap();
        assert_eq!(
            super::super::decode(&unrelated),
            Ok(serde_json::json!("unrelated"))
        );
        resident.stop();
        assert_eq!(dispatch.bytes.load(Ordering::SeqCst), size);
        let admitted = calls.try_recv().unwrap();
        assert!(String::from_utf8(admitted.body).unwrap().contains("first"));
        assert!(calls.try_recv().is_err());
    }

    #[test]
    fn disconnected_or_oversized_frames_report_refusal_without_charging_bytes() {
        let (queue, calls) = mpsc::sync_channel(1);
        let dispatch = Dispatch {
            queue,
            bytes: Arc::default(),
        };
        drop(calls);
        let frame = br#"{"hook_evidence":{"method":"submit_hook_edge_evidence","fields":{}}}
"#;
        assert_eq!(
            dispatch.take_frame(frame, &Weak::new(), DISPATCH_TIMEOUT),
            Err(())
        );
        let large = vec![b'x'; MAX_CALL_BYTES];
        assert_eq!(
            dispatch.queue_call(b"", &large, &Weak::new(), DISPATCH_TIMEOUT),
            Err(())
        );
        assert_eq!(dispatch.bytes.load(Ordering::SeqCst), 0);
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
        assert_eq!(
            dispatch.take_frame(frame.as_bytes(), &Weak::new(), DISPATCH_TIMEOUT),
            Ok(true)
        );
        let call = calls.try_recv().unwrap().body;
        assert!(call.starts_with(CALL_PREFIX));
        assert!(call.len() > crate::hook_evidence_writer_op::MAX_REQUEST_BYTES);
    }
}
