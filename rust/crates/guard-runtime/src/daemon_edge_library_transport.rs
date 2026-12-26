//! Pipes and wire framing for one daemon library child. Evidence admission
//! happens in the answer reader before the paired verdict can leave it.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::{evidence, stop, EvidenceDispatch, Pending, Queued, Resident};

const FRAMED_LIBRARY_ENV: &str = "HOL_GUARD_LIBRARY_EVIDENCE_FRAMING";
/// The largest answer a call may print.
const MAX_ANSWER_BYTES: u64 = 16 * 1024 * 1024;

pub(super) fn spawn_library(
    mut command: Command,
    evidence: EvidenceDispatch,
    evidence_timeout: Duration,
    next_id: u64,
    mut forward: impl FnMut(u64, &[u8]) -> bool + Send + 'static,
    on_exit: impl FnOnce() + Send + 'static,
) -> Option<Arc<Resident>> {
    command
        .env(FRAMED_LIBRARY_ENV, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().ok()?;
    let (Some(input), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        stop(child);
        return None;
    };
    let (lines, queued) = mpsc::channel::<Queued>();
    let queued_bytes = Arc::new(AtomicUsize::new(0));
    let written_bytes = Arc::clone(&queued_bytes);
    let pending: Arc<Mutex<Pending>> = Arc::new(Mutex::new(Some(HashMap::new())));
    let writer = thread::Builder::new()
        .name("daemon-library-writer".into())
        .spawn(move || {
            let mut input = input;
            for call in queued {
                written_bytes.fetch_sub(call.call.len(), Ordering::SeqCst);
                let left = call.deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    continue;
                }
                let head = request_head(call.id, left);
                if input
                    .write_all(&head)
                    .and_then(|()| input.write_all(&call.call))
                    .and_then(|()| input.flush())
                    .is_err()
                {
                    break;
                }
            }
            // Returning closes the process's input; ending early also drops
            // the queue, so the next caller is told the process is gone.
        });
    if writer.is_err() {
        stop(child);
        return None;
    }
    let answers = Arc::clone(&pending);
    let resident = Arc::new(Resident {
        child: Mutex::new(Some(child)),
        input: lines,
        queued_bytes,
        pending,
        next_id: AtomicU64::new(next_id),
        #[cfg(any(unix, windows))]
        workspace_publication: Mutex::default(),
    });
    let evidence_origin = Arc::downgrade(&resident);
    thread::spawn(move || {
        let mut lines = BufReader::new(stdout);
        let mut refused_evidence = false;
        loop {
            let mut line = Vec::new();
            let read = (&mut lines)
                .take(MAX_ANSWER_BYTES + 1)
                .read_until(b'\n', &mut line);
            if !matches!(read, Ok(read) if read > 0 && line.last() == Some(&b'\n')) {
                break;
            }
            match evidence.take_frame(&line, &evidence_origin, evidence_timeout) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(()) => {
                    // A library writes the effect frames and its answer as
                    // one contiguous batch. Keep admitted effects in order,
                    // but never forward the affected verdict after refusal.
                    refused_evidence = true;
                    continue;
                }
            }
            let Some(id) = answer_id(&line) else {
                if refused_evidence {
                    break;
                }
                continue;
            };
            if std::mem::take(&mut refused_evidence) {
                line = evidence::refusal_line(id);
            }
            let waiter = answers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_mut()
                .and_then(|pending| pending.remove(&id));
            if let Some(waiter) = waiter {
                let _ = waiter.send(line);
            } else if !forward(id, &line) {
                break;
            }
        }
        // Dropping every waiter's sender tells it the process is gone.
        answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        on_exit();
    });
    Some(resident)
}

/// One call line: `expires_in_ms` comes before the arguments so the process
/// can drop a call its caller has stopped waiting for without decoding it.
#[cfg(all(test, unix))]
pub(super) fn request_line(
    id: u64,
    expires_in: Duration,
    name: &str,
    args: &Value,
) -> Option<Vec<u8>> {
    let mut line = request_head(id, expires_in);
    line.extend(call_body(name, args)?);
    Some(line)
}

/// The start of a call line: its id, then how long its caller still waits,
/// so the process can drop it unrun once that has passed.
fn request_head(id: u64, expires_in: Duration) -> Vec<u8> {
    format!(
        "{{\"id\":{id},\"expires_in_ms\":{},\"accept_hook_evidence\":true,",
        expires_in.as_millis()
    )
    .into_bytes()
}

/// The rest of a call line: the call and its arguments.
pub(super) fn call_body(name: &str, args: &Value) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    if matches!(
        name,
        "hook.review" | "hook.codex_live_decision" | "hook.codex_live_prepared"
    ) {
        body.extend_from_slice(b"\"accept_edge_facts\":\"fields-v1\",");
    }
    body.extend_from_slice(b"\"call\":");
    serde_json::to_writer(&mut body, name).ok()?;
    body.extend_from_slice(b",\"args\":");
    serde_json::to_writer(&mut body, args).ok()?;
    body.extend_from_slice(b"}\n");
    Some(body)
}

/// The call id an answer line names.
fn answer_id(line: &[u8]) -> Option<u64> {
    #[derive(serde::Deserialize)]
    struct Head {
        id: u64,
    }
    serde_json::from_slice::<Head>(line)
        .ok()
        .map(|head| head.id)
}
