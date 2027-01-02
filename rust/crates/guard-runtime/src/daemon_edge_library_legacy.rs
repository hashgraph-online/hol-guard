//! Relay an older daemon's library calls while draining evidence in Rust.

use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use std::sync::Condvar;

use super::*;

pub(crate) const COMMAND: &str = "hook-library-evidence-relay";
pub(crate) const FEATURE: &str = "native-hook-library-evidence-relay-v1";
const INTERNAL_ID: u64 = 1 << 63;
const REQUEST_LIMIT: u64 = 2_200_000;
const MAX_IN_FLIGHT: usize = 4096;
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(1);

#[derive(Default)]
struct Replies {
    state: Mutex<ReplyState>,
    changed: Condvar,
}

#[derive(Default)]
struct ReplyState {
    pending: HashMap<u64, Instant>,
    writing: bool,
}

impl Replies {
    fn expect(&self, id: u64, deadline: Instant) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        let pending = &mut state.pending;
        pending.retain(|_, expires| *expires > now);
        if pending.len() >= MAX_IN_FLIGHT || pending.contains_key(&id) {
            return false;
        }
        pending.insert(id, deadline);
        true
    }

    fn answer(&self, id: u64, write: impl FnOnce() -> bool) -> bool {
        if id >= INTERNAL_ID {
            return true;
        }
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.pending.remove(&id).is_none() {
                return true;
            }
            state.writing = true;
        }
        // Only the library reader forwards replies. Avoid holding the state
        // lock if the older daemon stops consuming its response pipe.
        let written = write();
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .writing = false;
        self.changed.notify_one();
        written
    }

    fn drain(&self, deadline: Instant) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            let now = Instant::now();
            state.pending.retain(|_, expires| *expires > now);
            if now >= deadline || (state.pending.is_empty() && !state.writing) {
                break;
            }
            let next = state.pending.values().copied().min().unwrap_or(deadline);
            (state, _) = self
                .changed
                .wait_timeout(state, next.min(deadline).saturating_duration_since(now))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

pub(crate) fn run(guard_home: &str, argv: &[String]) -> Result<(), String> {
    let (program, prefix) = argv.split_first().ok_or("library_relay_missing_cli")?;
    if !Path::new(program).is_absolute() || !Path::new(guard_home).is_absolute() {
        return Err("library_relay_invalid_path".to_owned());
    }
    let mut command = Command::new(program);
    command.args(prefix).args(serve_args(guard_home));
    // Stay in the older daemon's process group so it can retire both processes.
    let replies = Arc::new(Replies::default());
    let output = Arc::clone(&replies);
    let (finished, status) = mpsc::channel::<Result<(), String>>();
    let reader_exit = finished.clone();
    let dispatch = EvidenceDispatch::start(guard_home, "default");
    let library = spawn_library(
        command,
        dispatch.clone(),
        evidence::DISPATCH_TIMEOUT,
        INTERNAL_ID,
        move |id, line| {
            output.answer(id, || {
                let mut out = io::stdout().lock();
                out.write_all(line).and_then(|()| out.flush()).is_ok()
            })
        },
        move || {
            let _ = reader_exit.send(Err("library_relay_child_closed".to_owned()));
        },
    )
    .ok_or("library_relay_start_failed")?;
    let input_library = Arc::clone(&library);
    let input_replies = Arc::clone(&replies);
    thread::spawn(move || {
        let result = relay_input(io::stdin().lock(), &input_library, &input_replies);
        let _ = finished.send(result);
    });
    // An older daemon keeps its input pipe open until it observes the
    // library's exit. Report a lost child without waiting on that pipe.
    let result = status.recv().map_err(|_| "library_relay_closed")?;
    let deadline = Instant::now() + SHUTDOWN_DRAIN;
    if result.is_ok() {
        replies.drain(deadline);
    }
    while dispatch.has_pending() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    library.stop();
    result
}

fn relay_input(
    mut input: impl BufRead,
    library: &Resident,
    replies: &Replies,
) -> Result<(), String> {
    loop {
        let mut line = Vec::new();
        let read = (&mut input)
            .take(REQUEST_LIMIT + 1)
            .read_until(b'\n', &mut line)
            .map_err(|_| "library_relay_read_failed")?;
        if read == 0 {
            return Ok(());
        }
        if read as u64 > REQUEST_LIMIT {
            return Err("library_relay_request_too_large".to_owned());
        }
        let call = parse_request(&line).ok_or("library_relay_invalid_request")?;
        if call.deadline <= Instant::now() {
            continue;
        }
        if !replies.expect(call.id, call.deadline) || library.send(call).is_err() {
            return Err("library_relay_request_unavailable".to_owned());
        }
    }
}

fn parse_request(line: &[u8]) -> Option<Queued> {
    let line = std::str::from_utf8(line.strip_prefix(b"{\"id\":")?).ok()?;
    let (id, rest) = line.split_once(",\"expires_in_ms\":")?;
    let id = id.parse::<u64>().ok().filter(|id| *id < INTERNAL_ID)?;
    let (budget, body) = rest.split_once(',')?;
    // Daemons that already frame evidence may predate the launch marker.
    let body = body
        .strip_prefix("\"accept_hook_evidence\":true,")
        .unwrap_or(body);
    // The first daemon with edge framing sent a boolean. Consume only
    // that exact header, then negotiate our own format with the new host.
    let body = body
        .strip_prefix(EDGE_HEADER)
        .or_else(|| body.strip_prefix("\"accept_edge_facts\":true,"))
        .unwrap_or(body);
    if !body.starts_with("\"call\":") || !body.ends_with("}\n") {
        return None;
    }
    let budget = Duration::from_millis(budget.parse().ok()?).min(CALL_TIMEOUT);
    let mut call = Vec::from(EDGE_HEADER.as_bytes());
    call.extend_from_slice(body.as_bytes());
    Some(Queued {
        id,
        deadline: Instant::now() + budget,
        call,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_requests_use_framing_without_changing_the_call_or_id() {
        let line =
            "{\"id\":1,\"expires_in_ms\":1000,\"call\":\"hook.review\",\"args\":{\"x\":\"é\"}}\n";
        let call = parse_request(line.as_bytes()).unwrap();
        assert_eq!(call.id, 1);
        assert!(call.deadline > Instant::now());
        assert_eq!(
            call.call,
            "\"accept_edge_facts\":\"fields-v1\",\"call\":\"hook.review\",\"args\":{\"x\":\"é\"}}\n".as_bytes()
        );
        let reserved = format!(
            "{{\"id\":{INTERNAL_ID},\"expires_in_ms\":1000,\"call\":\"test\",\"args\":{{}}}}\n"
        );
        assert!(parse_request(reserved.as_bytes()).is_none());
        assert!(parse_request(line.trim_end().as_bytes()).is_none());
        let framed = line.replace(
            "\"call\":",
            "\"accept_hook_evidence\":true,\"accept_edge_facts\":\"fields-v1\",\"call\":",
        );
        assert_eq!(parse_request(framed.as_bytes()).unwrap().call, call.call);
    }

    #[test]
    fn a_stalled_reply_preserves_request_admission_and_bounded_shutdown() {
        let replies = Arc::new(Replies::default());
        assert!(replies.expect(1, Instant::now() + Duration::from_secs(5)));
        let output = Arc::clone(&replies);
        let (started, writing) = mpsc::channel();
        let (release, blocked) = mpsc::channel::<()>();
        let writer = thread::spawn(move || {
            output.answer(1, || {
                started.send(()).unwrap();
                blocked.recv_timeout(Duration::from_secs(3)).is_ok()
            })
        });
        writing.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(replies.expect(2, Instant::now() + Duration::from_secs(5)));
        let deadline = Instant::now() + Duration::from_millis(20);
        replies.drain(deadline);
        assert!(Instant::now() >= deadline);
        release.send(()).unwrap();
        assert!(writer.join().unwrap());
    }
}
