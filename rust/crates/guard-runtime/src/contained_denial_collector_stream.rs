//! macOS stream lifecycle for `contained_denial_collector`.
//!
//! Spawns `__guard-denial-log-relay` with a stdin liveness pipe so that
//! closing the pipe (on clean shutdown or abrupt owner death such as
//! `SIGKILL`) causes the relay to terminate and reap its own `/usr/bin/log`
//! child promptly without global process killing or periodic sweeps.

use std::io::{BufRead, BufReader, Read};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::{note, parse_message, state, MAX_LINE_BYTES, PREDICATE};
use crate::contained_denial_collector_relay;

const STOP_WAIT: Duration = Duration::from_millis(750);
const KILL_WAIT: Duration = Duration::from_millis(250);
const REAP_POLL: Duration = Duration::from_millis(15);

#[derive(Default)]
struct Control {
    active: bool,
    stopping: bool,
    pid: i32,
    liveness_pipe: Option<ChildStdin>,
}

fn control() -> &'static (Mutex<Control>, Condvar) {
    static CONTROL: OnceLock<(Mutex<Control>, Condvar)> = OnceLock::new();
    CONTROL.get_or_init(|| (Mutex::new(Control::default()), Condvar::new()))
}

/// Stop the running relay/log stream with bounded wait and reaping.
/// Closing `liveness_pipe` triggers immediate `SIGTERM -> SIGKILL -> wait`
/// of `/usr/bin/log` inside `__guard-denial-log-relay`.
pub(super) fn stop() {
    let (lock, cvar) = control();
    let (pid, active) = {
        let mut held = lock.lock().unwrap_or_else(|e| e.into_inner());
        held.stopping = true;
        let _ = held.liveness_pipe.take();
        (held.pid, held.active)
    };
    if !active {
        if pid > 0 {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid),
                nix::sys::signal::Signal::SIGTERM,
            );
        }
        let mut held = lock.lock().unwrap_or_else(|e| e.into_inner());
        held.stopping = false;
        return;
    }
    if !wait_inactive(lock, cvar, STOP_WAIT) {
        let pid = lock.lock().unwrap_or_else(|e| e.into_inner()).pid;
        if pid > 0 {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid),
                nix::sys::signal::Signal::SIGKILL,
            );
        }
        let _ = wait_inactive(lock, cvar, KILL_WAIT);
    }
    let mut held = lock.lock().unwrap_or_else(|e| e.into_inner());
    if !held.active {
        held.stopping = false;
    }
}

fn wait_inactive(lock: &Mutex<Control>, cvar: &Condvar, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    let mut held = lock.lock().unwrap_or_else(|e| e.into_inner());
    while held.active {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return false;
        };
        let (guard, result) = cvar
            .wait_timeout(held, remaining)
            .unwrap_or_else(|e| e.into_inner());
        held = guard;
        if result.timed_out() && held.active {
            return false;
        }
    }
    true
}

fn spawn_stream() -> std::io::Result<Child> {
    if let Ok(exe) = std::env::current_exe() {
        return Command::new(exe)
            .arg(contained_denial_collector_relay::COMMAND)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
    }
    Command::new("/usr/bin/log")
        .args(["stream", "--style", "ndjson", "--predicate", PREDICATE])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
}

/// Wait briefly for the relay to shut down and reap `/usr/bin/log` after the
/// liveness pipe closes, escalating to `SIGKILL` only if the relay stalls.
fn reap_relay(child: &mut Child) {
    let deadline = Instant::now() + STOP_WAIT;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => std::thread::sleep(REAP_POLL),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Run one owner-bound `log stream` until it ends or `stop()` closes the
/// liveness pipe, then reap the child and mark the collector stopped.
pub(super) fn run() {
    let (lock, cvar) = control();
    {
        let mut held = lock.lock().unwrap_or_else(|e| e.into_inner());
        if held.stopping {
            stopped();
            return;
        }
        held.active = true;
    }
    let mut child = match spawn_stream() {
        Ok(child) => child,
        Err(_) => {
            finish(lock, cvar);
            return;
        }
    };
    let pid = i32::try_from(child.id()).unwrap_or(0);
    let liveness_pipe = child.stdin.take();
    let aborted_before_read = {
        let mut held = lock.lock().unwrap_or_else(|e| e.into_inner());
        if held.stopping {
            drop(liveness_pipe);
            true
        } else {
            held.pid = pid;
            held.liveness_pipe = liveness_pipe;
            false
        }
    };
    if aborted_before_read {
        reap_relay(&mut child);
        finish(lock, cvar);
        return;
    }
    let home = std::env::var("HOME").ok();
    if let Some(stdout) = child.stdout.take() {
        read(BufReader::new(stdout), home.as_deref());
    }
    {
        let mut held = lock.lock().unwrap_or_else(|e| e.into_inner());
        let _ = held.liveness_pipe.take();
    }
    reap_relay(&mut child);
    finish(lock, cvar);
}

fn finish(lock: &Mutex<Control>, cvar: &Condvar) {
    {
        let mut held = lock.lock().unwrap_or_else(|e| e.into_inner());
        held.pid = 0;
        held.liveness_pipe = None;
        held.active = false;
        cvar.notify_all();
    }
    stopped();
}

pub(super) fn read(mut reader: impl BufRead, home: Option<&str>) {
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = reader
            .by_ref()
            .take(MAX_LINE_BYTES)
            .read_until(b'\n', &mut line);
        match read {
            Ok(0) | Err(_) => return,
            Ok(_) if !line.ends_with(b"\n") && line.len() as u64 >= MAX_LINE_BYTES => {
                // Too long: skip to the end of the line.
                let mut rest = Vec::new();
                if reader.read_until(b'\n', &mut rest).is_err() {
                    return;
                }
            }
            Ok(_) => handle(&line, home),
        }
    }
}

fn handle(line: &[u8], home: Option<&str>) {
    if !line.starts_with(b"{") {
        // `log` prints one header line once its filter is in place.
        let mut state = state().lock().unwrap_or_else(|e| e.into_inner());
        if state.starting {
            state.starting = false;
            state.listening_since = Some(super::now_ms());
        }
        return;
    }
    let Ok(entry) = serde_json::from_slice::<serde_json::Value>(line) else {
        return;
    };
    if let Some(denial) = entry
        .get("eventMessage")
        .and_then(serde_json::Value::as_str)
        .and_then(|message| parse_message(message, home))
    {
        note(denial);
    }
}

fn stopped() {
    let mut state = state().lock().unwrap_or_else(|e| e.into_inner());
    state.starting = false;
    state.listening_since = None;
}
