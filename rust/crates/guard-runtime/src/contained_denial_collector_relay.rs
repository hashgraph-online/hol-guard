//! Owner-bound macOS relay for `contained_denial_collector`.
//!
//! macOS has no `PR_SET_PDEATHSIG`, and `/usr/bin/log stream` does not exit
//! when its stdout pipe closes until it attempts to write a matching event.
//! When a resident or daemon exits without stopping the stream—or dies
//! abruptly from `SIGKILL`—a directly spawned `/usr/bin/log stream` is adopted
//! by `launchd` (`PPID 1`) and stays alive indefinitely.
//!
//! This internal subcommand ties one `/usr/bin/log stream` child to its owner
//! through a stdin liveness pipe:
//! - `/usr/bin/log` inherits stdout directly (zero-copy event delivery).
//! - The relay blocks on `stdin.read()` at zero CPU until the owner closes the
//!   liveness pipe or exits for any reason (including `SIGKILL`).
//! - On EOF, the relay sends `SIGTERM` to its own `/usr/bin/log` child, waits
//!   for a bounded grace period, escalates to `SIGKILL` if needed, reaps it,
//!   and exits.

#![cfg(target_os = "macos")]

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub(crate) const COMMAND: &str = "__guard-denial-log-relay";
const TERM_GRACE: Duration = Duration::from_millis(250);
const KILL_GRACE: Duration = Duration::from_millis(250);

/// Run the owner-bound `/usr/bin/log stream` relay until stdin closes or the
/// child exits on its own.
pub(crate) fn run(args: &[String]) -> i32 {
    if !args.is_empty() {
        return 2;
    }
    let mut child = match Command::new("/usr/bin/log")
        .args([
            "stream",
            "--style",
            "ndjson",
            "--predicate",
            crate::contained_denial_collector::PREDICATE,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return 1,
    };

    let child_pid = Arc::new(AtomicI32::new(i32::try_from(child.id()).unwrap_or(0)));
    let owner_closing = Arc::new(AtomicBool::new(false));
    let exited = Arc::new((Mutex::new(false), Condvar::new()));

    let reaper_pid = Arc::clone(&child_pid);
    let reaper_closing = Arc::clone(&owner_closing);
    let reaper_exited = Arc::clone(&exited);
    let _ = std::thread::Builder::new()
        .name("guard-denial-log-reaper".to_owned())
        .spawn(move || {
            let status = child.wait();
            reaper_pid.store(0, Ordering::SeqCst);
            let (lock, cvar) = &*reaper_exited;
            *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
            cvar.notify_all();
            if !reaper_closing.load(Ordering::SeqCst) {
                let code = status.ok().and_then(|s| s.code()).unwrap_or(1);
                std::process::exit(code);
            }
        });

    // Block in the kernel until the owner closes the liveness pipe or dies.
    let mut stdin = std::io::stdin().lock();
    let mut buf = [0u8; 64];
    loop {
        match stdin.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => continue,
        }
    }

    owner_closing.store(true, Ordering::SeqCst);
    terminate_and_reap(&child_pid, &exited);
    0
}

fn terminate_and_reap(child_pid: &AtomicI32, exited: &(Mutex<bool>, Condvar)) {
    let pid = child_pid.load(Ordering::SeqCst);
    if pid > 0 {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid),
            nix::sys::signal::Signal::SIGTERM,
        );
    }
    if wait_for_exit(exited, TERM_GRACE) {
        return;
    }
    let pid = child_pid.load(Ordering::SeqCst);
    if pid > 0 {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid),
            nix::sys::signal::Signal::SIGKILL,
        );
    }
    let _ = wait_for_exit(exited, KILL_GRACE);
}

fn wait_for_exit(exited: &(Mutex<bool>, Condvar), budget: Duration) -> bool {
    let (lock, cvar) = exited;
    let deadline = Instant::now() + budget;
    let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
    while !*done {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return false;
        };
        let (guard, result) = cvar
            .wait_timeout(done, remaining)
            .unwrap_or_else(|e| e.into_inner());
        done = guard;
        if result.timed_out() && !*done {
            return false;
        }
    }
    true
}
