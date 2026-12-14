//! Owner-bound macOS relay for `contained_denial_collector`.
//!
//! macOS has no `PR_SET_PDEATHSIG`, and `/usr/bin/log stream` does not exit
//! when its stdout pipe closes until it attempts to write a matching event.
//! When a resident or daemon exits without stopping the stream—or dies
//! abruptly from `SIGKILL`—a directly spawned `/usr/bin/log stream` is adopted
//! by `launchd` (`PPID 1`) and stays alive indefinitely.
//!
//! This internal subcommand ties one `/usr/bin/log stream` child to its owner
//! through a stdin liveness pipe using a single-threaded `kqueue` wait:
//! - `/usr/bin/log` inherits stdout directly (zero-copy event delivery).
//! - `kqueue` waits at zero CPU for either `EVFILT_READ` (EOF on stdin) or
//!   `EVFILT_PROC` (`NOTE_EXIT` on the `/usr/bin/log` child).
//! - Because this thread exclusively owns `Child`, it never signals a reaped
//!   or reused PID. On owner EOF it sends `SIGTERM`, waits up to `TERM_GRACE`,
//!   escalates to `SIGKILL` if needed, reaps the child, and exits.

#![cfg(target_os = "macos")]

use std::io::Read;
use std::os::fd::AsRawFd;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use nix::sys::event::{EventFilter, EventFlag, FilterFlag, KEvent, Kqueue};
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;

pub(crate) const COMMAND: &str = "__guard-denial-log-relay";
const TERM_GRACE: Duration = Duration::from_millis(250);
const POLL_STEP: Duration = Duration::from_millis(15);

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

    let Ok(kq) = Kqueue::new() else {
        terminate_and_reap(&mut child);
        return 1;
    };
    let stdin_fd = std::io::stdin().as_raw_fd() as usize;
    let child_ident = child.id() as usize;
    let changes = [
        KEvent::new(
            stdin_fd,
            EventFilter::EVFILT_READ,
            EventFlag::EV_ADD | EventFlag::EV_ENABLE,
            FilterFlag::empty(),
            0,
            0,
        ),
        KEvent::new(
            child_ident,
            EventFilter::EVFILT_PROC,
            EventFlag::EV_ADD | EventFlag::EV_ENABLE | EventFlag::EV_ONESHOT,
            FilterFlag::NOTE_EXIT,
            0,
            0,
        ),
    ];
    if kq.kevent(&changes, &mut [], None).is_err() {
        terminate_and_reap(&mut child);
        return 1;
    }

    let mut events = [KEvent::new(
        0,
        EventFilter::EVFILT_READ,
        EventFlag::empty(),
        FilterFlag::empty(),
        0,
        0,
    ); 4];
    let mut buf = [0u8; 64];
    let mut stdin = std::io::stdin().lock();

    loop {
        let count = match kq.kevent(&[], &mut events, None) {
            Ok(n) => n,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => {
                terminate_and_reap(&mut child);
                return 1;
            }
        };
        for event in &events[..count] {
            match event.filter() {
                Ok(EventFilter::EVFILT_PROC) => {
                    let code = child
                        .wait()
                        .ok()
                        .and_then(|status| status.code())
                        .unwrap_or(1);
                    return code;
                }
                Ok(EventFilter::EVFILT_READ) => {
                    if event.flags().contains(EventFlag::EV_EOF) && event.data() == 0 {
                        terminate_and_reap(&mut child);
                        return 0;
                    }
                    match stdin.read(&mut buf) {
                        Ok(0) | Err(_) => {
                            terminate_and_reap(&mut child);
                            return 0;
                        }
                        Ok(_) => {}
                    }
                }
                _ => {}
            }
        }
    }
}

fn terminate_and_reap(child: &mut Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    if let Ok(pid) = i32::try_from(child.id()) {
        if pid > 0 {
            let _ = kill(Pid::from_raw(pid), Signal::SIGTERM);
        }
    }
    let deadline = Instant::now() + TERM_GRACE;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => std::thread::sleep(POLL_STEP),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}
