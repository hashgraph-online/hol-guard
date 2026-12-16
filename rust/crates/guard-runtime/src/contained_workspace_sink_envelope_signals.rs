//! The stop signals of a session envelope's launcher: taken on a thread of
//! their own and passed on to the harness, or to the VM manager's shell for
//! the strict provider.
#![cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]

use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;

use crate::contained_workspace_sink::{unavailable, Outcome};

/// `SIGINT` and `SIGTERM`, blocked in the calling thread and so in every
/// thread it starts, and taken on a thread of their own. Called before the
/// session starts any other thread, so neither signal can stop the launcher
/// before it forwards the signal to the harness and runs the final sync.
/// Once the harness runs, the signal thread passes each signal straight on,
/// so a stop never waits for a sync in progress.
pub(super) fn take_stop_signals() -> Outcome<Arc<StopSignals>> {
    use nix::sys::signal::{SigSet, Signal};
    let received = Arc::new(StopSignals::default());
    let mut set = SigSet::empty();
    set.add(Signal::SIGINT);
    set.add(Signal::SIGTERM);
    let mut previous = SigSet::empty();
    nix::sys::signal::pthread_sigmask(
        nix::sys::signal::SigmaskHow::SIG_BLOCK,
        Some(&set),
        Some(&mut previous),
    )
    .map_err(|_| unavailable("stop_signals"))?;
    let shared = Arc::clone(&received);
    let started = std::thread::Builder::new()
        .name("envelope-signals".to_owned())
        .spawn(move || {
            while let Ok(signal) = set.wait() {
                deliver(&shared, signal as i32);
            }
        });
    if started.is_err() {
        // With no thread to take them, the signals must not stay blocked.
        let _ = previous.thread_set_mask();
        return Err(unavailable("stop_signals"));
    }
    Ok(received)
}

/// Stop signals the launcher took, and the harness they go to.
#[derive(Default)]
pub(super) struct StopSignals {
    /// A signal taken before the harness started, forwarded once it does.
    pub(super) received: AtomicI32,
    /// The harness's process id while it runs, and 0 otherwise.
    pub(super) child: AtomicI32,
}

/// Send `signal` to the running harness, or keep it for the harness about
/// to start.
pub(super) fn deliver(stop: &StopSignals, signal: i32) {
    stop.received.store(signal, Ordering::SeqCst);
    let child = stop.child.load(Ordering::SeqCst);
    if let Ok(child) = u32::try_from(child) {
        if child > 0 {
            forward_stop(&stop.received, child);
        }
    }
}

/// Pass a stop signal the launcher received on to the VM manager's shell,
/// which passes it into the VM.
#[cfg(not(target_os = "linux"))]
pub(super) fn forward_stop(received: &AtomicI32, child: u32) {
    let signal = received.swap(0, Ordering::SeqCst);
    let (Ok(signal), Ok(pid)) = (
        nix::sys::signal::Signal::try_from(signal),
        i32::try_from(child),
    ) else {
        return;
    };
    let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), signal);
}

#[cfg(target_os = "linux")]
/// Pass a stop signal the launcher received on to the harness.
///
/// `child` is the sandbox backend. Its own child is the sandbox's init,
/// which passes no signal on, and the backend ends on one and takes the
/// harness down with a kill. So the signal goes to every process below the
/// sandbox's init instead, as a terminal's stop goes to its whole
/// foreground group. Until the harness has started, the signal is kept for
/// the next attempt.
pub(super) fn forward_stop(received: &AtomicI32, child: u32) {
    let signal = received.swap(0, Ordering::SeqCst);
    let (Ok(stop), Ok(pid)) = (
        nix::sys::signal::Signal::try_from(signal),
        i32::try_from(child),
    ) else {
        return;
    };
    let inside = below_init(pid);
    if inside.is_empty() {
        let _ = received.compare_exchange(0, signal, Ordering::SeqCst, Ordering::SeqCst);
        return;
    }
    for pid in inside {
        let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), stop);
    }
}

#[cfg(target_os = "linux")]
/// The processes two or more generations below `backend`.
fn below_init(backend: i32) -> Vec<i32> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let parents: Vec<(i32, i32)> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
        .filter_map(|pid| {
            let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
            // The name in parentheses may hold spaces or bytes that are not
            // UTF-8; the parent follows the state after its closing
            // parenthesis, and only that field is decoded.
            let rest = &stat[stat.iter().rposition(|&byte| byte == b')')? + 1..];
            let field = rest
                .split(u8::is_ascii_whitespace)
                .filter(|part| !part.is_empty())
                .nth(1)?;
            let parent = std::str::from_utf8(field).ok()?.parse().ok()?;
            Some((pid, parent))
        })
        .collect();
    let mut level: Vec<i32> = vec![backend];
    let mut found = Vec::new();
    for depth in 0.. {
        level = parents
            .iter()
            .filter(|(_, parent)| level.contains(parent))
            .map(|(pid, _)| *pid)
            .collect();
        if level.is_empty() {
            break;
        }
        if depth >= 1 {
            found.extend(&level);
        }
    }
    found
}
