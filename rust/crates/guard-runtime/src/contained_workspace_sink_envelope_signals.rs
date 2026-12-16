//! The stop signals of a session envelope's launcher: taken on a thread of
//! their own and passed on to the harness, or to the VM manager's shell for
//! the strict provider.
#![cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]

use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;

/// `SIGINT` and `SIGTERM`, blocked in the calling thread and so in every
/// thread it starts, and taken on a thread of their own. Called before the
/// session starts any other thread, so neither signal can stop the launcher
/// before it forwards the signal to the harness and runs the final sync.
/// Once the harness runs, the signal thread passes each signal straight on,
/// so a stop never waits for a sync in progress.
pub(super) fn take_stop_signals() -> Arc<StopSignals> {
    use nix::sys::signal::{SigSet, Signal};
    let received = Arc::new(StopSignals::default());
    let mut set = SigSet::empty();
    set.add(Signal::SIGINT);
    set.add(Signal::SIGTERM);
    if set.thread_block().is_ok() {
        let shared = Arc::clone(&received);
        let _ = std::thread::Builder::new()
            .name("envelope-signals".to_owned())
            .spawn(move || {
                while let Ok(signal) = set.wait() {
                    deliver(&shared, signal as i32);
                }
            });
    }
    received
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

/// Pass a stop signal the launcher received on to the harness.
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
