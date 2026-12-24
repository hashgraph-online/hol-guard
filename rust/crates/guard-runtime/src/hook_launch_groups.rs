//! Lets a client recover from a launcher that stopped answering.
//!
//! The launcher contains its child, so a client that has to kill the launcher
//! would otherwise never learn whether that child is still running, and could
//! only refuse every later launch until its own process restarts. An announced
//! launch closes that gap: the launcher says it is about to start a child
//! before it does, then names the child's process group. A client that never
//! saw the first line knows nothing started; one that saw the second can have
//! the group stopped here and confirmed gone.

use std::io::Write;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};

/// How long one check waits for a stopped group to disappear.
const STOP_WINDOW: Duration = Duration::from_millis(400);
const STOP_POLL: Duration = Duration::from_millis(10);

/// The process group of a child whose launcher is gone.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LostGroup {
    pid: u32,
    /// When the group's leader started, so a reused id is never signalled.
    marker: Option<String>,
}

fn announce(line: &Value) {
    let mut out = std::io::stdout();
    let _ = writeln!(out, "{line}").and_then(|()| out.flush());
}

/// Written before the child exists.
pub(crate) fn announce_starting() {
    announce(&json!({ "launch": "starting" }));
}

/// Written as soon as the child exists.
pub(crate) fn announce_started(pid: u32) {
    let marker = crate::resident_process_identity::process_start_marker(pid).ok();
    announce(&json!({ "launch": "started", "pid": pid, "marker": marker }));
}

/// Stops each group and returns the ids confirmed gone.
pub(crate) fn stop_lost(groups: &[LostGroup]) -> Vec<u32> {
    let mut left: Vec<&LostGroup> = groups.iter().collect();
    let mut gone = Vec::new();
    let until = Instant::now() + STOP_WINDOW;
    loop {
        left.retain(|group| {
            let ended = stop_group(group);
            if ended {
                gone.push(group.pid);
            }
            !ended
        });
        if left.is_empty() || Instant::now() >= until {
            return gone;
        }
        std::thread::sleep(STOP_POLL);
    }
}

/// Signals the group once more; `true` only when it no longer exists.
#[cfg(unix)]
fn stop_group(group: &LostGroup) -> bool {
    use nix::errno::Errno;
    use nix::sys::signal::{kill, Signal};
    use nix::unistd::{getpgrp, Pid};

    let Ok(id) = i32::try_from(group.pid) else {
        return false;
    };
    // `kill(-1)` reaches every process and `kill(0)` the caller's own group.
    if id <= 1 || id == getpgrp().as_raw() {
        return false;
    }
    let members = Pid::from_raw(-id);
    if kill(members, None) == Err(Errno::ESRCH) {
        return true;
    }
    match crate::resident_process_identity::process_start_marker(group.pid) {
        // The id cannot be reused while its group still has a member, so a
        // different process under it means the original group ended.
        Ok(found) if group.marker.as_ref().is_some_and(|marker| *marker != found) => return true,
        // Nothing proves this running leader is the one that was launched.
        Ok(_) if group.marker.is_none() => return false,
        _ => {}
    }
    kill(members, Signal::SIGKILL) == Err(Errno::ESRCH)
}

/// The launcher's Job Object ends its members when the launcher exits, so a
/// Windows client never has a group left to stop.
#[cfg(not(unix))]
fn stop_group(_: &LostGroup) -> bool {
    false
}

#[cfg(all(test, unix))]
#[path = "hook_launch_groups_tests.rs"]
mod tests;
