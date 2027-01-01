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

use crate::hook_launch_sessions::{stop_session, LostSession};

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

/// Set on the launcher alone to ask for the launch lines. It is not a request
/// field because an earlier runtime refuses a request with one it does not know.
pub(crate) const ANNOUNCE_VARIABLE: &str = "HOL_GUARD_HOOK_LAUNCH_ANNOUNCE";
const STARTING: &str = "starting";
const STARTED: &str = "started";

pub(crate) fn probe_group(exited: bool, job: bool, named: bool) -> bool {
    exited && !job && named
}

pub(crate) fn probe_session(exited: bool, eof: bool, leader: bool) -> bool {
    exited && eof && leader
}

/// The launcher may already be dead when the client needs these rules.
/// Silence proves nothing until this exact executable confirms it announces.
/// A named child dies with a Windows job only when it cannot break away.
pub(crate) fn trace_plan() -> Value {
    fn route(keys: &[&str], select: fn(&Value) -> &'static str) -> Value {
        let fields: Vec<_> = keys.iter().map(|key| (*key, json!([true]))).collect();
        crate::resident_hook_handoff::project_routes(&fields, &mut json!({}), select)
    }

    let job = route(&["$windows", "$kill", "$breakaway"], |facts| {
        if facts["$windows"] == true && facts["$kill"] == true && facts["$breakaway"] != true {
            "held"
        } else {
            "detached"
        }
    });
    let settled = route(
        &[
            "$exited",
            "$eof",
            "$starting",
            "$job",
            "$named",
            "$announces",
        ],
        |facts| {
            if facts["$exited"] != true || facts["$eof"] != true {
                return "no";
            }
            let ended = if facts["$starting"] == true {
                facts["$job"] == true && facts["$named"] == true
            } else {
                facts["$announces"] == true
            };
            if ended {
                "yes"
            } else {
                "no"
            }
        },
    );
    let group = route(&["$exited", "$job", "$named"], |facts| {
        if probe_group(
            facts["$exited"] == true,
            facts["$job"] == true,
            facts["$named"] == true,
        ) {
            "yes"
        } else {
            "no"
        }
    });
    let session = route(&["$exited", "$eof", "$leader"], |facts| {
        if probe_session(
            facts["$exited"] == true,
            facts["$eof"] == true,
            facts["$leader"] == true,
        ) {
            "yes"
        } else {
            "no"
        }
    });
    let track = route(&["$named", "$process", "$survivors"], |facts| {
        if facts["$named"] == true || (facts["$process"] == true && facts["$survivors"] != true) {
            "trace"
        } else {
            "pids"
        }
    });
    json!({
        "variable": ANNOUNCE_VARIABLE, "line_limit": 512,
        "starting": STARTING, "started": STARTED,
        "job": job, "settled": settled, "group": group, "session": session, "track": track,
    })
}

pub(crate) fn announcing() -> bool {
    std::env::var_os(ANNOUNCE_VARIABLE).is_some_and(|value| value == "1")
}

fn announce(line: &Value) -> std::io::Result<()> {
    let mut out = std::io::stdout();
    writeln!(out, "{line}").and_then(|()| out.flush())
}

/// Written before the child exists. The child must not start when this fails:
/// a client that never saw the line takes it as proof that nothing did.
pub(crate) fn announce_starting() -> std::io::Result<()> {
    announce(&json!({ "launch": STARTING }))
}

/// Written as soon as the child exists. Without it the client still knows a
/// child was started, and settles it by the launcher's session
/// (`hook_launch_sessions`).
pub(crate) fn announce_started(pid: u32) {
    let marker = crate::resident_process_identity::process_start_marker(pid).ok();
    let _ = announce(&json!({ "launch": STARTED, "pid": pid, "marker": marker }));
}

/// Stops the groups and the sessions of lost launches and returns the ids of
/// each confirmed gone. Both share one window and are looked at in turn, so a
/// group that cannot be confirmed leaves its session time to settle.
pub(crate) fn stop_lost(groups: &[LostGroup], sessions: &[LostSession]) -> (Vec<u32>, Vec<u32>) {
    // Older clients can send several launch identities for the same ID.
    // The reply has room only for IDs. Confirm each identity independently
    // and acknowledge an ID only once all its entries have settled.
    let until = Instant::now() + STOP_WINDOW;
    let mut pending_groups = groups.to_vec();
    let mut pending_sessions = sessions.to_vec();
    loop {
        pending_groups.retain(|group| !stop_group(group));
        pending_sessions.retain(|session| !stop_session(*session));
        if (pending_groups.is_empty() && pending_sessions.is_empty()) || Instant::now() >= until {
            break;
        }
        std::thread::sleep(STOP_POLL);
    }
    (
        confirmed_ids(groups, &pending_groups, |group| group.pid),
        confirmed_ids(sessions, &pending_sessions, |session| session.id),
    )
}

fn confirmed_ids<T>(all: &[T], pending: &[T], id: fn(&T) -> u32) -> Vec<u32> {
    let mut excluded: std::collections::BTreeSet<_> = pending.iter().map(id).collect();
    all.iter()
        .map(id)
        .filter(|pid| excluded.insert(*pid))
        .collect()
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
    // Only a leader proven to be the launched one is signalled. Without that
    // proof the group may belong to someone else, so it stays unconfirmed.
    // No system call signals a group and checks its leader in one step: a pidfd
    // holds a process, not a group. What is left is the leader ending, its
    // group emptying and a new group taking the same id between the next two
    // calls.
    let found = crate::resident_process_identity::process_start_marker(group.pid);
    match (group.marker.as_ref(), found) {
        (Some(marker), Ok(found)) if *marker == found => {
            kill(members, Signal::SIGKILL) == Err(Errno::ESRCH)
        }
        // The id cannot be reused while its group still has a member, so a
        // different process under it means the original group ended.
        (Some(_), Ok(_)) => true,
        _ => false,
    }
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
