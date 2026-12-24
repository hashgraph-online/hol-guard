//! Finds a lost launcher's child when nothing names it.
//!
//! A launcher that dies between its two launch lines says that a child was
//! about to start and never which one. Its client starts every launcher as the
//! leader of a new session, and the child joins that session, so the session
//! still leads to it. The kernel does not hand out a process id that is in use
//! as a session id: while a member is left no other process can have the id,
//! and once another process has it, no member is left.

use std::time::{Duration, Instant};

use serde::Deserialize;

const STOP_POLL: Duration = Duration::from_millis(10);

/// The session of a launcher its client has already reaped.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LostSession {
    /// The launcher's process id, which is also the session's.
    id: u32,
    /// The child's process group, when the launcher named it. Members of
    /// another group left it on purpose and are not this launch's to stop.
    group: Option<u32>,
}

/// Stops what is left in each session and returns the ids confirmed empty.
/// Every session is looked at once even when `until` has passed.
pub(crate) fn stop_lost(sessions: &[LostSession], until: Instant) -> Vec<u32> {
    let mut left = sessions.to_vec();
    let mut ended = Vec::new();
    loop {
        left.retain(|session| {
            let empty = stop_session(*session);
            if empty {
                ended.push(session.id);
            }
            !empty
        });
        if left.is_empty() || Instant::now() >= until {
            return ended;
        }
        std::thread::sleep(STOP_POLL);
    }
}

/// Signals every member left; `true` only when there is none.
#[cfg(unix)]
fn stop_session(session: LostSession) -> bool {
    use nix::errno::Errno;
    use nix::sys::signal::{kill, Signal};
    use nix::unistd::{getsid, Pid};

    let (Ok(id), Ok(group)) = (
        i32::try_from(session.id),
        session.group.map(i32::try_from).transpose(),
    ) else {
        return false;
    };
    if id <= 1 || getsid(None).map_or(true, |own| own.as_raw() == id) {
        return false;
    }
    let id = Pid::from_raw(id);
    match kill(id, None) {
        Err(Errno::ESRCH) => {}
        // The launcher is gone, so this is a later process under its id.
        Ok(()) | Err(Errno::EPERM) => return true,
        Err(_) => return false,
    }
    // A member that starts another and ends during the first look hides both.
    for _ in 0..2 {
        let Some(members) = members(id, group.map(Pid::from_raw)) else {
            return false;
        };
        if !members.is_empty() {
            for member in members {
                let _ = kill(member, Signal::SIGKILL);
            }
            return false;
        }
    }
    true
}

/// The members of `session`, or of one of its groups; `None` when a process
/// cannot be told apart from a member.
#[cfg(unix)]
fn members(
    session: nix::unistd::Pid,
    group: Option<nix::unistd::Pid>,
) -> Option<Vec<nix::unistd::Pid>> {
    use nix::errno::Errno;
    use nix::unistd::{getpgid, getsid};

    let mut members = Vec::new();
    for pid in process_ids()? {
        match getsid(Some(pid)) {
            Ok(found) if found == session => {}
            Ok(_) | Err(Errno::ESRCH) => continue,
            Err(_) => return None,
        }
        match group.map(|group| (group, getpgid(Some(pid)))) {
            None => members.push(pid),
            Some((group, Ok(found))) if found == group => members.push(pid),
            Some((_, Ok(_) | Err(Errno::ESRCH))) => {}
            Some((_, Err(_))) => return None,
        }
    }
    Some(members)
}

#[cfg(target_os = "macos")]
fn process_ids() -> Option<Vec<nix::unistd::Pid>> {
    let found = libproc::processes::pids_by_type(libproc::processes::ProcFilter::All).ok()?;
    Some(checked(found.into_iter().map(i32::try_from)))
}

#[cfg(target_os = "linux")]
fn process_ids() -> Option<Vec<nix::unistd::Pid>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir("/proc").ok()? {
        names.push(entry.ok()?.file_name());
    }
    Some(checked(names.iter().map(|name| {
        name.to_str().unwrap_or_default().parse::<i32>()
    })))
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn process_ids() -> Option<Vec<nix::unistd::Pid>> {
    None
}

/// Leaves out what is not a process id; 0 would mean the caller itself.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn checked<E>(found: impl Iterator<Item = Result<i32, E>>) -> Vec<nix::unistd::Pid> {
    found
        .flatten()
        .filter(|pid| *pid > 1)
        .map(nix::unistd::Pid::from_raw)
        .collect()
}

/// A Windows launcher's Job Object ends its members with it.
#[cfg(not(unix))]
fn stop_session(_: LostSession) -> bool {
    false
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
#[path = "hook_launch_sessions_tests.rs"]
mod tests;
