//! Finds a lost launcher's child when nothing names it.
//!
//! A launcher that dies between its two launch lines says that a child was
//! about to start and never which one. Its client starts every launcher as the
//! leader of a new session, and the child joins that session, so the session
//! still leads to it. The kernel does not hand out a process id that is in use
//! as a session id: while a member is left no other process can have the id,
//! and once another process has it, no member is left.

use serde::Deserialize;

/// The session of a launcher its client has already reaped.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LostSession {
    /// The launcher's process id, which is also the session's.
    pub(crate) id: u32,
    /// The child's process group, when the launcher named it. Members of
    /// another group left it on purpose and are not this launch's to stop.
    group: Option<u32>,
}

/// Signals every member left; `true` only when there is none.
#[cfg(unix)]
pub(crate) fn stop_session(session: LostSession) -> bool {
    use nix::errno::Errno;
    use nix::sys::signal::kill;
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
    let of = Membership {
        session: Pid::from_raw(id),
        group: group.map(Pid::from_raw),
    };
    match kill(of.session, None) {
        Err(Errno::ESRCH) => {}
        // The launcher is gone, so this is a later process under its id.
        Ok(()) | Err(Errno::EPERM) => return true,
        Err(_) => return false,
    }
    let Some(first) = look(of) else {
        return false;
    };
    if first.stop_members(of) {
        return false;
    }
    let Some(second) = look(of) else {
        return false;
    };
    !second.stop_members(of) && second.proves_empty_after(&first)
}

/// What makes a process part of a lost launch.
#[cfg(unix)]
#[derive(Clone, Copy)]
struct Membership {
    session: nix::unistd::Pid,
    group: Option<nix::unistd::Pid>,
}

#[cfg(unix)]
impl Membership {
    fn holds(self, pid: nix::unistd::Pid) -> nix::Result<bool> {
        use nix::unistd::{getpgid, getsid};

        Ok(getsid(Some(pid))? == self.session
            && match self.group {
                Some(group) => getpgid(Some(pid))? == group,
                None => true,
            })
    }
}

/// One look at every process.
#[cfg(unix)]
#[derive(Default)]
struct Look {
    members: Vec<nix::unistd::Pid>,
    /// Listed, and ended before they could be asked where they belong.
    vanished: Vec<nix::unistd::Pid>,
}

#[cfg(unix)]
impl Look {
    fn stop_members(&self, of: Membership) -> bool {
        for member in &self.members {
            stop_member(*member, of);
        }
        !self.members.is_empty()
    }

    /// A process that vanished may have been a member that started another one
    /// after the list was made. Only those that had already ended before this
    /// look, such as one nobody has reaped, cannot have.
    fn proves_empty_after(&self, earlier: &Self) -> bool {
        self.members.is_empty()
            && self
                .vanished
                .iter()
                .all(|pid| earlier.vanished.contains(pid))
    }
}

/// `None` when a process cannot be told apart from a member.
#[cfg(unix)]
fn look(of: Membership) -> Option<Look> {
    let mut seen = Look::default();
    for pid in process_ids()? {
        match of.holds(pid) {
            Ok(true) => seen.members.push(pid),
            Ok(false) => {}
            Err(nix::errno::Errno::ESRCH) => seen.vanished.push(pid),
            Err(_) => return None,
        }
    }
    Some(seen)
}

/// Ends one member. The descriptor keeps naming the process it was opened for,
/// so a later process under the same id is never signalled. A kernel without
/// descriptors for processes leaves the member running and unconfirmed.
#[cfg(target_os = "linux")]
fn stop_member(member: nix::unistd::Pid, of: Membership) {
    use rustix::process::{pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal};

    let Some(process) =
        Pid::from_raw(member.as_raw()).and_then(|pid| pidfd_open(pid, PidfdFlags::empty()).ok())
    else {
        return;
    };
    if of.holds(member) == Ok(true) {
        let _ = pidfd_send_signal(&process, Signal::KILL);
    }
}

/// Ends one member. No call here names a process other than by its id, so the
/// membership is read again right before the signal. An id comes back only
/// after every other one was handed out, which leaves no practical window.
#[cfg(all(unix, not(target_os = "linux")))]
fn stop_member(member: nix::unistd::Pid, of: Membership) {
    use nix::sys::signal::{kill, Signal};

    if of.holds(member) == Ok(true) {
        let _ = kill(member, Signal::SIGKILL);
    }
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
pub(crate) fn stop_session(_: LostSession) -> bool {
    false
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
#[path = "hook_launch_sessions_tests.rs"]
mod tests;
