//! Finding and ending the processes one run's box holds, whatever process
//! group or session they moved to.
//!
//! A sandboxed command runs in its own session, and killing that session's
//! process group ends every process that stayed in it. A process that called
//! `setsid` or `setpgid` left the group and would outlive the run, still in
//! the box, still able to write to the workspace after the call returned.
//!
//! The box itself names its members. The run's profile allows reading one
//! file (the marker) and denies reading another (the sentinel), both in a
//! directory the box cannot write. `sandbox_check` answers from a process's
//! own profile, so a process allows the marker and denies the sentinel only
//! when it carries this run's profile: an unsandboxed process allows both,
//! and any other profile, another run's included, cannot name this run's
//! marker and denies it with the sentinel or allows both.
//!
//! A path check answers "denied" for a path that does not exist, so a
//! missing sentinel would make every unsandboxed process look like a member.
//! Each pass therefore asks about this process first and after: it has no
//! box, so it must allow the sentinel, and a pass that sees otherwise ends
//! nothing.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

extern "C" {
    fn sandbox_check(pid: c_int, operation: *const c_char, filter: c_int, ...) -> c_int;
}

const SANDBOX_FILTER_PATH: c_int = 1;
const SANDBOX_CHECK_NO_REPORT: c_int = 0x4000_0000;
/// `PROC_UID_ONLY` from `<sys/proc_info.h>`: list the processes of one user.
const PROC_UID_ONLY: u32 = 4;
/// Passes before giving up on a box that keeps starting processes; the
/// launcher's process ceiling bounds how many each pass can find.
const PASSES: usize = 8;
const OPERATION: &CStr = c"file-read-data";

/// The marker and sentinel paths of one run, as `sandbox_check` takes them.
pub struct BoxMarks {
    marker: CString,
    sentinel: CString,
}

impl BoxMarks {
    /// `None` for a path with an interior NUL.
    pub fn new(marker: &Path, sentinel: &Path) -> Option<Self> {
        Some(Self {
            marker: CString::new(marker.as_os_str().as_bytes()).ok()?,
            sentinel: CString::new(sentinel.as_os_str().as_bytes()).ok()?,
        })
    }

    fn answer(pid: c_int, path: &CStr) -> c_int {
        // SAFETY: both strings are NUL-terminated and outlive the call; the
        // path filter takes exactly one C string.
        unsafe {
            sandbox_check(
                pid,
                OPERATION.as_ptr(),
                SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT,
                path.as_ptr(),
            )
        }
    }

    /// Whether `pid` carries this run's profile.
    pub fn holds(&self, pid: c_int) -> bool {
        Self::answer(pid, &self.marker) == 0 && Self::answer(pid, &self.sentinel) == 1
    }

    /// Whether a member check can be trusted now: this process has no box,
    /// so it must allow both paths.
    fn trusted(&self) -> bool {
        let own = own_pid();
        Self::answer(own, &self.marker) == 0 && Self::answer(own, &self.sentinel) == 0
    }

    /// The processes of this user that carry this run's profile. Empty when
    /// the check cannot be trusted.
    pub fn members(&self) -> Vec<c_int> {
        if !self.trusted() {
            return Vec::new();
        }
        let own = own_pid();
        let found: Vec<c_int> = user_pids()
            .into_iter()
            .filter(|pid| *pid > 1 && *pid != own && self.holds(*pid))
            .collect();
        if self.trusted() {
            found
        } else {
            Vec::new()
        }
    }

    /// Kill every process this run's box still holds. The number killed.
    pub fn end_all(&self) -> usize {
        let mut ended = 0;
        for _ in 0..PASSES {
            let members = self.members();
            if members.is_empty() {
                break;
            }
            for pid in members {
                // SAFETY: `kill` takes a pid and a signal number and touches
                // no memory.
                if unsafe { libc::kill(pid, libc::SIGKILL) } == 0 {
                    ended += 1;
                }
            }
        }
        ended
    }
}

fn own_pid() -> c_int {
    c_int::try_from(std::process::id()).unwrap_or(-1)
}

/// The pids of this user's processes.
fn user_pids() -> Vec<c_int> {
    // SAFETY: `geteuid` cannot fail and touches no memory.
    let uid = unsafe { libc::geteuid() };
    // Room for twice the processes the first count saw, so a few started in
    // between still fit.
    // SAFETY: a null buffer asks only for the size needed.
    let needed = unsafe { libc::proc_listpids(PROC_UID_ONLY, uid, std::ptr::null_mut(), 0) };
    let Ok(needed) = usize::try_from(needed) else {
        return Vec::new();
    };
    let slots = (needed / std::mem::size_of::<c_int>()).max(64) * 2;
    let mut pids: Vec<c_int> = vec![0; slots];
    let Ok(bytes) = c_int::try_from(slots * std::mem::size_of::<c_int>()) else {
        return Vec::new();
    };
    // SAFETY: the buffer is writable for the byte length passed.
    let written = unsafe {
        libc::proc_listpids(
            PROC_UID_ONLY,
            uid,
            pids.as_mut_ptr().cast::<c_void>(),
            bytes,
        )
    };
    let Ok(written) = usize::try_from(written) else {
        return Vec::new();
    };
    pids.truncate(written / std::mem::size_of::<c_int>());
    pids.retain(|pid| *pid > 0);
    pids
}

#[cfg(test)]
#[path = "box_members_tests.rs"]
mod tests;
