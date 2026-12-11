//! Stop the daemon generation recorded for one Guard home.

use std::time::Duration;

use serde_json::{json, Value};

use super::{
    host::{self, Caller},
    records,
    retire::{self, Deadline},
};

pub(crate) const FEATURE: &str = "native-daemon-stop-v1";

pub(super) fn stop(caller: &Caller, deadline: Deadline) -> Value {
    let home = &caller.guard_home;
    let state = records::load_state_unverified(home);
    let pid = state.as_ref().and_then(|state| state.get("pid"));
    let stopped = pid
        .and_then(Value::as_i64)
        .filter(|pid| *pid > 0)
        .is_some_and(|pid| stop_pid(caller, pid, deadline));
    let _cleared = records::clear_observed_state(home, state.as_ref());
    #[cfg(windows)]
    if stopped && _cleared {
        crate::windows_private_state::prune_stopped_ack_for_home(
            home,
            deadline.remaining().unwrap_or(Duration::from_secs(8)),
        );
    }
    let mut result = json!({"stopped": stopped, "running": false});
    if let Some(pid) = pid.filter(|pid| !pid.is_null()) {
        result["pid"] = pid.clone();
    }
    result
}

fn stop_pid(caller: &Caller, pid: i64, deadline: Deadline) -> bool {
    if deadline.passed() || !host::pid_is_running(pid) {
        return false;
    }
    let Some(identity) = retire::identity_for_retirement(pid) else {
        return false;
    };
    let creation_time = host::windows_creation_time(pid);
    if host::command_identity(caller, pid, Some(&caller.guard_home)) != Some(true)
        || deadline.passed()
        || retire::identity_for_retirement(pid).as_ref() != Some(&identity)
    {
        return false;
    }
    if host::nt() {
        let wait = deadline
            .remaining()
            .unwrap_or(Duration::from_secs(2))
            .min(Duration::from_secs(2));
        creation_time.is_some_and(|creation_time| {
            host::windows_terminate_if_creation_time(pid, creation_time, Some(wait))
        })
    } else {
        host::signal(pid, false) == Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(home: &std::path::Path) -> Caller {
        Caller {
            guard_home: home.to_path_buf(),
            implicit_home: home.to_string_lossy().into_owned(),
            own_pid: i64::from(std::process::id()),
            parent_pid: 0,
            frozen_runtime: false,
            frozen_parent_trusted: false,
            executable_name: None,
        }
    }

    #[test]
    fn stop_clears_corrupt_state_without_claiming_a_signal() {
        let home = tempfile::tempdir().unwrap();
        let state = records::state_path(home.path());
        std::fs::write(&state, "{invalid").unwrap();

        assert_eq!(
            stop(&caller(home.path()), Deadline(None)),
            json!({"stopped": false, "running": false})
        );
        assert!(records::is_exact_tombstone(&state));
    }

    #[test]
    fn stop_preserves_state_published_after_the_original_read() {
        let home = tempfile::tempdir().unwrap();
        let path = records::state_path(home.path());
        std::fs::write(&path, br#"{"pid":123,"session_id":"first"}"#).unwrap();
        let observed = records::load_state_unverified(home.path()).unwrap();
        let replacement = br#"{"pid":456,"session_id":"replacement"}"#;
        std::fs::write(&path, replacement).unwrap();

        assert!(!records::clear_observed_state(home.path(), Some(&observed)));
        assert_eq!(std::fs::read(&path).unwrap(), replacement);
    }
}
