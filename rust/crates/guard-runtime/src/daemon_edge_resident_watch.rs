//! Replaces this Guard home's resident when it stops working, without waiting
//! for a person to run a repair.
//!
//! A frozen resident holds the owner lock that a replacement needs, so every
//! hook is refused and no restart of the daemon or its publishers helps. This
//! asks the resident for its health on a slow timer and ends one that stayed
//! silent, or whose workers are all stuck, then starts another the way the
//! daemon does when it starts. It allows nothing: hooks stay refused until the
//! new resident has the policy.

use std::path::Path;
use std::time::Duration;

use crate::managed_resident_recover::{recover, Action, Recovery};

const INTERVAL: Duration = Duration::from_secs(30);

pub(super) fn start(home: &Path) {
    if super::resident_prewarm::ephemeral_home(home) {
        return;
    }
    let home = home.to_path_buf();
    let _ = std::thread::Builder::new()
        .name("daemon-resident-watch".to_owned())
        .spawn(move || {
            let mut failure = None;
            loop {
                std::thread::sleep(INTERVAL);
                check(&home, &mut failure);
            }
        });
}

/// One check. `failure` is the last one journaled, so a resident that cannot be
/// ended is on record once rather than on every pass.
fn check(home: &Path, failure: &mut Option<String>) {
    let state = home.join(super::resident_prewarm::RESIDENT_STATE_DIRECTORY);
    // Looking must not create the resident's folders.
    if !state.is_dir() {
        return;
    }
    let Ok(recovery) = recover(&state, Action::Watch) else {
        return;
    };
    if recovery.stopped {
        super::resident_prewarm::prewarm_resident(home);
    }
    let repeated = recovery.stop_error.is_some() && recovery.stop_error == *failure;
    failure.clone_from(&recovery.stop_error);
    if repeated {
        return;
    }
    if let Some((event, reason)) = outcome(&recovery) {
        super::super::lifecycle::record(home, event, Some(reason), None, None);
    }
}

/// What to journal, when the check did or tried to do something.
fn outcome(recovery: &Recovery) -> Option<(&'static str, &str)> {
    if recovery.stopped {
        return Some(("resident_replaced", recovery.state));
    }
    recovery
        .stop_error
        .as_deref()
        .map(|error| ("resident_not_replaced", error))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recovery(state: &'static str, stopped: bool, error: Option<&str>) -> Recovery {
        Recovery {
            state,
            stuck_workers: 0,
            workers: 0,
            stopped,
            stop_error: error.map(str::to_owned),
        }
    }

    #[test]
    fn only_a_resident_it_acted_on_is_journaled() {
        for state in ["absent", "serving", "unanswered", "stuck"] {
            assert_eq!(outcome(&recovery(state, false, None)), None);
        }
        assert_eq!(
            outcome(&recovery("unresponsive", true, None)),
            Some(("resident_replaced", "unresponsive"))
        );
        assert_eq!(
            outcome(&recovery("unresponsive", false, Some("still_there"))),
            Some(("resident_not_replaced", "still_there"))
        );
    }

    #[test]
    fn a_check_does_not_create_the_state_folder() {
        let home = tempfile::tempdir().unwrap();
        check(home.path(), &mut None);
        assert!(!home.path().join("native-runtime").exists());
    }
}
