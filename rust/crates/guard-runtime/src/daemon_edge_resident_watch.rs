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

use crate::managed_resident_recover::{recover, start_replacement, Action, Recovery};

const INTERVAL: Duration = Duration::from_secs(30);
/// Attempts before leaving the start to the next hook.
const START_ATTEMPTS: u32 = 5;
const NOT_STARTED: &str = "replacement_did_not_start";

pub(super) fn start(home: &Path) {
    if super::resident_prewarm::ephemeral_home(home) {
        return;
    }
    let home = home.to_path_buf();
    let _ = std::thread::Builder::new()
        .name("daemon-resident-watch".to_owned())
        .spawn(move || {
            let mut watch = Watch::default();
            loop {
                std::thread::sleep(INTERVAL);
                check(&home, &mut watch);
            }
        });
}

/// What one check leaves for the next.
#[derive(Default)]
struct Watch {
    /// The last failed stop journaled, so a resident that cannot be ended is on
    /// record once rather than on every pass.
    failure: Option<String>,
    /// Why the last resident was ended, and the starts tried since, until a
    /// replacement answers.
    pending: Option<(&'static str, u32)>,
}

fn check(home: &Path, watch: &mut Watch) {
    let state = home.join(super::resident_prewarm::RESIDENT_STATE_DIRECTORY);
    // Looking must not create the resident's folders.
    if !state.is_dir() {
        return;
    }
    let Ok(recovery) = recover(&state, Action::Watch) else {
        return;
    };
    let record = |event, reason| {
        super::super::lifecycle::record(home, event, Some(reason), None, None);
    };
    if let Some(error) = watch.new_failure(&recovery) {
        record("resident_not_replaced", error);
    }
    let serving = watch.needs_start(&recovery).then(|| {
        // The prewarm keeps it up for a while; the request proves it answers.
        super::resident_prewarm::prewarm_resident(home);
        start_replacement(&state).is_ok()
    });
    if let Some((event, reason)) = watch.settle(serving.unwrap_or(recovery.state == "serving")) {
        record(event, reason);
    }
}

impl Watch {
    /// The reason a stop failed, when it was not the last one journaled.
    fn new_failure<'a>(&mut self, recovery: &'a Recovery) -> Option<&'a str> {
        let repeated = recovery.stop_error == self.failure;
        self.failure.clone_from(&recovery.stop_error);
        recovery.stop_error.as_deref().filter(|_| !repeated)
    }

    /// Whether to start a resident now, counting the attempt: this check ended
    /// one, or an earlier check did and there is still none. A stop that failed
    /// may have ended it all the same, so that is owed a replacement too.
    fn needs_start(&mut self, recovery: &Recovery) -> bool {
        if recovery.stopped {
            self.pending = Some((recovery.state, 0));
        } else if recovery.stop_error.is_some() {
            self.pending.get_or_insert((recovery.state, 0));
        }
        // A failed start can leave a record of a process that is gone, which
        // reads as unanswered. A start joins a resident that is there after all.
        let missing = recovery.stopped || matches!(recovery.state, "absent" | "unanswered");
        match self.pending.as_mut().filter(|_| missing) {
            Some((_, attempts)) => {
                *attempts += 1;
                true
            }
            None => false,
        }
    }

    /// What to journal about a replacement still owed, if that is settled now.
    fn settle(&mut self, serving: bool) -> Option<(&'static str, &'static str)> {
        let (reason, attempts) = self.pending?;
        if serving && attempts == 0 {
            // The stop failed and the resident came back by itself.
            self.pending = None;
            return None;
        }
        let outcome = if serving {
            ("resident_replaced", reason)
        } else if attempts >= START_ATTEMPTS {
            ("resident_not_replaced", NOT_STARTED)
        } else {
            return None;
        };
        self.pending = None;
        Some(outcome)
    }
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
            start_error: None,
        }
    }

    #[test]
    fn a_resident_it_did_not_end_is_not_started_or_journaled() {
        let mut watch = Watch::default();
        for state in ["absent", "serving", "unanswered", "stuck"] {
            let found = recovery(state, false, None);
            assert_eq!(watch.new_failure(&found), None);
            assert!(!watch.needs_start(&found), "{state}");
            assert_eq!(watch.settle(state == "serving"), None);
        }
    }

    #[test]
    fn a_replacement_is_journaled_once_it_serves() {
        let mut watch = Watch::default();
        assert!(watch.needs_start(&recovery("unresponsive", true, None)));
        assert_eq!(watch.settle(false), None);
        assert!(watch.needs_start(&recovery("absent", false, None)));
        let replaced = Some(("resident_replaced", "unresponsive"));
        assert_eq!(watch.settle(true), replaced);
        assert!(!watch.needs_start(&recovery("absent", false, None)));
        assert_eq!(watch.settle(true), None);
    }

    #[test]
    fn a_replacement_that_never_starts_is_given_up_and_journaled_once() {
        let mut watch = Watch::default();
        assert!(watch.needs_start(&recovery("stuck", true, None)));
        for _ in 1..START_ATTEMPTS {
            assert_eq!(watch.settle(false), None);
            assert!(watch.needs_start(&recovery("absent", false, None)));
        }
        let gave_up = Some(("resident_not_replaced", NOT_STARTED));
        assert_eq!(watch.settle(false), gave_up);
        assert!(!watch.needs_start(&recovery("absent", false, None)));
    }

    #[test]
    fn an_owed_replacement_that_left_only_a_record_is_still_bounded() {
        let mut watch = Watch::default();
        assert!(watch.needs_start(&recovery("unresponsive", true, None)));
        for _ in 1..START_ATTEMPTS {
            assert_eq!(watch.settle(false), None);
            assert!(watch.needs_start(&recovery("unanswered", false, None)));
        }
        let gave_up = Some(("resident_not_replaced", NOT_STARTED));
        assert_eq!(watch.settle(false), gave_up);
    }

    #[test]
    fn a_repeated_stop_failure_is_journaled_once() {
        let mut watch = Watch::default();
        let failed = recovery("unresponsive", false, Some("still_there"));
        assert_eq!(watch.new_failure(&failed), Some("still_there"));
        assert_eq!(watch.new_failure(&failed), None);
        assert!(!watch.needs_start(&failed));
    }

    #[test]
    fn a_failed_stop_that_ended_the_resident_still_gets_a_replacement() {
        let mut watch = Watch::default();
        let failed = recovery("unresponsive", false, Some("supervisor_left"));
        assert!(!watch.needs_start(&failed));
        assert_eq!(watch.settle(false), None);
        assert!(watch.needs_start(&recovery("absent", false, None)));
        let replaced = Some(("resident_replaced", "unresponsive"));
        assert_eq!(watch.settle(true), replaced);
    }

    #[test]
    fn a_failed_stop_keeps_the_starts_already_counted() {
        let mut watch = Watch::default();
        assert!(watch.needs_start(&recovery("unresponsive", true, None)));
        assert_eq!(watch.settle(false), None);
        assert!(!watch.needs_start(&recovery("unresponsive", false, Some("busy"))));
        let replaced = Some(("resident_replaced", "unresponsive"));
        assert_eq!(watch.settle(true), replaced);
    }

    #[test]
    fn a_resident_that_came_back_after_a_failed_stop_was_not_replaced() {
        let mut watch = Watch::default();
        assert!(!watch.needs_start(&recovery("unresponsive", false, Some("busy"))));
        assert!(!watch.needs_start(&recovery("serving", false, None)));
        assert_eq!(watch.settle(true), None);
        assert!(!watch.needs_start(&recovery("absent", false, None)));
    }

    #[test]
    fn a_check_does_not_create_the_state_folder() {
        let home = tempfile::tempdir().unwrap();
        check(home.path(), &mut Watch::default());
        assert!(!home.path().join("native-runtime").exists());
    }
}
