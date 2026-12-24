use super::*;

const POSTURE: Outcome<'static> =
    Outcome::Refused(Some("native_policy_snapshot_posture_commit_failed"));

/// Refuses once a second and returns the seconds at which a restart was due.
fn refuse(
    watch: &Watch,
    outcome: Outcome<'_>,
    start: Instant,
    seconds: std::ops::Range<u64>,
) -> Vec<u64> {
    seconds
        .filter(|at| watch.observe(outcome, start + Duration::from_secs(*at)))
        .collect()
}

#[test]
fn an_hour_of_refusals_restarts_the_publishers_without_anyone_asking() {
    let watch = Watch::default();
    // The first restart comes in under a minute, later ones back off.
    assert_eq!(
        refuse(&watch, POSTURE, Instant::now(), 0..3_600),
        [45, 165, 405, 885, 1_845]
    );
}

#[test]
fn any_ready_hook_ends_the_run() {
    let watch = Watch::default();
    let start = Instant::now();
    assert!(refuse(&watch, POSTURE, start, 0..44).is_empty());
    assert!(!watch.observe(Outcome::Ready, start + Duration::from_secs(44)));
    assert!(refuse(&watch, POSTURE, start, 45..89).is_empty());
    // Three refusals in a burst are not a stuck Guard; three that lasted are.
    let state = |at| watch.health(start + Duration::from_secs(at))["state"].clone();
    assert_eq!(state(89), "retrying");
    assert_eq!(state(90), "stuck");
}

#[test]
fn two_refusals_far_apart_are_not_a_stuck_guard() {
    let watch = Watch::default();
    let start = Instant::now();
    assert!(!watch.observe(POSTURE, start));
    assert!(!watch.observe(POSTURE, start + Duration::from_secs(600)));
    assert!(watch.observe(POSTURE, start + Duration::from_secs(601)));
}

#[test]
fn hooks_that_only_ran_out_of_time_wait_longer() {
    let watch = Watch::default();
    assert_eq!(
        refuse(&watch, Outcome::Unanswered, Instant::now(), 0..200),
        [120]
    );
}

#[test]
fn a_restart_cannot_fix_files_that_disagree() {
    let watch = Watch::default();
    let mismatch = Outcome::Refused(Some(NEEDS_REINSTALL));
    assert!(refuse(&watch, mismatch, Instant::now(), 0..3_600).is_empty());
}

#[test]
fn an_earlier_file_mismatch_does_not_hold_back_a_later_fault() {
    let mismatch = Outcome::Refused(Some(NEEDS_REINSTALL));
    for later in [Outcome::Refused(None), Outcome::Unanswered] {
        let watch = Watch::default();
        let start = Instant::now();
        assert!(!watch.observe(mismatch, start));
        assert_eq!(refuse(&watch, later, start, 1..150), [121]);
    }
}

#[test]
fn a_run_of_file_mismatches_is_not_counted_once_the_files_agree() {
    let mismatch = Outcome::Refused(Some(NEEDS_REINSTALL));
    // Each later fault waits its own full time, however long the mismatch was.
    for (later, due) in [(Outcome::Refused(None), 170), (POSTURE, 95)] {
        let watch = Watch::default();
        let start = Instant::now();
        assert!(refuse(&watch, mismatch, start, 0..3).is_empty());
        assert_eq!(refuse(&watch, later, start, 50..200), [due]);
    }
}

#[test]
fn a_few_refusals_do_not_shorten_the_wait_for_hooks_that_ran_out_of_time() {
    let watch = Watch::default();
    let start = Instant::now();
    assert!(!watch.observe(POSTURE, start));
    assert!(!watch.observe(Outcome::Unanswered, start + Duration::from_secs(50)));
    assert!(!watch.observe(Outcome::Unanswered, start + Duration::from_secs(60)));
    assert!(!watch.observe(Outcome::Unanswered, start + Duration::from_secs(70)));
    assert!(watch.observe(Outcome::Unanswered, start + Duration::from_secs(170)));
}

#[test]
fn a_refusal_without_a_publisher_error_waits_as_long_as_silence() {
    let watch = Watch::default();
    let start = Instant::now();
    assert!(refuse(&watch, Outcome::Refused(None), start, 0..119).is_empty());
    // One hook of another workspace shows the publishers are fine.
    assert!(!watch.observe(Outcome::Ready, start + Duration::from_secs(119)));
    assert!(refuse(&watch, Outcome::Refused(None), start, 120..239).is_empty());
}

#[test]
fn a_stable_recovery_resets_the_backoff() {
    let watch = Watch::default();
    let start = Instant::now();
    assert_eq!(refuse(&watch, POSTURE, start, 0..200), [45, 165]);
    for at in [200, 800] {
        watch.observe(Outcome::Ready, start + Duration::from_secs(at));
    }
    assert_eq!(
        watch.health(start + Duration::from_secs(800))["self_repairs"],
        0
    );
}

#[test]
fn a_requested_repair_acts_at_once_but_only_on_a_refusing_guard() {
    let watch = Watch::default();
    let start = Instant::now();
    assert!(!watch.repair_requested(start));
    watch.observe(Outcome::Ready, start);
    assert!(!watch.repair_requested(start));
    watch.observe(POSTURE, start);
    assert!(watch.repair_requested(start));
    assert!(watch.repairing(start + Duration::from_secs(59)));
    assert_eq!(watch.health(start)["state"], "repairing");
    assert!(!watch.repairing(start + REPAIRING));
}
