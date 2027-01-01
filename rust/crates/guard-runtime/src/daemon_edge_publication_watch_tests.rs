use super::*;

const POSTURE: Outcome<'static> =
    Outcome::Refused(Some("native_policy_snapshot_posture_commit_failed"), None);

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
    assert!(refuse(&watch, POSTURE, start, 45..90).is_empty());
    assert_eq!(refuse(&watch, POSTURE, start, 90..91), [90]);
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
fn transient_load_errors_wait_as_long_as_unanswered_hooks() {
    for error in [
        "native_client_timed_out",
        "native_client_deadline_exceeded",
        "native_approval_authority_busy",
        "native_policy_snapshot_resident_changed",
    ] {
        let watch = Watch::default();
        assert_eq!(
            refuse(
                &watch,
                Outcome::Refused(Some(error), None),
                Instant::now(),
                0..200,
            ),
            [120],
            "{error}"
        );
    }
}

#[test]
fn isolated_unanswered_blips_far_apart_do_not_restart_publishers() {
    let watch = Watch::default();
    let start = Instant::now();
    // One blip at t=0, followed by 15 minutes of healthy direct hooks
    // (which do not report Outcome::Ready), then two brief blips at t=900..901
    // must NOT falsely trigger a stuck-publisher restart.
    assert!(!watch.observe(Outcome::Unanswered, start));
    assert!(!watch.observe(Outcome::Unanswered, start + Duration::from_secs(900)));
    assert!(!watch.observe(Outcome::Unanswered, start + Duration::from_secs(901)));
    assert!(!watch.observe(
        Outcome::Refused(Some("native_client_timed_out"), None),
        start + Duration::from_secs(902)
    ));
}

#[test]
fn a_restart_cannot_fix_files_that_disagree() {
    let watch = Watch::default();
    let mismatch = Outcome::Refused(Some(NEEDS_REINSTALL), None);
    assert!(refuse(&watch, mismatch, Instant::now(), 0..3_600).is_empty());
}

#[test]
fn an_earlier_file_mismatch_does_not_hold_back_a_later_fault() {
    let mismatch = Outcome::Refused(Some(NEEDS_REINSTALL), None);
    for later in [Outcome::Refused(None, None), Outcome::Unanswered] {
        let watch = Watch::default();
        let start = Instant::now();
        assert!(!watch.observe(mismatch, start));
        assert_eq!(refuse(&watch, later, start, 1..150), [121]);
    }
}

#[test]
fn a_run_of_file_mismatches_is_not_counted_once_the_files_agree() {
    let mismatch = Outcome::Refused(Some(NEEDS_REINSTALL), None);
    // Each later fault waits its own full time, however long the mismatch was.
    for (later, due) in [(Outcome::Refused(None, None), 170), (POSTURE, 95)] {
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
    assert!(refuse(&watch, Outcome::Refused(None, None), start, 0..119).is_empty());
    // One hook of another workspace shows the publishers are fine.
    assert!(!watch.observe(Outcome::Ready, start + Duration::from_secs(119)));
    assert!(refuse(&watch, Outcome::Refused(None, None), start, 120..239).is_empty());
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

/// A refusal by a publisher that has failed since `began`, in seconds.
fn failing_since(began: u64, at: u64) -> Outcome<'static> {
    Outcome::Refused(
        Some("native_policy_snapshot_posture_commit_failed"),
        Some(Duration::from_secs(at - began)),
    )
}

#[test]
fn short_faults_that_recovered_never_add_up_to_a_restart() {
    let watch = Watch::default();
    let start = Instant::now();
    for burst in (0..86_400).step_by(300) {
        for at in burst..burst + 20 {
            let now = start + Duration::from_secs(at);
            assert!(!watch.observe(failing_since(burst, at), now), "at {at}");
            assert_eq!(watch.health(now)["state"], "retrying");
        }
    }
}

#[test]
fn short_faults_never_add_up_while_a_queued_republish_hides_their_error() {
    let watch = Watch::default();
    let start = Instant::now();
    for at in (0..3_600).step_by(300) {
        let outcome = Outcome::Refused(None, Some(Duration::from_secs(1)));
        assert!(!watch.observe(outcome, start + Duration::from_secs(at)));
    }
    // Without word of a failure the publisher may hang: that still counts.
    let watch = Watch::default();
    let due: Vec<u64> = (0..900)
        .step_by(300)
        .filter(|at| {
            watch.observe(
                Outcome::Refused(None, None),
                start + Duration::from_secs(*at),
            )
        })
        .collect();
    assert_eq!(due, [600]);
}

#[test]
fn a_publisher_that_never_recovers_is_restarted_however_rare_the_hooks_are() {
    let watch = Watch::default();
    let start = Instant::now();
    let mut due = Vec::new();
    for at in (0..1_500).step_by(300) {
        if watch.observe(failing_since(0, at), start + Duration::from_secs(at)) {
            due.push(at);
        }
    }
    assert_eq!(due, [600]);
}

#[test]
fn a_fault_that_comes_and_goes_within_a_minute_is_still_one_fault() {
    let watch = Watch::default();
    let start = Instant::now();
    let due: Vec<u64> = (0..100)
        .step_by(10)
        .filter(|at| watch.observe(failing_since(*at, *at), start + Duration::from_secs(*at)))
        .collect();
    assert_eq!(due, [50]);
}

#[test]
fn a_fault_back_within_a_minute_is_the_same_one_however_late_a_hook_sees_it() {
    // The time spent in the second fault is not quiet time.
    let watch = Watch::default();
    let start = Instant::now();
    assert!(refuse(&watch, POSTURE, start, 0..2).is_empty());
    assert!(watch.observe(failing_since(3, 62), start + Duration::from_secs(62)));

    // Nor does a hook that arrives out of order lengthen the quiet time.
    let watch = Watch::default();
    let begins = Outcome::Refused(Some("e"), Some(Duration::from_millis(500)));
    assert!(!watch.observe(POSTURE, start + Duration::from_secs(1)));
    assert!(!watch.observe(POSTURE, start));
    assert!(watch.observe(begins, start + Duration::from_secs(61)));

    // A reply that took a moment puts the start of one fault slightly late.
    let watch = Watch::default();
    assert!(!watch.observe(failing_since(0, 0), start));
    assert!(!watch.observe(failing_since(1, 61), start + Duration::from_secs(61)));
    assert!(watch.observe(failing_since(1, 121), start + Duration::from_secs(121)));
}

#[test]
fn a_recovery_no_hook_saw_resets_the_backoff_once_it_was_stable() {
    for (gap, restarts) in [(599, 1), (600, 0)] {
        let watch = Watch::default();
        let start = Instant::now();
        assert_eq!(refuse(&watch, POSTURE, start, 0..46), [45]);
        let at = 45 + gap;
        let now = start + Duration::from_secs(at);
        assert!(!watch.observe(failing_since(at, at), now));
        assert_eq!(watch.health(now)["self_repairs"], restarts);
    }
}

#[test]
fn a_short_burst_does_not_turn_into_a_stuck_guard_afterwards() {
    let watch = Watch::default();
    let start = Instant::now();
    assert!(refuse(&watch, POSTURE, start, 0..10).is_empty());
    let health = |at| watch.health(start + Duration::from_secs(at));
    assert_eq!(health(68)["state"], "retrying");
    let later = health(69);
    assert_eq!(later["state"], "unknown");
    assert_eq!(later["refused_seconds"], Value::Null);
    assert_eq!(later["last_error"], Value::Null);
}

#[test]
fn a_stuck_guard_is_still_reported_minutes_after_the_last_refusal() {
    let watch = Watch::default();
    let start = Instant::now();
    // The second fault meets the wait after the first restart.
    assert_eq!(refuse(&watch, POSTURE, start, 0..110), [45]);
    let state = |at| watch.health(start + Duration::from_secs(at))["state"].clone();
    assert_eq!(state(400), "stuck");
    assert_eq!(state(709), "unknown");
}
