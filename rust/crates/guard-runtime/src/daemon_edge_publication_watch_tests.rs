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

/// Three refusals in four seconds, as when another process holds the lock.
fn short_burst(watch: &Watch, start: Instant, at: u64) {
    assert!(refuse(watch, POSTURE, start, at..at + 4).is_empty());
}

#[test]
fn short_bursts_that_each_recover_never_add_up_to_a_stuck_guard() {
    let watch = Watch::default();
    let start = Instant::now();
    let at = |seconds| start + Duration::from_secs(seconds);
    for burst in 0..12 {
        let began = burst * 300;
        // Hooks answered directly in between never reach the watch.
        watch.settle_with(at(began), || Some(at(began.saturating_sub(5))));
        short_burst(&watch, start, began);
    }
    watch.settle_with(at(3_400), || Some(at(3_390)));
    let health = watch.health(at(3_400));
    assert_eq!(health["state"], "ready");
    assert_eq!(health["self_repairs"], 0);
    assert!(!watch.repair_requested(at(3_400)));
}

#[test]
fn rare_hooks_still_reveal_publishers_that_stopped() {
    // Nothing acknowledged at all, or not since the first refusal.
    for acknowledged in [None, Some(0)] {
        let watch = Watch::default();
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let restarted = [10, 310, 610].map(|seconds| {
            watch.settle_with(at(seconds), || acknowledged.map(at));
            watch.observe(POSTURE, at(seconds))
        });
        assert_eq!(restarted, [false, false, true]);
    }
}

#[test]
fn an_acknowledgement_does_not_excuse_a_fault_still_being_hit() {
    let watch = Watch::default();
    let start = Instant::now();
    let restarted: Vec<u64> = (0..60)
        .filter(|seconds| {
            let now = start + Duration::from_secs(*seconds);
            watch.settle_with(now, || Some(now));
            watch.observe(POSTURE, now)
        })
        .collect();
    assert_eq!(restarted, [45]);
}

#[test]
fn a_recovery_no_hook_reported_ends_the_repair_and_its_backoff() {
    let watch = Watch::default();
    let start = Instant::now();
    let at = |seconds| start + Duration::from_secs(seconds);
    assert_eq!(refuse(&watch, POSTURE, start, 0..46), [45]);
    watch.settle_with(at(110), || Some(at(100)));
    assert_eq!(watch.health(at(110))["state"], "ready");
    assert_eq!(watch.health(at(110))["self_repairs"], 1);
    short_burst(&watch, start, 120);
    watch.settle_with(at(800), || Some(at(790)));
    assert_eq!(watch.health(at(800))["self_repairs"], 0);
}

#[test]
fn the_acknowledgement_is_read_from_the_file_the_publishers_renew() {
    let home = tempfile::tempdir().unwrap();
    let now = Instant::now() + Duration::from_secs(1);
    assert!(acknowledged_at(home.path(), now).is_none());
    let lane = home.path().join("native-runtime").join("direct-lane");
    std::fs::create_dir_all(&lane).unwrap();
    std::fs::write(lane.join("ack.json"), "{}").unwrap();
    assert!(acknowledged_at(home.path(), now).is_some());
}
