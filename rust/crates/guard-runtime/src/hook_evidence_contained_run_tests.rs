use super::*;
use crate::codex_hook_bridge_direct::STATE_DIRECTORY;

fn run(exit_code: i32) -> ContainedRun {
    ContainedRun::finished(
        "0123456789abcdef0123456789abcdef".to_owned(),
        "2026-01-02T03:04:05.000000+00:00".to_owned(),
        "omp",
        "workspace-contained-v1",
        exit_code,
        42,
    )
}

#[test]
fn exit_codes_fall_into_four_classes() {
    assert_eq!(exit_class(0), "success");
    assert_eq!(exit_class(1), "failure");
    assert_eq!(exit_class(2), "failure");
    assert_eq!(exit_class(126), "not_runnable");
    assert_eq!(exit_class(127), "not_runnable");
    assert_eq!(exit_class(128), "failure");
    assert_eq!(exit_class(130), "signal");
    assert_eq!(exit_class(137), "signal");
    assert_eq!(exit_class(193), "failure");
    assert_eq!(exit_class(-1), "failure");
}

#[test]
fn a_finished_run_is_saved_apart_from_failures_and_drained_once() {
    let home = tempfile::tempdir().unwrap();
    assert!(record(home.path(), &run(0)));
    let runs = home.path().join(STATE_DIRECTORY).join(RUN_DIRECTORY);
    assert_eq!(std::fs::read_dir(&runs).unwrap().count(), 1);
    let failures = home
        .path()
        .join(STATE_DIRECTORY)
        .join(spool::SPOOL_DIRECTORY);
    assert!(!failures.exists());

    let mut seen = Vec::new();
    let taken = spool::claim_with_of::<ContainedRun>(
        home.path(),
        |_| Handling::Submit,
        |saved| {
            seen.push(saved.clone());
            true
        },
    );
    assert_eq!(seen, [run(0)]);
    assert_eq!(taken.len(), 1);
    let again = spool::claim_with_of::<ContainedRun>(
        home.path(),
        |_| Handling::Submit,
        |_| panic!("already claimed"),
    );
    assert!(again.is_empty());
}

#[test]
fn the_event_holds_codes_and_counts_only() {
    let event = run(127).event();
    let mut keys: Vec<_> = event.keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "duration_ms",
            "exit_class",
            "exit_code",
            "harness",
            "kind",
            "run_id"
        ]
    );
    assert_eq!(event["exit_class"], "not_runnable");
}

#[test]
fn an_invalid_run_is_never_saved() {
    let home = tempfile::tempdir().unwrap();
    let mut bad_id = run(0);
    bad_id.run_id = "not-an-id".to_owned();
    let mut spaced = run(0);
    spaced.kind = "two words".to_owned();
    let mut empty = run(0);
    empty.harness = String::new();
    for bad in [bad_id, spaced, empty] {
        assert!(!record(home.path(), &bad));
    }
    assert!(!record(std::path::Path::new("relative"), &run(0)));
}

#[test]
fn a_long_run_is_clamped_to_one_day() {
    let long = ContainedRun::finished(
        "0123456789abcdef0123456789abcdef".to_owned(),
        "2026-01-02T03:04:05.000000+00:00".to_owned(),
        "omp",
        "workspace-contained-v1",
        0,
        u128::MAX,
    );
    assert_eq!(long.duration_ms, MAX_DURATION_MS);
    assert!(long.is_valid());
}
