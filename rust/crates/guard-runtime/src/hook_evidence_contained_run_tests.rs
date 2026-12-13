use super::*;
use crate::codex_hook_bridge_direct::STATE_DIRECTORY;

const RUN_ID: &str = "0123456789abcdef0123456789abcdef";

fn started() -> ContainedRun {
    ContainedRun::started(
        RUN_ID.to_owned(),
        "2026-01-02T03:04:05.000000+00:00".to_owned(),
        "omp",
        "unknown",
        1_000,
    )
}

fn run(exit_code: i32) -> ContainedRun {
    started().finished(
        "2026-01-02T03:04:05.042000+00:00".to_owned(),
        "workspace-contained-v1",
        exit_code,
        42,
        1_042,
    )
}

fn unavailable() -> Capture {
    Capture {
        source: collector::CAPTURE_UNAVAILABLE,
        denials: None,
    }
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
    let mut denials = collector::Denials {
        count: 3,
        ..Default::default()
    };
    denials.by_operation.insert("file-write", 3);
    denials.by_path.insert("home", 3);
    let captured = Capture {
        source: collector::CAPTURE_MACOS,
        denials: Some(denials),
    };
    let event = run(127).event_with(&captured);
    let mut keys: Vec<_> = event.keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "denial_capture",
            "denial_count",
            "denials_by_operation",
            "denials_by_path",
            "duration_ms",
            "exit_class",
            "exit_code",
            "harness",
            "kind",
            "run_id"
        ]
    );
    assert_eq!(event["exit_class"], "not_runnable");
    assert_eq!(event["denial_count"], 3);
    assert_eq!(
        event["denials_by_operation"],
        serde_json::json!({"file-write": 3})
    );
    assert_eq!(event["denials_by_path"], serde_json::json!({"home": 3}));
}

#[test]
fn a_run_without_capture_says_so_instead_of_counting_zero() {
    let event = run(1).event_with(&unavailable());
    assert_eq!(event["denial_capture"], "unavailable");
    assert_eq!(event["denial_count"], Value::Null);
    assert!(!event.contains_key("denials_by_operation"));
}

#[test]
fn the_finished_copy_replaces_the_started_one() {
    let home = tempfile::tempdir().unwrap();
    assert!(record(home.path(), &started()));
    assert!(record(home.path(), &run(0)));
    let runs = home.path().join(STATE_DIRECTORY).join(RUN_DIRECTORY);
    assert_eq!(std::fs::read_dir(&runs).unwrap().count(), 1);
    let mut seen = Vec::new();
    spool::claim_with_of::<ContainedRun>(
        home.path(),
        |_| Handling::Submit,
        |saved| {
            seen.push(saved.clone());
            true
        },
    );
    assert_eq!(seen, [run(0)]);
}

#[test]
fn a_run_that_never_started_its_command_leaves_nothing() {
    let home = tempfile::tempdir().unwrap();
    assert!(record(home.path(), &started()));
    forget(home.path(), &started());
    let runs = home.path().join(STATE_DIRECTORY).join(RUN_DIRECTORY);
    assert_eq!(std::fs::read_dir(&runs).unwrap().count(), 0);
}

#[test]
fn a_finished_copy_waits_for_its_denials_and_a_started_one_for_the_ceiling() {
    let finished = run(0);
    assert_eq!(finished.handling_at(1_042), Handling::Keep);
    assert_eq!(
        finished.handling_at(1_042 + DENIAL_SETTLE_MS - 1),
        Handling::Keep
    );
    assert_eq!(
        finished.handling_at(1_042 + DENIAL_SETTLE_MS),
        Handling::Submit
    );
    let open = started();
    assert_eq!(open.handling_at(1_000 + DENIAL_SETTLE_MS), Handling::Keep);
    assert_eq!(
        open.handling_at(1_000 + UNFINISHED_AFTER_MS),
        Handling::Submit
    );
    assert_eq!(open.class(), UNFINISHED);
    let event = open.event_with(&unavailable());
    assert_eq!(event["exit_class"], "unfinished");
    assert_eq!(event["exit_code"], Value::Null);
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
    let mut backwards = run(0);
    backwards.saved_ms = backwards.started_ms - 1;
    for bad in [bad_id, spaced, empty, backwards] {
        assert!(!record(home.path(), &bad));
    }
    assert!(!record(std::path::Path::new("relative"), &run(0)));
}

#[test]
fn a_long_run_is_clamped_to_one_day() {
    let long = started().finished(
        "2026-01-02T03:04:05.000000+00:00".to_owned(),
        "workspace-contained-v1",
        0,
        u128::MAX,
        2_000,
    );
    assert_eq!(long.duration_ms, MAX_DURATION_MS);
    assert!(long.is_valid());
}
