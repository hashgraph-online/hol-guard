use super::*;
use crate::codex_hook_bridge_direct::STATE_DIRECTORY;
use guard_command::contained_stage_clock::Stage;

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
        true,
    )
}

fn dead(_pid: u32) -> bool {
    false
}

fn alive(_pid: u32) -> bool {
    true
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
            "network_denials_by_client",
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

fn timed_run() -> ContainedRun {
    let mut stages = StageTimes::default();
    stages.add(Stage::Decision, 1_200);
    stages.add(Stage::ProtectedNames, 300);
    stages.add(Stage::Spawn, 2_500);
    stages.add(Stage::Spawn, 500);
    run(0).with_stages(stages)
}

#[test]
fn the_event_carries_stage_counts_and_microseconds_only() {
    let event = timed_run().event_with(&unavailable());
    assert_eq!(
        event["stages"],
        serde_json::json!({
            "decision": {"count": 1, "micros": 1_200},
            "protected_name_search": {"count": 1, "micros": 300},
            "spawn": {"count": 2, "micros": 3_000},
        })
    );
    assert!(!run(0).event_with(&unavailable()).contains_key("stages"));
}

#[test]
fn the_event_carries_the_box_counts_and_never_a_folder() {
    use crate::contained_box_facts::{BoxFacts, RootClass};
    let facts = BoxFacts {
        preparations: 1,
        mapped_files: 12,
        mapped_bytes: 3_400,
        runtime_roots: [RootClass::UsrLocal].into(),
    };
    let home = tempfile::tempdir().unwrap();
    let boxed = timed_run().with_box_facts(facts);
    assert!(record(home.path(), &boxed));
    let mut seen = Vec::new();
    spool::claim_with_of::<ContainedRun>(
        home.path(),
        |_| Handling::Submit,
        |saved| {
            seen.push(saved.clone());
            true
        },
    );
    assert_eq!(seen, [boxed]);
    assert_eq!(
        seen[0].event_with(&unavailable())["box_facts"],
        serde_json::json!({"preparations": 1, "mapped_files": 12, "mapped_bytes": 3_400,
            "runtime_roots": ["usr_local"]})
    );
    assert!(!timed_run()
        .event_with(&unavailable())
        .contains_key("box_facts"));
}

#[test]
fn stage_timers_survive_the_saved_copy() {
    let home = tempfile::tempdir().unwrap();
    assert!(record(home.path(), &timed_run()));
    let mut seen = Vec::new();
    spool::claim_with_of::<ContainedRun>(
        home.path(),
        |_| Handling::Submit,
        |saved| {
            seen.push(saved.clone());
            true
        },
    );
    assert_eq!(seen, [timed_run()]);
}

#[test]
fn a_copy_saved_without_timers_has_no_stage_field_and_reads_back_empty() {
    let text = serde_json::to_string(&run(0)).unwrap();
    assert!(!text.contains("stages"), "{text}");
    assert!(serde_json::from_str::<ContainedRun>(&text)
        .unwrap()
        .stages
        .is_empty());
}

#[test]
fn a_copy_naming_an_unknown_stage_is_not_valid_json_for_a_run() {
    let mut value = serde_json::to_value(timed_run()).unwrap();
    value["stages"]["command_line"] = serde_json::json!({"count": 1, "micros": 1});
    assert!(serde_json::from_value::<ContainedRun>(value).is_err());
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
    assert_eq!(finished.handling_at(1_042, dead), Handling::Keep);
    assert_eq!(
        finished.handling_at(1_042 + DENIAL_SETTLE_MS - 1, dead),
        Handling::Keep
    );
    assert_eq!(
        finished.handling_at(1_042 + DENIAL_SETTLE_MS, alive),
        Handling::Submit
    );
    let open = started();
    assert_eq!(
        open.handling_at(1_000 + DENIAL_SETTLE_MS, dead),
        Handling::Keep
    );
    assert_eq!(
        open.handling_at(1_000 + UNFINISHED_AFTER_MS, dead),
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
        true,
    );
    assert_eq!(long.duration_ms, MAX_DURATION_MS);
    assert!(long.is_valid());
}

/// One run can start more than one command, each under the sink's ceiling,
/// so a run past that ceiling whose sink still runs is not unfinished yet.
#[test]
fn a_started_run_whose_sink_still_runs_is_not_unfinished() {
    let open = started();
    assert_eq!(open.sink_pid, Some(std::process::id()));
    assert_eq!(
        open.handling_at(1_000 + UNFINISHED_AFTER_MS, alive),
        Handling::Keep
    );
    assert_eq!(
        open.handling_at(1_000 + MAX_DURATION_MS - 1, alive),
        Handling::Keep
    );
    // A day on, a live process under that id is no longer taken as the sink.
    assert_eq!(
        open.handling_at(1_000 + MAX_DURATION_MS, alive),
        Handling::Submit
    );
    // This test's own process is alive; a child that exited and was reaped is not.
    assert!(process_alive(std::process::id()));
    let mut child = exited_child();
    let pid = child.id();
    child.wait().expect("reap the child");
    assert!(!process_alive(pid));
}

/// A run with an untagged command cannot have its denials counted, so its
/// event says capture is unavailable even when the collector listened.
#[test]
fn an_untagged_run_never_reports_a_count() {
    let untagged = started().finished(
        "2026-01-02T03:04:05.042000+00:00".to_owned(),
        "workspace-contained-v1",
        1,
        42,
        1_042,
        false,
    );
    let event = Spooled::event(&untagged);
    assert_eq!(event["denial_capture"], "unavailable");
    assert_eq!(event["denial_count"], Value::Null);
}

/// A record saved before this field existed reads as untagged.
#[test]
fn an_older_record_reads_as_untagged_with_no_sink() {
    let mut saved = serde_json::to_value(run(0)).unwrap();
    let object = saved.as_object_mut().unwrap();
    object.remove("sink_pid");
    object.remove("denial_tagged");
    let read: ContainedRun = serde_json::from_value(saved).unwrap();
    assert!(!read.denial_tagged);
    assert_eq!(read.sink_pid, None);
}

/// A finished copy saved between a drain's read and its claim goes back
/// for the next drain, rather than being dropped behind the stale copy.
#[test]
fn a_copy_replaced_after_the_read_is_left_for_the_next_drain() {
    let home = tempfile::tempdir().unwrap();
    assert!(record(home.path(), &started()));
    let mut submitted = Vec::new();
    spool::claim_with_of::<ContainedRun>(
        home.path(),
        |_| {
            // The sink saves its finished copy while the drain decides.
            assert!(record(home.path(), &run(0)));
            Handling::Submit
        },
        |saved| {
            submitted.push(saved.clone());
            true
        },
    );
    assert!(submitted.is_empty());
    let mut next = Vec::new();
    spool::claim_with_of::<ContainedRun>(
        home.path(),
        |_| Handling::Submit,
        |saved| {
            next.push(saved.clone());
            true
        },
    );
    assert_eq!(next, [run(0)]);
}

#[cfg(unix)]
fn exited_child() -> std::process::Child {
    std::process::Command::new("/usr/bin/true")
        .spawn()
        .expect("start a child")
}

#[cfg(windows)]
fn exited_child() -> std::process::Child {
    std::process::Command::new("cmd")
        .args(["/C", "exit", "0"])
        .spawn()
        .expect("start a child")
}

#[test]
fn only_a_settled_run_is_due_for_the_watcher() {
    let home = tempfile::tempdir().unwrap();
    assert!(!spool::runs_due(home.path()));
    // Finished long ago, its denials settled: due.
    assert!(record(home.path(), &run(0)));
    assert!(spool::runs_due(home.path()));
}

#[test]
fn a_run_finished_just_now_waits_for_its_denials() {
    let home = tempfile::tempdir().unwrap();
    let now = collector::now_ms();
    let fresh = ContainedRun::started(
        RUN_ID.to_owned(),
        "2026-01-02T03:04:05.000000+00:00".to_owned(),
        "omp",
        "unknown",
        now,
    )
    .finished(
        "2026-01-02T03:04:05.042000+00:00".to_owned(),
        "workspace-contained-v1",
        1,
        42,
        now,
        true,
    );
    assert!(record(home.path(), &fresh));
    assert!(!spool::runs_due(home.path()));
}
