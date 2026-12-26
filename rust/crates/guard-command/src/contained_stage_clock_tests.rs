use super::*;
use std::time::Duration;

fn wait(milliseconds: u64) {
    std::thread::sleep(Duration::from_millis(milliseconds));
}

#[test]
fn every_stage_has_its_own_slot_and_name() {
    assert_eq!(STAGES.len(), 13);
    for (position, stage) in STAGES.into_iter().enumerate() {
        assert_eq!(stage.index(), position);
        assert_eq!(Stage::from_name(stage.name()), Some(stage));
    }
    assert_eq!(Stage::from_name("command"), None);
}

#[test]
fn a_timed_stage_records_its_count_and_duration() {
    reset();
    time(Stage::Decision, || wait(5));
    time(Stage::Decision, || wait(5));
    let times = snapshot();
    let decision = times.get(Stage::Decision);
    assert_eq!(decision.count, 2);
    assert!(decision.micros >= 10_000, "{decision:?}");
    assert_eq!(times.get(Stage::Spawn), StageTime::default());
}

#[test]
fn a_nested_stage_is_taken_out_of_the_stage_around_it() {
    reset();
    let started = Instant::now();
    time(Stage::Profile, || {
        wait(5);
        time(Stage::ProtectedNames, || wait(20));
        wait(5);
    });
    let wall = micros_since(started, Instant::now());
    let times = snapshot();
    let outer = times.get(Stage::Profile);
    let inner = times.get(Stage::ProtectedNames);
    assert_eq!((outer.count, inner.count), (1, 1));
    assert!(inner.micros >= 20_000, "{inner:?}");
    // The outer stage waited 10 ms of its own; the 20 ms inside is not its,
    // so the two together cannot exceed the wall time.
    assert!(outer.micros >= 10_000, "{outer:?}");
    assert!(outer.micros + inner.micros <= wall, "{outer:?} {inner:?}");
}

#[test]
fn the_durations_of_one_run_never_exceed_its_wall_time() {
    reset();
    let started = Instant::now();
    time(Stage::RootsAndGrants, || {
        time(Stage::CacheSeeding, || wait(3));
        time(Stage::Spawn, || wait(3));
    });
    let wall = micros_since(started, Instant::now());
    let times = snapshot();
    let total: u64 = STAGES
        .into_iter()
        .map(|stage| times.get(stage).micros)
        .sum();
    assert!(total <= wall, "{total} > {wall}");
}

#[test]
fn a_deferred_stage_times_only_what_follows_its_begin() {
    reset();
    let began;
    {
        let teardown = Deferred::new(Stage::Teardown);
        wait(20);
        teardown.begin();
        began = Instant::now();
        teardown.begin();
        wait(5);
    }
    let since_begin = micros_since(began, Instant::now());
    let teardown = snapshot().get(Stage::Teardown);
    assert_eq!(teardown.count, 1);
    assert!(teardown.micros >= 5_000, "{teardown:?}");
    assert!(teardown.micros <= since_begin + 1_000, "{teardown:?}");
}

/// Drops after waiting, standing in for a box value whose removal is slow.
struct SlowDrop;

impl Drop for SlowDrop {
    fn drop(&mut self) {
        wait(10);
    }
}

/// Notes in `left` when the function reaches its exit, so the test can bound
/// the stage by time that passed on the same run, however loaded the machine.
fn leave_early(teardown: &Deferred, fail: bool, left: &mut Option<Instant>) -> Result<(), ()> {
    let _resource = SlowDrop;
    let _on_exit = teardown.begin_on_drop();
    if !fail {
        wait(60);
    }
    *left = Some(Instant::now());
    if fail {
        return Err(());
    }
    Ok(())
}

#[test]
fn a_guard_begins_the_deferred_stage_on_every_exit_before_the_values_drop() {
    for fail in [true, false] {
        reset();
        let mut left = None;
        {
            let teardown = Deferred::new(Stage::Teardown);
            let _ = leave_early(&teardown, fail, &mut left);
        }
        let since_exit = micros_since(left.unwrap(), Instant::now());
        let teardown = snapshot().get(Stage::Teardown);
        assert_eq!(teardown.count, 1, "fail={fail}");
        // The slow drop is timed; the work before the exit is not.
        assert!(teardown.micros >= 10_000, "fail={fail}: {teardown:?}");
        assert!(teardown.micros <= since_exit, "fail={fail}: {teardown:?}");
    }
}

#[test]
fn a_deferred_stage_that_never_began_records_nothing() {
    reset();
    {
        let _teardown = Deferred::new(Stage::Teardown);
        wait(2);
    }
    assert!(snapshot().is_empty());
}

#[test]
fn timers_are_per_thread() {
    reset();
    time(Stage::Spawn, || ());
    std::thread::spawn(|| assert!(snapshot().is_empty()))
        .join()
        .unwrap();
    assert!(!snapshot().is_empty());
    reset();
    assert!(snapshot().is_empty());
}

#[test]
fn times_serialize_by_stage_name_with_counts_and_microseconds_only() {
    let mut times = StageTimes::default();
    times.add(Stage::Spawn, 1_500);
    times.add(Stage::Spawn, 500);
    times.add(Stage::Decision, 40);
    let value = serde_json::to_value(times).unwrap();
    assert_eq!(
        value,
        serde_json::json!({
            "decision": {"count": 1, "micros": 40},
            "spawn": {"count": 2, "micros": 2_000},
        })
    );
    assert_eq!(serde_json::from_value::<StageTimes>(value).unwrap(), times);
}

#[test]
fn a_record_with_an_unknown_stage_or_field_or_a_huge_time_is_refused() {
    for bad in [
        serde_json::json!({"command": {"count": 1, "micros": 1}}),
        serde_json::json!({"spawn": {"count": 1, "micros": 1, "path": "x"}}),
        serde_json::json!({"spawn": {"count": 1, "micros": u64::MAX}}),
        serde_json::json!({"spawn": "slow"}),
    ] {
        assert!(serde_json::from_value::<StageTimes>(bad).is_err());
    }
}

#[test]
fn an_empty_set_serializes_to_an_empty_object() {
    let value = serde_json::to_value(StageTimes::default()).unwrap();
    assert_eq!(value, serde_json::json!({}));
    assert!(StageTimes::default().is_empty());
}
