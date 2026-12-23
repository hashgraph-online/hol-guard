use super::*;

#[test]
fn automatic_health_check_backs_off_when_the_store_is_locked() {
    let home = tempfile::tempdir().unwrap();
    let handshake = json!({
        "schema": super::super::reads::HANDSHAKE_SCHEMA,
        "auth_token": "repair-test",
        "guard_home": home.path(),
        "store_path": home.path().join("guard.db"),
        "source": "default",
        "busy_timeout_ms": 5_000,
    });
    let config = ReadConfig::from_line(&serde_json::to_vec(&handshake).unwrap()).unwrap();
    let reads = NativeReads::new(None);
    drop(crate::hook_evidence_store_gate::hold_storage_gate(home.path(), Duration::ZERO).unwrap());
    let _gate = crate::hook_evidence_store_gate::try_exclusive_storage_gate(home.path()).unwrap();

    let started = Instant::now();
    repair_if_degraded(&config, &reads);

    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(reads
        .activity_repair_schedule
        .lock()
        .unwrap()
        .next_attempt
        .is_some());
}

#[test]
fn healthy_reads_are_throttled_without_scheduling_a_repair() {
    let mut schedule = RepairSchedule::default();
    let start = Instant::now();
    let health = json!({"active_error_count": 0, "last_error_at": "2026-01-02T00:00:00+00:00"});
    assert!(schedule.should_check(start));
    assert!(!schedule.should_repair(start, repair_delay(&health, 0)));
    assert!(!schedule.should_check(start + CHECK_INTERVAL - Duration::from_nanos(1)));
    assert!(schedule.should_check(start + CHECK_INTERVAL));
}

#[test]
fn quiet_period_starts_from_the_last_failure_even_with_a_naive_timestamp() {
    let mut schedule = RepairSchedule::default();
    let start = Instant::now();
    let health = json!({"active_error_count": 1, "last_error_at": "1970-01-01T00:00:00"});
    let half = QUIET_INTERVAL / 2;
    let delay = repair_delay(&health, i64::try_from(half.as_micros()).unwrap());
    assert_eq!(delay, Ok(Some(half)));
    assert!(schedule.should_check(start));
    assert!(!schedule.should_repair(start, delay));
    assert!(!schedule.should_check(start + half - CHECK_INTERVAL));
    assert!(schedule.should_check(start + half));
    let elapsed = i64::try_from(QUIET_INTERVAL.as_micros()).unwrap();
    assert!(schedule.should_repair(start + half, repair_delay(&health, elapsed)));
}

#[test]
fn both_a_probe_attempt_and_an_unreadable_health_row_schedule_a_retry() {
    for delay in [Ok(Some(Duration::ZERO)), Err(())] {
        let mut schedule = RepairSchedule::default();
        let start = Instant::now();
        assert!(schedule.should_check(start));
        assert_eq!(schedule.should_repair(start, delay), delay.is_ok());
        assert!(!schedule.should_check(start + RETRY_INTERVAL - CHECK_INTERVAL));
        assert!(schedule.should_check(start + RETRY_INTERVAL));
    }
}

#[test]
fn future_failures_wait_a_full_window_and_missing_dates_allow_a_probe() {
    assert_eq!(
        repair_delay(
            &json!({"active_error_count": 1, "last_error_at": "1970-01-01T01:00:00Z"}),
            0
        ),
        Ok(Some(QUIET_INTERVAL))
    );
    assert_eq!(
        repair_delay(&json!({"active_error_count": 1, "last_error_at": null}), 0),
        Ok(Some(Duration::ZERO))
    );
}
