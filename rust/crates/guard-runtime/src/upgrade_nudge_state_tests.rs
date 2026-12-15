use std::path::Path;

use super::*;

const NOW: &str = "2026-12-15T12:00:00+00:00";
const WITHIN_DAY: &str = "2026-12-16T11:59:59+00:00";
const AFTER_DAY: &str = "2026-12-16T12:00:01+00:00";

fn home() -> tempfile::TempDir {
    // A bare temporary directory — no store file, no initialization. That is
    // the scan-first developer this feature serves, and it must just work.
    tempfile::tempdir().unwrap()
}

fn call(home: &Path, op: &str, now: &str, critical: i64, high: i64) -> Result<Value, String> {
    let request = json!({
        "schema": SCHEMA,
        "guard_home": home,
        "op": op,
        "now": now,
        "critical": critical,
        "high": high,
    });
    handle(&serde_json::from_value(request).unwrap())
}

fn state_file(home: &Path) -> String {
    fs::read_to_string(home.join(STATE_FILE_NAME)).unwrap()
}

#[test]
fn high_severity_findings_show_the_nudge_on_a_fresh_home() {
    let home = home();
    let result = call(home.path(), "scan_result", NOW, 0, 2).unwrap();
    assert_eq!(result["show"], json!(true));
    assert_eq!(result["reason"], json!("shown"));
    assert_eq!(result["nudge"]["surface"], json!("scan_result"));
    assert_eq!(result["nudge"]["url"], json!(PROTECT_URL));
    let text = result["nudge"]["text"].as_str().unwrap();
    assert!(text.contains("2 high-severity findings"), "text: {text}");
    assert!(text.contains(PROTECT_URL), "text: {text}");
    assert!(text.contains("HOL_GUARD_NO_UPGRADE_NUDGES"), "text: {text}");
    // The show was recorded in the feature's own state file, atomically.
    let saved = state_file(home.path());
    assert!(saved.contains("\"impressions\":1"), "saved: {saved}");
    assert!(saved.contains(NOW), "saved: {saved}");
}

#[test]
fn critical_findings_count_toward_the_value_moment() {
    let home = home();
    let result = call(home.path(), "scan_result", NOW, 1, 0).unwrap();
    assert_eq!(result["show"], json!(true));
    let text = result["nudge"]["text"].as_str().unwrap();
    assert!(text.contains("1 high-severity finding "), "text: {text}");
}

#[test]
fn a_clean_scan_is_no_value_moment_and_consumes_no_slot() {
    let home = home();
    let clean = call(home.path(), "scan_result", NOW, 0, 0).unwrap();
    assert_eq!(clean["show"], json!(false));
    assert_eq!(clean["reason"], json!("no_value_moment"));
    // A severe pass one minute later must still show: the clean pass above
    // wrote no rate-limit stamp.
    let severe = call(
        home.path(),
        "scan_result",
        "2026-12-15T12:01:00+00:00",
        0,
        3,
    )
    .unwrap();
    assert_eq!(severe["show"], json!(true));
}

#[test]
fn a_second_show_inside_24_hours_is_rate_limited() {
    let home = home();
    assert_eq!(
        call(home.path(), "scan_result", NOW, 0, 1).unwrap()["show"],
        json!(true)
    );
    let again = call(home.path(), "scan_result", WITHIN_DAY, 0, 5).unwrap();
    assert_eq!(again["show"], json!(false));
    assert_eq!(again["reason"], json!("rate_limited"));
}

#[test]
fn the_nudge_returns_once_the_day_window_passes() {
    let home = home();
    assert_eq!(
        call(home.path(), "scan_result", NOW, 0, 1).unwrap()["show"],
        json!(true)
    );
    assert_eq!(
        call(home.path(), "scan_result", AFTER_DAY, 0, 1).unwrap()["show"],
        json!(true)
    );
}

#[test]
fn dismissal_is_permanent() {
    let home = home();
    assert_eq!(
        call(home.path(), "scan_result", NOW, 0, 1).unwrap()["show"],
        json!(true)
    );
    let dismissed = call(home.path(), "dismiss", AFTER_DAY, 0, 0).unwrap();
    assert_eq!(dismissed["dismissed"], json!(true));
    let after = call(
        home.path(),
        "scan_result",
        "2026-12-20T12:00:00+00:00",
        5,
        5,
    )
    .unwrap();
    assert_eq!(after["show"], json!(false));
    assert_eq!(after["reason"], json!("dismissed"));
}

#[test]
fn the_lifetime_cap_retires_the_nudge() {
    let home = home();
    for day in 0..29 {
        let now = format!("2027-01-{:02}T12:00:00+00:00", day + 1);
        assert_eq!(
            call(home.path(), "scan_result", &now, 0, 1).unwrap()["show"],
            json!(true),
            "day {day} should show",
        );
    }
    let thirtieth = call(
        home.path(),
        "scan_result",
        "2027-02-01T12:00:00+00:00",
        0,
        1,
    )
    .unwrap();
    assert_eq!(thirtieth["show"], json!(true));
    let retired = call(
        home.path(),
        "scan_result",
        "2027-02-02T12:00:00+00:00",
        0,
        1,
    )
    .unwrap();
    assert_eq!(retired["show"], json!(false));
    assert_eq!(retired["reason"], json!("impression_cap"));
}

#[test]
fn status_reads_back_the_state() {
    let home = home();
    call(home.path(), "scan_result", NOW, 0, 2).unwrap();
    let status = call(home.path(), "status", NOW, 0, 0).unwrap();
    assert_eq!(status["impressions"], json!(1));
    assert_eq!(status["last_shown_at"], json!(NOW));
    assert_eq!(status["last_surface"], json!("scan_result"));
}

#[test]
fn negative_counts_never_subtract_from_the_moment() {
    let home = home();
    let result = call(home.path(), "scan_result", NOW, -5, -2).unwrap();
    assert_eq!(result["show"], json!(false));
    assert_eq!(result["reason"], json!("no_value_moment"));
}

#[test]
fn a_corrupt_state_file_starts_over_without_silencing_the_feature() {
    let home = home();
    fs::write(home.path().join(STATE_FILE_NAME), "{ not json").unwrap();
    let result = call(home.path(), "scan_result", NOW, 0, 2).unwrap();
    assert_eq!(result["show"], json!(true));
}

#[test]
fn an_unwritable_home_means_the_hint_is_not_shown() {
    // A show that cannot be recorded would repeat on every scan: the runtime
    // prefers silence. The file mode is the permission word on unix, so a
    // read-only directory is the honest fixture.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let home = home();
        let readonly = home.path().join("readonly");
        fs::create_dir(&readonly).unwrap();
        fs::set_permissions(&readonly, fs::Permissions::from_mode(0o500)).unwrap();
        // The lock file cannot even be created in a read-only home, so the
        // command refuses before any decision: silence either way.
        let err = call(&readonly, "scan_result", NOW, 0, 2).unwrap_err();
        assert_eq!(err, UNAVAILABLE);
    }
}

#[test]
fn an_unknown_op_is_invalid() {
    let home = home();
    let err = call(home.path(), "explode", NOW, 0, 0).unwrap_err();
    assert_eq!(err, INVALID);
}

#[test]
fn a_bad_clock_is_rejected() {
    let home = home();
    let request = json!({
        "schema": SCHEMA,
        "guard_home": home.path(),
        "op": "scan_result",
        "now": "not a timestamp",
        "critical": 0,
        "high": 1,
    });
    let err = handle(&serde_json::from_value(request).unwrap()).unwrap_err();
    assert_eq!(err, "invalid_current_time");
}

#[test]
fn the_feature_is_advertised_with_the_spawned_helper_commands() {
    // `upgrade-nudge-state` is spawned as a process like `auto-update-state`,
    // not resident-hosted: it registers beside that command in the helper
    // list the runtime chains into its advertised capabilities.
    assert!(crate::resident_op_features::NATIVE_HELPER_FEATURES.contains(&FEATURE));
}

#[test]
fn concurrent_ops_never_lose_a_dismissal() {
    // Eight threads race scans against a dismissal. Without serialization
    // the scan's stale save can overwrite the dismissal flag; with the lock
    // every read-modify-write is whole, so a completed dismiss is final.
    let home = home();
    let home_path = home.path().to_path_buf();
    let mut handles = Vec::new();
    for index in 0..8 {
        let thread_home = home_path.clone();
        handles.push(std::thread::spawn(move || {
            let day = format!("2026-12-{:02}T12:00:00+00:00", 15 + index);
            if index == 4 {
                // The race tests lost updates, not lock patience: a contended
                // dismissal retries inside a test deadline until it lands, so
                // the final assertion only ever examines completed writes.
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                loop {
                    match call(&thread_home, "dismiss", &day, 0, 1) {
                        Ok(_) => break,
                        Err(_) if std::time::Instant::now() < deadline => {
                            std::thread::sleep(std::time::Duration::from_millis(20));
                        }
                        Err(error) => panic!("dismissal never landed: {error}"),
                    }
                }
            } else {
                call(&thread_home, "scan_result", &day, 0, 1).ok();
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    let state = call(home.path(), "status", NOW, 0, 0).unwrap();
    // The file is always valid json — no torn writes — and once the dismiss
    // thread completed, the flag is set regardless of ordering.
    assert!(state.is_object(), "state file must parse after the race");
    let dismissed = state
        .get("dismissed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    assert!(
        dismissed,
        "a completed dismissal must survive the race: {state}"
    );
}
