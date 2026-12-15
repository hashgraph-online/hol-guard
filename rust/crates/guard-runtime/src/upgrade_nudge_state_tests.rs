use std::path::Path;

use super::*;
use crate::local_store_read::STORE_FILE_NAME;

const NOW: &str = "2026-12-15T12:00:00+00:00";
const WITHIN_DAY: &str = "2026-12-16T11:59:59+00:00";
const AFTER_DAY: &str = "2026-12-16T12:00:01+00:00";

fn home() -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    Connection::open(home.path().join(STORE_FILE_NAME))
        .unwrap()
        .execute_batch(
            "create table sync_state (state_key text primary key, \
             payload_json text not null, updated_at text not null);",
        )
        .unwrap();
    home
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

#[test]
fn high_severity_findings_show_the_nudge_and_stamp_the_day() {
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
    // Impressions accumulate one per day; the cap check precedes the rate
    // limit so the thirtieth impression is the last one ever shown.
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
fn status_reads_back_the_row() {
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
    // A corrupt or partially migrated caller cannot lower the moment below
    // zero: negative inputs clamp before the sum.
    let result = call(home.path(), "scan_result", NOW, -5, -2).unwrap();
    assert_eq!(result["show"], json!(false));
    assert_eq!(result["reason"], json!("no_value_moment"));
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
