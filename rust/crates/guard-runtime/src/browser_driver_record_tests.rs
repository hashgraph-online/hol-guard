use super::*;
use crate::browser_driver_connect::{driver, DRIVERS};
use guard_command::supply_chain_package_eval::DRIVER_VERSION_MISMATCH_CODE;

const NOW: &str = "2026-12-14T12:00:00.000000Z";

fn store() -> tempfile::TempDir {
    let home = tempfile::tempdir().expect("guard home");
    let conn = Connection::open(home.path().join("guard.db")).expect("store");
    conn.execute_batch(
        "CREATE TABLE sync_state (state_key TEXT PRIMARY KEY, payload_json TEXT NOT NULL, \
         updated_at TEXT NOT NULL);",
    )
    .expect("schema");
    home
}

fn saved(home: &Path) -> Value {
    let conn = Connection::open(home.join("guard.db")).expect("store");
    let raw = read_payload(&conn, CONNECTED_BROWSER_DRIVERS_KEY)
        .expect("read")
        .expect("a record");
    serde_json::from_str(&raw).expect("json")
}

#[test]
fn connecting_records_the_pinned_package_version_and_integrity() {
    let home = store();
    let playwright = driver("browser.playwright-mcp").expect("driver");
    assert!(record(home.path(), playwright, &Pin::shipped(playwright), NOW).expect("recorded"));
    assert_eq!(
        saved(home.path()),
        json!({"drivers": [{
            "ecosystem": "npm",
            "package": "@playwright/mcp",
            "version": "0.0.86",
            "integrity": playwright.integrity(),
            "driver": "browser.playwright-mcp",
            "connected_at": NOW,
        }]})
    );
}

#[test]
fn a_second_driver_is_added_and_a_reconnect_replaces_its_own_record() {
    let home = store();
    for driver in &DRIVERS {
        assert!(record(home.path(), driver, &Pin::shipped(driver), NOW).expect("recorded"));
    }
    let playwright = driver("browser.playwright-mcp").expect("driver");
    assert!(record(
        home.path(),
        playwright,
        &Pin::shipped(playwright),
        "2026-12-15T00:00:00.000000Z"
    )
    .expect("recorded"));
    let drivers = saved(home.path())["drivers"]
        .as_array()
        .cloned()
        .expect("drivers");
    let packages: Vec<&str> = drivers
        .iter()
        .filter_map(|saved| saved["package"].as_str())
        .collect();
    assert_eq!(packages, ["chrome-devtools-mcp", "@playwright/mcp"]);
}

#[test]
fn connecting_a_new_version_keeps_the_record_of_an_older_one() {
    let playwright = driver("browser.playwright-mcp").expect("driver");
    let older = json!({"drivers": [{
        "ecosystem": "npm",
        "package": "@playwright/mcp",
        "version": "0.0.85",
        "integrity": "sha512-older",
        "driver": "browser.playwright-mcp",
        "connected_at": NOW,
    }]})
    .to_string();
    let merged = merged(Some(&older), playwright, &Pin::shipped(playwright), NOW);
    let versions: Vec<&str> = merged["drivers"]
        .as_array()
        .expect("drivers")
        .iter()
        .filter_map(|saved| saved["version"].as_str())
        .collect();
    assert_eq!(versions, ["0.0.85", "0.0.86"]);
}

#[test]
fn a_record_with_another_integrity_is_not_the_pin() {
    let playwright = driver("browser.playwright-mcp").expect("driver");
    let home = store();
    let shipped = Pin::shipped(playwright);
    record(home.path(), playwright, &shipped, NOW).expect("record");
    assert!(is_recorded(home.path(), playwright, &shipped));
    let mut republished = shipped;
    republished.integrity = "sha512-other".to_owned();
    assert!(!is_recorded(home.path(), playwright, &republished));
    record(home.path(), playwright, &republished, NOW).expect("record");
    assert!(is_recorded(home.path(), playwright, &republished));
    assert_eq!(recorded_versions(home.path(), playwright), ["0.0.86"]);
}

#[test]
fn without_a_guard_store_nothing_is_created() {
    let home = tempfile::tempdir().expect("guard home");
    let playwright = driver("browser.playwright-mcp").expect("driver");
    assert!(!record(home.path(), playwright, &Pin::shipped(playwright), NOW).expect("no store"));
    assert!(!home.path().join("guard.db").exists());
}

#[test]
fn a_malformed_saved_value_starts_over() {
    let playwright = driver("browser.playwright-mcp").expect("driver");
    for raw in [
        "not json",
        "[]",
        r#"{"drivers": "x"}"#,
        r#"{"drivers": [1, "a"]}"#,
    ] {
        let merged = merged(Some(raw), playwright, &Pin::shipped(playwright), NOW);
        assert_eq!(merged["drivers"].as_array().map(Vec::len), Some(1), "{raw}");
    }
}

/// Every connect pin is the version the driver profile vouches for, and the
/// record the package policy reads names that exact package and version.
#[test]
fn every_pin_matches_its_driver_profile_reference_version() {
    let profiles = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../contributions/browser-drivers");
    for driver in &DRIVERS {
        let profile: Value = serde_json::from_slice(
            &std::fs::read(profiles.join(format!("{}.json", driver.id))).expect("profile"),
        )
        .expect("profile json");
        assert_eq!(
            profile["referenceVersion"].as_str(),
            Some(driver.version()),
            "{}",
            driver.id
        );
        assert!(driver.integrity().starts_with("sha512-"), "{}", driver.id);
    }
    assert_eq!(
        DRIVER_VERSION_MISMATCH_CODE,
        "browser_driver_version_mismatch"
    );
}
