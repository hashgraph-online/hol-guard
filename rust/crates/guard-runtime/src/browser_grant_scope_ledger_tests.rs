//! How a saved-decision lookup reads the driver ledger: without recording the call, and with no
//! identity when the store has no ledger.

use serde_json::json;

use super::tests::{filed, hash_in};
use super::*;

#[test]
fn a_decision_snapshot_reads_the_ledger_without_recording_the_call() {
    let home = tempfile::tempdir().expect("home");
    let asked = need("initial", filed("browser_click").as_object().unwrap()).unwrap();
    let snapshot = open(home.path()).expect("store");
    ensure_browser_session_schema(&snapshot).expect("schema");
    // An unrecorded tool is not covered, and reading it records nothing.
    assert_eq!(
        answer(Some(&snapshot), None, &asked),
        Some(json!({"driver_identity_hash": null}))
    );
    assert_eq!(
        answer(Some(&snapshot), None, &asked),
        Some(json!({"driver_identity_hash": null}))
    );
    let filed_hash = hash_in(home.path(), "browser_click").expect("filed");
    assert_eq!(
        answer(Some(&snapshot), None, &asked),
        Some(json!({ "driver_identity_hash": filed_hash }))
    );
    let mut intent = filed("browser_click");
    intent["driver_identity_hash"] = json!(filed_hash);
    assert!(is_current_driver(&snapshot, &intent));
    let mut changed = filed("browser_click");
    changed["mcp_schema_hash"] = json!("schema-text-changed");
    assert!(driver_identity_hash(home.path(), &changed).is_some());
    assert!(!is_current_driver(&snapshot, &intent));
}

#[test]
fn a_store_without_the_ledger_answers_no_identity() {
    let home = tempfile::tempdir().expect("home");
    let asked = need("initial", filed("browser_click").as_object().unwrap()).unwrap();
    let bare = open(home.path()).expect("store");
    assert_eq!(
        answer(Some(&bare), None, &asked),
        Some(json!({"driver_identity_hash": null}))
    );
    assert!(!is_current_driver(&bare, &filed("browser_click")));
}
