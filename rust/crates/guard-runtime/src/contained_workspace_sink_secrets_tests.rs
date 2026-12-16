use super::*;
use serde_json::json;

#[test]
fn variables_never_replace_what_is_already_set() {
    let payload = json!({"environment": [
        {"name": "EXAMPLE_API_KEY", "value": "hol-guard-placeholder-00ff", "delivery": "placeholder"},
        {"name": "HTTPS_PROXY", "value": "http://synthetic.example.test", "delivery": "lease"},
        {"name": "DATABASE_URL", "value": "synthetic-sink-lease-0001", "delivery": "lease"},
    ]});
    let secrets = Secrets::from_reply(&payload);
    let mut environment: BTreeMap<String, String> =
        [("HTTPS_PROXY".to_owned(), "http://broker".to_owned())]
            .into_iter()
            .collect();
    secrets.apply(&mut environment);
    assert_eq!(environment["HTTPS_PROXY"], "http://broker");
    assert_eq!(environment["EXAMPLE_API_KEY"], "hol-guard-placeholder-00ff");
    assert_eq!(environment["DATABASE_URL"], "synthetic-sink-lease-0001");
}

#[test]
fn a_malformed_or_reserved_entry_is_dropped_alone() {
    let long = "x".repeat(MAX_VALUE_BYTES + 1);
    let payload = json!({"environment": [
        {"name": "HOL_GUARD_HOME", "value": "synthetic-reserved-0001", "delivery": "lease"},
        {"name": "hol_guard_x", "value": "synthetic-reserved-0002", "delivery": "lease"},
        {"name": "1BAD", "value": "synthetic-bad-name-0001", "delivery": "lease"},
        {"name": "UNKNOWN", "value": "synthetic-unknown-0001", "delivery": "other"},
        {"name": "LONG", "value": long, "delivery": "lease"},
        {"name": "EMPTY", "value": "", "delivery": "lease"},
        {"name": "KEPT", "value": "synthetic-kept-0001", "delivery": "lease"},
    ]});
    let mut environment = BTreeMap::new();
    Secrets::from_reply(&payload).apply(&mut environment);
    assert_eq!(environment.keys().collect::<Vec<_>>(), vec!["KEPT"]);
    assert!(Secrets::from_reply(&json!({})).variables.is_empty());
}

#[test]
fn a_leased_value_is_redacted_from_output_and_a_placeholder_is_not() {
    let payload = json!({"environment": [
        {"name": "LEASED", "value": "synthetic-redact-lease-0001", "delivery": "lease"},
        {"name": "BOUND", "value": "hol-guard-placeholder-redact-0001", "delivery": "placeholder"},
    ]});
    Secrets::from_reply(&payload).apply(&mut BTreeMap::new());
    let output =
        b"a synthetic-redact-lease-0001 b hol-guard-placeholder-redact-0001 synthetic-redact-lease-0001"
            .to_vec();
    let shown = String::from_utf8(redacted(output)).unwrap();
    assert!(!shown.contains("synthetic-redact-lease-0001"));
    assert_eq!(shown.matches(REDACTED).count(), 2);
    assert!(shown.contains("hol-guard-placeholder-redact-0001"));
}

#[test]
fn the_debug_form_names_no_value() {
    let payload = json!({"environment": [
        {"name": "SHOWN_NAME", "value": "synthetic-debug-0001", "delivery": "lease"},
    ]});
    let shown = format!("{:?}", Secrets::from_reply(&payload));
    assert!(shown.contains("SHOWN_NAME"));
    assert!(!shown.contains("synthetic-debug-0001"));
}
