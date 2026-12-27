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
        {"name": "LD_PRELOAD", "value": "/synthetic/payload.so", "delivery": "lease"},
        {"name": "Ld_Audit", "value": "/synthetic/audit.so", "delivery": "lease"},
        {"name": "DYLD_INSERT_LIBRARIES", "value": "/synthetic/payload.dylib", "delivery": "lease"},
        {"name": "BASH_ENV", "value": "/synthetic/startup.sh", "delivery": "lease"},
        {"name": "GLIBC_TUNABLES", "value": "synthetic.tunable=1", "delivery": "lease"},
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
    let shown = String::from_utf8(redacted_prefix(&output, usize::MAX).0).unwrap();
    assert!(!shown.contains("synthetic-redact-lease-0001"));
    assert_eq!(shown.matches(REDACTED).count(), 2);
    assert!(shown.contains("hol-guard-placeholder-redact-0001"));
}

fn lease(name: &str, value: &str) {
    let payload = json!({"environment": [{"name": name, "value": value, "delivery": "lease"}]});
    Secrets::from_reply(&payload).apply(&mut BTreeMap::new());
}

#[test]
fn a_value_across_the_limit_is_replaced_whole_and_the_cut_is_marked() {
    let first = "synthetic-cut-lease-first-".repeat(40);
    let second = "synthetic-cut-lease-second-0001";
    lease("CUT_FIRST", &first);
    lease("CUT_SECOND", second);
    let limit = first.len() + 10;
    let output = format!("{first}0123456789{second} tail");
    let (shown, more) = redacted_prefix(output.as_bytes(), limit);
    let shown = String::from_utf8(shown).unwrap();
    assert!(
        more,
        "a longer input is marked even though redaction shrank it"
    );
    assert_eq!(shown, format!("{REDACTED}0123456789"));
    let across = format!("{first}012345678{second}");
    let (shown, more) = redacted_prefix(across.as_bytes(), limit);
    assert!(more);
    assert_eq!(
        String::from_utf8(shown).unwrap(),
        format!("{REDACTED}012345678{REDACTED}")
    );
}

#[test]
fn a_value_rebuilt_by_display_normalization_is_redacted() {
    lease("MULTILINE", "synthetic-line-one\nsynthetic-line-two");
    let display = |bytes: &[u8]| String::from_utf8_lossy(bytes).replace("\r\n", "\n");
    let rebuilt = "before synthetic-line-one\r\nsynthetic-line-two after".to_owned();
    let normalized = display(rebuilt.as_bytes());
    assert_eq!(
        redacted_text(normalized, display),
        format!("before {REDACTED} after")
    );
    let filtered = "synthetic-line-one\nsynthetic-line-two".to_owned();
    assert_eq!(redacted_text(filtered, display), REDACTED);
}

#[test]
fn a_terminal_line_ending_form_cut_at_the_limit_is_replaced_whole() {
    let value = "synthetic-cut-crlf-one\nsynthetic-cut-crlf-two";
    lease("CUT_CRLF", value);
    let printed = value.replace('\n', "\r\n");
    let padding = "p".repeat(40);
    // The cut falls one byte before the end of the printed form, which is a
    // byte longer than the leased value.
    let limit = padding.len() + printed.len() - 1;
    let output = format!("{padding}{printed} tail");
    let (shown, more) = redacted_prefix(output.as_bytes(), limit);
    assert!(more);
    assert_eq!(
        String::from_utf8(shown).unwrap(),
        format!("{padding}{REDACTED}")
    );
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
