use super::*;

/// Synthetic values: no service ever issued them.
const BOUND_VALUE: &str = "synthetic-bound-value-0001";
const LEASED_VALUE: &str = "synthetic-leased-value-0002";

fn files(text: &str) -> Files {
    Files {
        entries: environment_file::parse(text),
        digest: [7; 32],
    }
}

fn bindings() -> BTreeMap<String, String> {
    [("EXAMPLE_API_KEY".to_owned(), "api.example.test".to_owned())]
        .into_iter()
        .collect()
}

fn text() -> String {
    format!("EXAMPLE_API_KEY={BOUND_VALUE}\nDATABASE_PASSWORD={LEASED_VALUE}\nPORT=3000\n")
}

fn named<'a>(list: &'a Value, name: &str) -> &'a Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == name)
        .unwrap_or_else(|| panic!("{name} missing"))
}

#[test]
fn a_bound_variable_gets_a_placeholder_and_others_are_leased() {
    let mut credentials = Credentials::default();
    let mut exchanges = Exchanges::default();
    let secrets = deliver(
        files(&text()),
        &bindings(),
        Profile::Standard,
        &mut credentials,
        &mut exchanges,
    );
    let (environment, withheld) = secrets.reply();
    let bound = named(&environment, "EXAMPLE_API_KEY");
    assert_eq!(bound["delivery"], "placeholder");
    let placeholder = bound["value"].as_str().unwrap();
    assert!(placeholder.starts_with("hol-guard-placeholder-"));
    assert!(exchanges.binds(&Host::parse("api.example.test").unwrap()));
    let leased = named(&environment, "DATABASE_PASSWORD");
    assert_eq!(leased["delivery"], "lease");
    assert_eq!(leased["value"], LEASED_VALUE);
    // Both values are known to the broker; the short one is withheld.
    assert!(credentials.known().found_in(BOUND_VALUE.as_bytes()));
    assert!(credentials.known().found_in(LEASED_VALUE.as_bytes()));
    assert_eq!(named(&withheld, "PORT")["reason"], "too_short");
    assert!(!withheld.to_string().contains("3000"));
}

#[test]
fn the_strict_profile_leases_nothing_and_still_exchanges() {
    let mut credentials = Credentials::default();
    let mut exchanges = Exchanges::default();
    let secrets = deliver(
        files(&text()),
        &bindings(),
        Profile::Strict,
        &mut credentials,
        &mut exchanges,
    );
    let (environment, withheld) = secrets.reply();
    assert_eq!(environment.as_array().unwrap().len(), 1);
    assert_eq!(
        named(&environment, "EXAMPLE_API_KEY")["delivery"],
        "placeholder"
    );
    assert_eq!(
        named(&withheld, "DATABASE_PASSWORD")["reason"],
        "lease_refused"
    );
    assert!(!withheld.to_string().contains(LEASED_VALUE));
}

#[test]
fn nothing_the_resident_reports_names_a_value() {
    let mut credentials = Credentials::default();
    let mut exchanges = Exchanges::default();
    let secrets = deliver(
        files(&text()),
        &bindings(),
        Profile::Strict,
        &mut credentials,
        &mut exchanges,
    );
    let shown = format!("{secrets:?} {exchanges:?} {credentials:?}");
    for value in [BOUND_VALUE, LEASED_VALUE] {
        assert!(!shown.contains(value), "{value}");
    }
    assert!(!shown.contains("hol-guard-placeholder-"));
}

#[test]
fn a_bound_value_that_would_break_its_header_is_withheld() {
    let mut credentials = Credentials::default();
    let mut exchanges = Exchanges::default();
    let text = "EXAMPLE_API_KEY=\"synthetic-bound\\r\\nX-Injected: 0001\"\n";
    let secrets = deliver(
        files(text),
        &bindings(),
        Profile::Standard,
        &mut credentials,
        &mut exchanges,
    );
    let (environment, withheld) = secrets.reply();
    assert!(environment.as_array().unwrap().is_empty());
    assert_eq!(
        named(&withheld, "EXAMPLE_API_KEY")["reason"],
        "not_one_header"
    );
    assert!(!exchanges.binds(&Host::parse("api.example.test").unwrap()));
}
