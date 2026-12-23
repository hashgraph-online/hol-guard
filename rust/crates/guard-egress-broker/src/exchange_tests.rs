use super::*;

fn host(name: &str) -> Host {
    Host::parse(name).unwrap()
}

const VALUE: &str = "synthetic-exchange-value-0001";

#[test]
fn a_placeholder_is_swapped_only_at_its_host() {
    let mut exchanges = Exchanges::default();
    let placeholder = exchanges
        .bind(host("api.example.test"), Zeroizing::new(VALUE.to_owned()))
        .unwrap();
    assert!(placeholder.starts_with(PLACEHOLDER_PREFIX));
    assert!(!placeholder.contains(VALUE));
    let header = format!("Bearer {placeholder}");
    assert_eq!(
        exchanges.swapped(&host("api.example.test"), &header),
        format!("Bearer {VALUE}")
    );
    assert_eq!(
        exchanges.swapped(&host("other.example.test"), &header),
        header
    );
    assert!(exchanges.binds(&host("api.example.test")));
    assert!(!exchanges.binds(&host("other.example.test")));
}

#[test]
fn each_value_gets_its_own_placeholder() {
    let mut exchanges = Exchanges::default();
    let first = exchanges
        .bind(host("api.example.test"), Zeroizing::new(VALUE.to_owned()))
        .unwrap();
    let second = exchanges
        .bind(host("api.example.test"), Zeroizing::new(VALUE.to_owned()))
        .unwrap();
    assert_ne!(first, second);
}

#[test]
fn an_empty_value_or_a_full_session_binds_nothing() {
    let mut exchanges = Exchanges::default();
    assert!(exchanges
        .bind(host("api.example.test"), Zeroizing::new(String::new()))
        .is_none());
    for value in [
        "synthetic-token\r\nX-Injected: 1",
        "synthetic-line-one\nsynthetic-line-two",
        "synthetic\u{7f}token",
    ] {
        assert!(exchanges
            .bind(host("api.example.test"), Zeroizing::new(value.to_owned()))
            .is_none());
    }
    assert!(exchanges
        .bind(
            host("api.example.test"),
            Zeroizing::new("synthetic\ttoken".to_owned())
        )
        .is_some());
    for _ in 1..MAX_EXCHANGES {
        exchanges
            .bind(host("api.example.test"), Zeroizing::new(VALUE.to_owned()))
            .unwrap();
    }
    assert!(exchanges
        .bind(host("api.example.test"), Zeroizing::new(VALUE.to_owned()))
        .is_none());
}

#[test]
fn the_debug_form_names_hosts_only() {
    let mut exchanges = Exchanges::default();
    exchanges.bind(host("api.example.test"), Zeroizing::new(VALUE.to_owned()));
    let shown = format!("{exchanges:?}");
    assert!(shown.contains("api.example.test"));
    assert!(!shown.contains(VALUE));
    assert!(!shown.contains(PLACEHOLDER_PREFIX));
}
