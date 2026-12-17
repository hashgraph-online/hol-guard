use super::*;
use crate::request::parse_head;

fn head(header: &str) -> Head {
    parse_head(
        format!(
            "GET http://{SELF_CHECK_HOST}/ HTTP/1.1\r\nHost: {SELF_CHECK_HOST}\r\n{header}\r\n"
        )
        .as_bytes(),
    )
    .unwrap()
}

#[test]
fn a_bound_placeholder_is_exchanged() {
    let mut exchanges = Exchanges::default();
    let placeholder = bind(&mut exchanges).unwrap();
    assert!(placeholder.starts_with(PLACEHOLDER_PREFIX));
    assert!(exchanged(
        &exchanges,
        false,
        &head(&format!("X-Guard-Self-Check: {placeholder}\r\n"))
    ));
}

#[test]
fn anything_else_is_not_exchanged() {
    let mut exchanges = Exchanges::default();
    let placeholder = bind(&mut exchanges).unwrap();
    let mut elsewhere = Exchanges::default();
    let other = elsewhere
        .bind(
            Host::parse("api.example.test").unwrap(),
            Zeroizing::new("synthetic-value-0001".to_owned()),
        )
        .unwrap();
    for header in [
        String::new(),
        "X-Guard-Self-Check: not-a-placeholder\r\n".to_owned(),
        format!("X-Guard-Self-Check: {PLACEHOLDER_PREFIX}00\r\n"),
        format!("X-Guard-Self-Check: {other}\r\n"),
        format!("X-Guard-Self-Check: {placeholder}\r\nX-Guard-Self-Check: {placeholder}\r\n"),
        format!("X-Guard-Self-Check: {placeholder} {PLACEHOLDER_PREFIX}00\r\n"),
    ] {
        assert!(!exchanged(&exchanges, false, &head(&header)), "{header:?}");
    }
    // The same placeholder, with no binding for the self-check host.
    assert!(!exchanged(
        &elsewhere,
        false,
        &head(&format!("X-Guard-Self-Check: {placeholder}\r\n"))
    ));
}

#[test]
fn each_session_gets_its_own_placeholder() {
    let (mut first, mut second) = (Exchanges::default(), Exchanges::default());
    assert_ne!(bind(&mut first), bind(&mut second));
    assert!(first.binds(&host()));
}

#[test]
fn a_credential_lent_at_the_host_takes_the_request_off_the_exchange() {
    let mut exchanges = Exchanges::default();
    let placeholder = bind(&mut exchanges).unwrap();
    let request = head(&format!("X-Guard-Self-Check: {placeholder}\r\n"));
    assert!(exchanged(&exchanges, false, &request));
    assert!(!exchanged(&exchanges, true, &request));
}
