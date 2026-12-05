use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use super::*;

const PAGE: &str = "https://docs.example.test/guide/";

fn armed(covers: &mut Covers, call: &str, url: &str, now: Instant) {
    covers.open(call, url, now);
    covers.arm(call);
}

#[test]
fn a_cover_is_spent_once_and_only_on_its_exact_url() {
    let now = Instant::now();
    let mut covers = Covers::default();
    assert!(!covers.take(PAGE, now));
    armed(&mut covers, "1", PAGE, now);
    assert!(!covers.take("https://docs.example.test/faq/", now));
    assert!(!covers.take("https://other.example.test/guide/", now));
    assert!(covers.take(PAGE, now));
    assert!(!covers.take(PAGE, now));
}

#[test]
fn a_cover_forwards_nothing_until_its_call_is_written() {
    let now = Instant::now();
    let mut covers = Covers::default();
    covers.open("1", PAGE, now);
    assert!(!covers.take(PAGE, now));
    covers.arm("2");
    assert!(!covers.take(PAGE, now));
    covers.arm("1");
    assert!(covers.take(PAGE, now));
}

#[test]
fn an_answered_call_closes_only_its_own_cover() {
    let now = Instant::now();
    let mut covers = Covers::default();
    armed(&mut covers, "outer", PAGE, now);
    armed(&mut covers, "nested", PAGE, now);
    // The nested call's command spends one cover, and the nested call is answered.
    assert!(covers.take(PAGE, now));
    covers.close("nested");
    // The outer call still has its own cover, which it spends once.
    assert!(covers.take(PAGE, now));
    assert!(!covers.take(PAGE, now));
    covers.close("outer");
    assert!(covers.open.is_empty());
}

#[test]
fn a_closed_call_leaves_no_cover() {
    let now = Instant::now();
    let mut covers = Covers::default();
    armed(&mut covers, "1", PAGE, now);
    covers.close("1");
    assert!(!covers.take(PAGE, now));
}

#[test]
fn a_call_the_child_did_not_take_leaves_no_cover() {
    let url = "https://release-cover.example.test/";
    let message = json!({"jsonrpc": "2.0", "id": "release-cover"});
    open("\"release-cover\"", url);
    arm(&message);
    release(&message);
    assert!(!take(url));
}

#[test]
fn a_cover_expires() {
    let now = Instant::now();
    let mut covers = Covers::default();
    armed(&mut covers, "1", PAGE, now);
    assert!(!covers.take(PAGE, now + COVER_TTL));
    armed(&mut covers, "1", PAGE, now);
    assert!(covers.take(PAGE, now + COVER_TTL - Duration::from_secs(1)));
}

#[test]
fn covers_stay_bounded() {
    let now = Instant::now();
    let mut covers = Covers::default();
    armed(&mut covers, "first", "https://first.example.test/", now);
    for index in 0..MAX_COVERS {
        let call = format!("site{index}");
        armed(
            &mut covers,
            &call,
            &format!("https://site{index}.example.test/"),
            now,
        );
    }
    assert_eq!(MAX_COVERS, covers.open.len());
    assert!(!covers.take("https://first.example.test/", now));
    assert!(covers.take("https://site0.example.test/", now));
}

fn params(arguments: Value) -> Map<String, Value> {
    json!({"name": "browser_navigate", "arguments": arguments})
        .as_object()
        .cloned()
        .unwrap()
}

#[test]
fn only_a_web_url_argument_names_a_destination() {
    assert_eq!(Some(PAGE), call_destination(&params(json!({"url": PAGE}))));
    assert_eq!(
        Some("HTTP://docs.example.test/"),
        call_destination(&params(json!({"url": "HTTP://docs.example.test/"})))
    );
    for arguments in [
        json!({"url": "file:///etc/hosts"}),
        json!({"url": "javascript:alert(1)"}),
        json!({"url": 7}),
        json!({"element": "Search"}),
    ] {
        assert_eq!(None, call_destination(&params(arguments)));
    }
    assert_eq!(None, call_destination(&Map::new()));
}

#[test]
fn a_call_is_keyed_by_its_id() {
    assert_eq!(Some("7".to_owned()), call_key(&json!({"id": 7})));
    assert_eq!(Some("\"a\"".to_owned()), call_key(&json!({"id": "a"})));
    assert_eq!(None, call_key(&json!({"id": null})));
    assert_eq!(None, call_key(&json!({"method": "notifications/x"})));
}

#[test]
fn only_a_managed_relay_page_opens_and_closes_covers() {
    use crate::mcp_relay_browser_page::BrowserPage;
    let url = "https://page-cover.example.test/";
    let message =
        json!({"jsonrpc": "2.0", "id": "page-cover", "params": params(json!({"url": url}))});
    BrowserPage::default().cover(&message);
    arm(&message);
    assert!(!take(url));
    let mut page = BrowserPage::default();
    page.cover_protocol_commands();
    page.cover(&message);
    // Opened but not yet written: nothing is covered.
    assert!(!take(url));
    page.uncover(&message);
    arm(&message);
    assert!(!take(url));
    page.cover(&message);
    arm(&message);
    assert!(take(url));
    page.uncover(&message);
}
