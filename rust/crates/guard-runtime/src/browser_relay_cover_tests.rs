use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use super::*;

const PAGE: &str = "https://docs.example.test/guide/";

#[test]
fn a_cover_is_spent_once_and_only_on_its_exact_url() {
    let now = Instant::now();
    let mut covers = Covers::default();
    assert!(!covers.take(PAGE, now));
    covers.open(PAGE, now);
    assert!(!covers.take("https://docs.example.test/faq/", now));
    assert!(!covers.take("https://other.example.test/guide/", now));
    assert!(covers.take(PAGE, now));
    assert!(!covers.take(PAGE, now));
}

#[test]
fn an_answered_call_closes_its_cover() {
    let now = Instant::now();
    let mut covers = Covers::default();
    covers.open(PAGE, now);
    covers.open(PAGE, now);
    covers.close(PAGE);
    assert!(covers.take(PAGE, now));
    assert!(!covers.take(PAGE, now));
}

#[test]
fn a_cover_expires() {
    let now = Instant::now();
    let mut covers = Covers::default();
    covers.open(PAGE, now);
    assert!(!covers.take(PAGE, now + COVER_TTL));
    covers.open(PAGE, now);
    assert!(covers.take(PAGE, now + COVER_TTL - Duration::from_secs(1)));
}

#[test]
fn covers_stay_bounded() {
    let now = Instant::now();
    let mut covers = Covers::default();
    covers.open("https://first.example.test/", now);
    for index in 0..MAX_COVERS {
        covers.open(&format!("https://site{index}.example.test/"), now);
    }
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
fn only_a_managed_relay_page_opens_and_closes_covers() {
    use crate::mcp_relay_browser_page::BrowserPage;
    let url = "https://page-cover.example.test/";
    let call = params(json!({"url": url}));
    let message = json!({"jsonrpc": "2.0", "id": 1, "params": call.clone()});
    BrowserPage::default().cover(&call);
    assert!(!take(url));
    let mut page = BrowserPage::default();
    page.cover_protocol_commands();
    page.cover(&call);
    page.uncover(&message);
    assert!(!take(url));
    page.cover(&call);
    assert!(take(url));
}
