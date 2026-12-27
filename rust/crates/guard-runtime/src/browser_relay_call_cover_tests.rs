use serde_json::json;

use super::*;

const PLAYWRIGHT: &str = "@playwright/mcp";
const SITE: &str = "https://shop.example.test";

fn params(name: &str, arguments: Value) -> Map<String, Value> {
    json!({"name": name, "arguments": arguments})
        .as_object()
        .cloned()
        .unwrap()
}

fn command(method: &str) -> CommandFacts {
    CommandFacts {
        method: method.to_owned(),
        site: None,
        url_bearing: false,
        destination: None,
        script_hashes: Vec::new(),
        params_digest: "ab".repeat(32),
        page_site: Some(SITE.to_owned()),
        input_release: false,
        error_page: false,
        moving: None,
    }
}

fn click() -> CallScope {
    call_scope(
        PLAYWRIGHT,
        &params("browser_click", json!({"ref": "e1"})),
        Some(SITE.to_owned()),
    )
}

#[test]
fn a_call_is_about_what_its_driver_profile_says() {
    for (package, tool, verb) in [
        (PLAYWRIGHT, "browser_click", BrowserVerbV1::Click),
        (PLAYWRIGHT, "browser_snapshot", BrowserVerbV1::Read),
        (
            PLAYWRIGHT,
            "browser_take_screenshot",
            BrowserVerbV1::Screenshot,
        ),
        (PLAYWRIGHT, "browser_tool_of_tomorrow", BrowserVerbV1::Other),
        ("chrome-devtools-mcp", "fill", BrowserVerbV1::Type),
        (
            "chrome-devtools-mcp",
            "evaluate_script",
            BrowserVerbV1::Evaluate,
        ),
    ] {
        let scope = call_scope(package, &params(tool, json!({})), None);
        assert_eq!(scope.verb, verb, "{tool}");
    }
    let navigate = call_scope(
        PLAYWRIGHT,
        &params("browser_navigate", json!({"url": "shop.example.test"})),
        None,
    );
    assert_eq!(navigate.verb, BrowserVerbV1::Navigate);
    assert_eq!(navigate.destination.as_deref(), Some("shop.example.test"));
}

#[test]
fn a_call_covers_its_commands_from_its_write_to_its_answer() {
    let now = Instant::now();
    let mut calls = Calls::default();
    let press = command("Input.dispatchMouseEvent");
    assert_eq!(calls.answer(&press, now), CallAnswer::Idle);
    calls.open("1", click(), now);
    assert_eq!(calls.answer(&press, now), CallAnswer::Idle);
    calls.arm("1");
    // One click is several commands, and each belongs to it.
    for _ in 0..3 {
        assert_eq!(calls.answer(&press, now), CallAnswer::Forward);
    }
    assert_eq!(
        calls.answer(&command("Network.getAllCookies"), now),
        CallAnswer::Ask
    );
    calls.close("1", Instant::now());
    assert_eq!(calls.answer(&press, now), CallAnswer::Idle);
    // Following a page needs no call.
    assert_eq!(
        calls.answer(&command("Page.enable"), now),
        CallAnswer::Forward
    );
}

#[test]
fn an_unanswered_call_stops_covering() {
    let now = Instant::now();
    let mut calls = Calls::default();
    calls.open("1", click(), now);
    calls.arm("1");
    let press = command("Input.dispatchMouseEvent");
    let before = now + CALL_TTL - Duration::from_secs(1);
    assert_eq!(calls.answer(&press, before), CallAnswer::Forward);
    assert_eq!(calls.answer(&press, now + CALL_TTL), CallAnswer::Idle);
}

#[test]
fn the_open_calls_are_bounded() {
    let now = Instant::now();
    let mut calls = Calls::default();
    for key in 0..=MAX_CALLS {
        calls.open(&key.to_string(), click(), now);
    }
    assert_eq!(calls.open.len(), MAX_CALLS);
    assert_eq!(calls.open[0].key, "1");
    // A call written twice under one id is one call.
    calls.open("1", click(), now);
    assert_eq!(calls.open.len(), MAX_CALLS);
}

#[test]
fn a_started_browser_page_opens_and_closes_its_call() {
    use crate::mcp_relay_browser_page::BrowserPage;
    let message = json!({
        "jsonrpc": "2.0",
        "id": "started-page",
        "params": params("browser_click", json!({"ref": "e1"})),
    });
    let key = crate::browser_relay_cover::call_key(&message).unwrap();
    let open = || {
        lock(shared())
            .open
            .iter()
            .any(|call| call.key == key && call.armed)
    };
    let mut page = BrowserPage::default();
    page.cover_protocol_commands(Coverage::Started(PLAYWRIGHT));
    page.cover(&message);
    assert!(!open());
    crate::browser_relay_cover::arm(&message);
    assert!(open());
    page.uncover(&message);
    assert!(!open());
}

#[test]
fn a_probe_covers_its_reads_until_it_returns() {
    let request = json!({"jsonrpc": "2.0", "id": "probe-cover", "method": "tools/call"});
    let key = crate::browser_relay_cover::call_key(&request).unwrap();
    let open = || lock(shared()).open.iter().any(|call| call.key == key);
    let cover = ProbeCover::new(&request);
    assert!(open());
    drop(cover);
    assert!(!open());
}
