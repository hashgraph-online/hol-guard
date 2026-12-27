//! Top-level page loads of a browser Guard started (BPN-T058, BPN-T059).

use std::sync::{Arc, Mutex};
use std::time::Instant;

use guard_contracts::BrowserVerbV1;
use serde_json::json;

use super::tests::{decider, Scripted, GUARD};
use super::*;
use crate::browser_relay_call_rules::CallScope;

const OPENED: &str = "https://docs.example.test/guide";
const OTHER: &str = "https://bank.example.org/transfer";

fn load(url: &str) -> PageLoad {
    PageLoad {
        url: url.to_owned(),
        method: "GET".to_owned(),
        source: None,
        redirected: false,
        context: String::new(),
        body: Default::default(),
    }
}

fn form(url: &str, source: Option<&str>) -> PageLoad {
    PageLoad {
        method: "POST".to_owned(),
        source: source.map(str::to_owned),
        ..load(url)
    }
}

/// The calls in flight: one navigation to [`OPENED`], or none.
fn calls(navigating: bool) -> CallLedger {
    let calls: CallLedger = Arc::new(Mutex::default());
    if navigating {
        let mut open = call_cover::lock(&calls);
        let scope = CallScope {
            verb: BrowserVerbV1::Navigate,
            destination: Some(OPENED.to_owned()),
            origin: None,
            arrived: Vec::new(),
        };
        open.open("1", scope, Instant::now());
        open.arm("1");
    }
    calls
}

/// A decider whose driver server answers `pages` and whose relay server answers `protocol`.
fn gate(
    protocol: &[&'static str],
    pages: &'static [&'static str],
    navigating: bool,
) -> AuthorityDecider<Scripted> {
    let mut decider = decider(protocol).page_loads(PageLoads::new(
        "@playwright/mcp",
        Box::new(|| Some(vec![json!({"name": "browser_navigate", "inputSchema": {}})])),
        Box::new(|| Scripted::new(pages)),
    ));
    decider.calls = Some(calls(navigating));
    decider
}

fn asked(decider: &mut AuthorityDecider<Scripted>) -> Vec<Value> {
    let pages = decider.pages.as_mut().expect("a gate decider");
    let (authority, _) = pages.authority().expect("the tools are known");
    authority
        .decided
        .iter()
        .map(|message| message["params"].clone())
        .collect()
}

fn is_held(decision: &RelayDecision) -> bool {
    matches!(decision, RelayDecision::Hold { .. })
}

#[test]
fn the_load_an_allowed_navigation_asked_for_goes_on() {
    let mut decider = gate(&[], &[], true);
    assert_eq!(decider.page_load(&load(OPENED)), RelayDecision::Forward);
    assert!(asked(&mut decider).is_empty());
}

#[test]
fn any_other_load_is_the_drivers_own_call_to_open_it() {
    // A redirect away from the opened address, and a page that moves with no call running.
    for navigating in [true, false] {
        let mut decider = gate(&[], &["block", "forward"], navigating);
        let first = decider.page_load(&load(OTHER));
        assert!(is_held(&first), "{navigating}: {first:?}");
        assert_eq!(decider.page_load(&load(OTHER)), RelayDecision::Forward);
        let call = json!({"name": "browser_navigate", "arguments": {"url": OTHER}});
        assert_eq!(asked(&mut decider), vec![call.clone(), call]);
        assert!(decider.authority.decided.is_empty());
    }
}

#[test]
fn a_load_waits_until_the_driver_listed_its_tools() {
    let mut decider = decider(&[]).page_loads(PageLoads::new(
        "@playwright/mcp",
        Box::new(|| None),
        Box::new(|| unreachable!("nothing to ask with")),
    ));
    decider.calls = Some(calls(false));
    assert_eq!(decider.page_load(&load(OTHER)), hold(NO_TOOLS));
}

#[test]
fn a_form_sent_to_another_site_is_an_action_there() {
    // `null`, as a page with no referrer sends it, names no site either.
    for source in [Some("https://docs.example.test"), None] {
        let mut decider = gate(&["block"], &[], true);
        let decision = decider.page_load(&form(OTHER, source));
        assert!(is_held(&decision), "{source:?}: {decision:?}");
        assert!(asked(&mut decider).is_empty());
        let arguments = &decider.authority.decided[0]["params"]["arguments"];
        assert_eq!(arguments["method"], "Page.navigate");
        assert_eq!(arguments["params"], json!({"url": OTHER, "method": "POST"}));
    }
}

const WITHIN: &str = "https://shop.example.test/order";

#[test]
fn a_form_a_page_sends_within_its_site_on_its_own_is_an_action_there() {
    // A page the session may only read sends no form unasked, even to its own site; nor does a
    // page while a call that only reads it runs.
    for navigating in [false, true] {
        let mut decider = gate(&["block"], &["forward"], navigating);
        let decision = decider.page_load(&form(WITHIN, Some("https://docs.example.test")));
        assert!(is_held(&decision), "{navigating}: {decision:?}");
        assert!(asked(&mut decider).is_empty());
        let arguments = &decider.authority.decided[0]["params"]["arguments"];
        assert_eq!(arguments["method"], "Page.navigate");
        assert_eq!(
            arguments["params"],
            json!({"url": WITHIN, "method": "POST"})
        );
    }
}

#[test]
fn a_form_an_allowed_click_sends_within_its_site_reads_like_any_page_of_it() {
    let mut decider = gate(&[], &["forward"], false);
    clicking(&decider);
    let sent = form(WITHIN, Some("https://docs.example.test"));
    assert_eq!(decider.page_load(&sent), RelayDecision::Forward);
    assert_eq!(asked(&mut decider).len(), 1);
    assert!(decider.authority.decided.is_empty());
}

#[test]
fn a_click_allowed_on_another_site_does_not_send_the_form() {
    let mut decider = gate(&["block"], &["forward"], false);
    clicking(&decider);
    let sent = form(
        "https://pay.example.org/order",
        Some("https://shop.example.org"),
    );
    assert!(is_held(&decider.page_load(&sent)));
    assert!(asked(&mut decider).is_empty());
    assert_eq!(decider.authority.decided.len(), 1);
}

/// A click on the opened site is in flight.
fn clicking(decider: &AuthorityDecider<Scripted>) {
    let calls = decider.calls.as_ref().expect("a ledger");
    let mut open = call_cover::lock(calls);
    let scope = CallScope {
        verb: BrowserVerbV1::Click,
        destination: None,
        origin: Some("https://docs.example.test".to_owned()),
        arrived: Vec::new(),
    };
    open.open("1", scope, Instant::now());
    open.arm("1");
}

/// The driver's snapshot script on the page [`OTHER`] shows.
fn snapshot() -> CommandFacts {
    super::tests::facts("Runtime.evaluate", Some("https://bank.example.org"), None)
}

#[test]
fn a_call_reads_the_page_it_was_allowed_to_move_to() {
    let mut decider = gate(&[], &["block", "forward"], false);
    clicking(&decider);
    let snapshot = snapshot();
    assert_eq!(
        decider.call_decision(&snapshot),
        None,
        "not the call's page yet"
    );
    assert!(is_held(&decider.page_load(&load(OTHER))));
    assert_eq!(
        decider.call_decision(&snapshot),
        None,
        "a refused load moves nothing"
    );
    assert_eq!(decider.page_load(&load(OTHER)), RelayDecision::Forward);
    assert_eq!(
        decider.call_decision(&snapshot),
        Some(RelayDecision::Forward)
    );
    let elsewhere =
        super::tests::facts("Runtime.evaluate", Some("https://other.example.net"), None);
    assert_eq!(decider.call_decision(&elsewhere), None);
}

#[test]
fn a_call_reads_the_site_it_was_allowed_to_send_a_form_to() {
    let mut decider = gate(&["forward"], &[], false);
    clicking(&decider);
    let sent = form(OTHER, Some("https://docs.example.test"));
    assert_eq!(decider.page_load(&sent), RelayDecision::Forward);
    assert_eq!(
        decider.call_decision(&snapshot()),
        Some(RelayDecision::Forward)
    );
}

#[test]
fn a_guard_page_never_loads() {
    let mut decider = gate(&[], &[], true);
    let decision = decider.page_load(&load(&format!("{GUARD}/approvals")));
    assert!(is_held(&decision), "{decision:?}");
    assert!(asked(&mut decider).is_empty());
}

#[test]
fn a_load_that_would_send_private_text_away_is_asked_even_during_an_allowed_navigation() {
    let mut decider = gate(&[], &["block", "forward"], true);
    decider.authority.leaves = Some(true);
    assert!(is_held(&decider.page_load(&load(OPENED))));
    // The question is the driver's own call, so an approval of it lets the same load go on.
    assert_eq!(decider.page_load(&load(OPENED)), RelayDecision::Forward);
    let call = json!({"name": "browser_navigate", "arguments": {"url": OPENED}});
    assert_eq!(asked(&mut decider), vec![call.clone(), call]);
}

#[test]
fn a_leaking_load_no_call_covers_is_asked_about_once() {
    let mut decider = gate(&[], &["forward"], false);
    decider.authority.leaves = Some(true);
    assert_eq!(decider.page_load(&load(OPENED)), RelayDecision::Forward);
    assert_eq!(asked(&mut decider).len(), 1);
}

#[test]
fn a_load_nothing_could_check_in_time_is_held() {
    let mut decider = gate(&[], &[], true);
    decider.authority.leaves = None;
    assert_eq!(decider.page_load(&load(OPENED)), hold(LEAVES));
    // With no driver call to ask with, a leaking load is held too.
    let mut decider = super::tests::decider(&[]);
    decider.authority.leaves = Some(true);
    assert!(is_held(&decider.page_load(&load(OPENED))));
}

#[test]
fn a_page_of_this_computer_needs_no_answer_from_the_resident() {
    let mut decider = gate(&[], &["forward"], false);
    decider.authority.leaves = None;
    assert_eq!(
        decider.page_load(&load("http://localhost:3000/")),
        RelayDecision::Forward
    );
}

#[test]
fn the_persons_pages_load_unasked_and_carry_no_private_text() {
    let mut decider = gate(&[], &["block"], false);
    decider.persons_turn = || true;
    decider.authority.leaves = Some(false);
    // A sign-in moves between sites and sends forms, and none of it is a review.
    assert_eq!(decider.page_load(&load(OTHER)), RelayDecision::Forward);
    let sent = form(OTHER, Some("https://docs.example.test"));
    assert_eq!(decider.page_load(&sent), RelayDecision::Forward);
    for leaves in [Some(true), None] {
        decider.authority.leaves = leaves;
        assert_eq!(decider.page_load(&load(OTHER)), hold(LEAVES));
    }
    assert!(decider.authority.decided.is_empty());
    assert!(asked(&mut decider).is_empty());
    // Afterwards the same move is asked about again.
    decider.persons_turn = || false;
    decider.authority.leaves = Some(false);
    assert!(is_held(&decider.page_load(&load(OTHER))));
}
