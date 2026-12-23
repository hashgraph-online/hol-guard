//! A started browser's commands, decided by the calls in flight before the resident.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use guard_contracts::BrowserVerbV1;

use super::tests::{decider, facts, Scripted, GUARD};
use super::*;
use crate::browser_live::control;
use crate::browser_relay_call_rules::CallScope;

const SITE: &str = "https://shop.example.test";

fn started(verdicts: &[&'static str], calls: &CallLedger) -> AuthorityDecider<Scripted> {
    let mut decider = decider(verdicts);
    decider.calls = Some(calls.clone());
    decider
}

fn in_flight(verb: BrowserVerbV1) -> CallLedger {
    let calls: CallLedger = Arc::new(Mutex::default());
    {
        let mut open = call_cover::lock(&calls);
        let scope = CallScope {
            verb,
            destination: None,
            origin: None,
            arrived: Vec::new(),
        };
        open.open("1", scope, Instant::now());
        open.arm("1");
    }
    calls
}

#[test]
fn an_allowed_click_sends_its_input_without_asking_again() {
    let mut decider = started(&[], &in_flight(BrowserVerbV1::Click));
    for method in ["Runtime.callFunctionOn", "Input.dispatchMouseEvent"] {
        assert_eq!(
            decider.decide(&facts(method, Some(SITE), None)),
            RelayDecision::Forward
        );
    }
    assert!(decider.authority.decided.is_empty());
}

#[test]
fn a_pause_holds_the_commands_of_an_allowed_call() {
    let home = tempfile::tempdir().unwrap();
    let file = home.path().join(crate::local_store_read::STORE_FILE_NAME);
    let store = rusqlite::Connection::open(file).unwrap();
    crate::browser_live::prepare(&store).unwrap();
    let pause = control::Change::Pause {
        cause: control::Cause::User,
        site: None,
    };
    let now = crate::browser_live::now_unix();
    control::apply(&store, "s", "codex", pause, now).unwrap();
    let mut decider = started(&[], &in_flight(BrowserVerbV1::Click)).held_by(SessionHold::of(
        home.path().to_path_buf(),
        Some("s".to_owned()),
    ));
    assert_eq!(
        decider.decide(&facts("Input.dispatchMouseEvent", Some(SITE), None)),
        hold(control::PAUSED_LINE)
    );
    assert!(decider.authority.decided.is_empty());
}

#[test]
fn a_command_outside_the_call_is_decided_by_the_resident() {
    let mut decider = started(&["block"], &in_flight(BrowserVerbV1::Click));
    assert!(matches!(
        decider.decide(&facts("Network.getAllCookies", Some(SITE), None)),
        RelayDecision::Hold { .. }
    ));
    assert_eq!(decider.authority.decided.len(), 1);
}

#[test]
fn a_command_with_no_call_in_flight_is_held_without_asking() {
    let calls: CallLedger = Arc::new(Mutex::default());
    let mut decider = started(&[], &calls);
    assert_eq!(
        decider.decide(&facts("Input.dispatchMouseEvent", Some(SITE), None)),
        hold(NO_CALL)
    );
    assert_eq!(
        decider.decide(&facts("Page.enable", Some(SITE), None)),
        RelayDecision::Forward
    );
}

#[test]
fn an_allowed_call_never_reaches_a_guard_page() {
    let mut decider = started(&[], &in_flight(BrowserVerbV1::Click));
    assert!(matches!(
        decider.decide(&facts("Input.dispatchMouseEvent", Some(GUARD), None)),
        RelayDecision::Hold { .. }
    ));
    // A command that names only an object is on the page its session shows.
    let mut unnamed = facts("Runtime.callFunctionOn", None, None);
    unnamed.page_site = Some(GUARD.to_owned());
    assert!(matches!(
        decider.decide(&unnamed),
        RelayDecision::Hold { .. }
    ));
    assert!(decider.authority.decided.is_empty());
}
