//! BP-T086: the main document's script inventory, as the `page.script_hashes` fact.

use serde_json::{json, Value};

use crate::caps::SCRIPT_HASHES_PER_TARGET;
use crate::command::{facts, parse_command};
use crate::targets::{Scope, Tracker};

const PAGE_WORLD: i64 = 1;
const ISOLATED_WORLD: i64 = 2;
const CHILD_WORLD: i64 = 3;

fn hash(seed: usize) -> String {
    format!("{seed:064x}")
}

/// A page on `https://docs.example.com` with a child frame, the main frame's page world, an
/// isolated world on the main frame, and the child frame's page world.
fn page() -> Tracker {
    let mut tracker = Tracker::for_page("P1");
    for (method, params) in [
        (
            "Page.frameNavigated",
            json!({"frame": {"id": "F1", "url": "https://docs.example.com/"}}),
        ),
        (
            "Page.frameNavigated",
            json!({"frame": {"id": "F2", "parentId": "F1", "url": "https://ads.example.net/"}}),
        ),
        (
            "Runtime.executionContextCreated",
            json!({"context": {"id": PAGE_WORLD, "auxData": {"frameId": "F1", "isDefault": true}}}),
        ),
        (
            "Runtime.executionContextCreated",
            json!({"context": {"id": ISOLATED_WORLD, "auxData": {"frameId": "F1", "isDefault": false}}}),
        ),
        (
            "Runtime.executionContextCreated",
            json!({"context": {"id": CHILD_WORLD, "auxData": {"frameId": "F2", "isDefault": true}}}),
        ),
    ] {
        tracker.observe(method, &params, None);
    }
    tracker
}

fn parsed(tracker: &mut Tracker, context: i64, hash: &str) {
    tracker.observe(
        "Debugger.scriptParsed",
        &json!({"scriptId": "1", "executionContextId": context, "hash": hash, "url": "https://docs.example.com/app.js"}),
        None,
    );
}

fn main_document(tracker: &Tracker) -> Vec<String> {
    tracker.script_hashes(Scope::default())
}

#[test]
fn only_scripts_in_the_main_documents_page_world_are_inventoried() {
    let mut tracker = page();
    parsed(&mut tracker, PAGE_WORLD, &hash(2));
    parsed(&mut tracker, PAGE_WORLD, &hash(1).to_ascii_uppercase());
    parsed(&mut tracker, PAGE_WORLD, &hash(2));
    parsed(&mut tracker, ISOLATED_WORLD, &hash(3));
    parsed(&mut tracker, CHILD_WORLD, &hash(4));
    parsed(&mut tracker, 99, &hash(5));
    for not_sha256 in ["", "abc", &"g".repeat(64), &"a".repeat(40)] {
        parsed(&mut tracker, PAGE_WORLD, not_sha256);
    }
    assert_eq!(main_document(&tracker), [hash(1), hash(2)]);
    let child = Scope {
        frame_id: Some("F2"),
        ..Scope::default()
    };
    assert!(tracker.script_hashes(child).is_empty());
    let page_world = Scope {
        context_id: Some(PAGE_WORLD),
        ..Scope::default()
    };
    assert_eq!(tracker.script_hashes(page_world), [hash(1), hash(2)]);
}

#[test]
fn a_new_main_document_starts_a_new_inventory_and_none_shows_while_navigating() {
    let mut tracker = page();
    parsed(&mut tracker, PAGE_WORLD, &hash(1));
    tracker.note_navigation(None, None);
    assert!(main_document(&tracker).is_empty());
    tracker.observe(
        "Page.frameNavigated",
        &json!({"frame": {"id": "F1", "url": "https://docs.example.com/next"}}),
        None,
    );
    assert!(main_document(&tracker).is_empty());
    parsed(&mut tracker, PAGE_WORLD, &hash(7));
    assert_eq!(main_document(&tracker), [hash(7)]);
}

#[test]
fn an_inventory_past_the_cap_is_dropped_whole_until_the_next_document() {
    let mut tracker = page();
    for seed in 0..SCRIPT_HASHES_PER_TARGET {
        parsed(&mut tracker, PAGE_WORLD, &hash(seed));
    }
    assert_eq!(main_document(&tracker).len(), SCRIPT_HASHES_PER_TARGET);
    parsed(&mut tracker, PAGE_WORLD, &hash(0));
    assert_eq!(main_document(&tracker).len(), SCRIPT_HASHES_PER_TARGET);
    parsed(&mut tracker, PAGE_WORLD, &hash(SCRIPT_HASHES_PER_TARGET));
    assert!(main_document(&tracker).is_empty());
    parsed(&mut tracker, PAGE_WORLD, &hash(0));
    assert!(main_document(&tracker).is_empty());
    tracker.observe(
        "Page.frameNavigated",
        &json!({"frame": {"id": "F1", "url": "https://docs.example.com/"}}),
        None,
    );
    parsed(&mut tracker, PAGE_WORLD, &hash(0));
    assert_eq!(main_document(&tracker), [hash(0)]);
}

#[test]
fn a_command_carries_the_inventory_only_when_it_acts_on_the_main_document() {
    let mut tracker = page();
    parsed(&mut tracker, PAGE_WORLD, &hash(1));
    let carried = |text: Value, tracker: &Tracker| {
        facts(&parse_command(&text.to_string()).unwrap(), tracker).script_hashes
    };
    assert_eq!(
        carried(
            json!({"id": 1, "method": "Page.captureScreenshot"}),
            &tracker
        ),
        [hash(1)]
    );
    assert_eq!(
        carried(
            json!({"id": 2, "method": "Runtime.evaluate", "params": {"expression": "1", "contextId": PAGE_WORLD}}),
            &tracker
        ),
        [hash(1)]
    );
    for other in [
        json!({"id": 3, "method": "Page.navigate", "params": {"url": "https://docs.example.com/"}}),
        json!({"id": 4, "method": "Runtime.evaluate", "params": {"expression": "1", "contextId": CHILD_WORLD}}),
        json!({"id": 5, "method": "DOM.focus", "params": {"nodeId": 7}}),
    ] {
        assert!(carried(other.clone(), &tracker).is_empty(), "{other}");
    }
    let mut opaque = Tracker::for_page("P1");
    opaque.observe(
        "Page.frameNavigated",
        &json!({"frame": {"id": "F1", "url": "about:blank"}}),
        None,
    );
    opaque.observe(
        "Runtime.executionContextCreated",
        &json!({"context": {"id": PAGE_WORLD, "auxData": {"frameId": "F1", "isDefault": true}}}),
        None,
    );
    parsed(&mut opaque, PAGE_WORLD, &hash(1));
    assert!(carried(
        json!({"id": 6, "method": "Page.captureScreenshot"}),
        &opaque
    )
    .is_empty());
}
