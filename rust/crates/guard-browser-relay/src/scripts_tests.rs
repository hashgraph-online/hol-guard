//! The script inventory a tracked page carries into command facts (BP-T086).

use std::sync::Arc;

use serde_json::json;

use crate::caps::SCRIPT_HASHES_PER_TARGET;
use crate::command::{facts, parse_command};
use crate::scripts::PageScripts;
use crate::targets::Tracker;

const DOCS: &str = "https://docs.example.com";

fn hash(index: usize) -> String {
    format!("{index:064x}")
}

/// A page on `url` with its main frame in context 1 and a subframe in context 2.
fn page_on(url: &str) -> Tracker {
    let mut tracker = Tracker::for_page("P1");
    tracker.observe(
        "Page.frameNavigated",
        &json!({"frame": {"id": "F1", "url": url}}),
        None,
    );
    for (id, frame) in [(1, "F1"), (2, "F2")] {
        tracker.observe(
            "Runtime.executionContextCreated",
            &json!({"context": {"id": id, "auxData": {"frameId": frame}}}),
            None,
        );
    }
    tracker
}

fn parsed(tracker: &mut Tracker, context: i64, hash: &str) {
    tracker.observe(
        "Debugger.scriptParsed",
        &json!({"scriptId": "7", "url": "https://cdn.example.com/app.js", "executionContextId": context, "hash": hash}),
        None,
    );
}

fn inventory(tracker: &Tracker) -> (String, Arc<PageScripts>) {
    tracker.page_scripts(None).expect("the page has a site")
}

#[test]
fn a_main_frame_script_is_kept_lowercased_once() {
    let mut tracker = page_on("https://docs.example.com/guide");
    parsed(&mut tracker, 1, &hash(1).to_ascii_uppercase());
    parsed(&mut tracker, 1, &hash(1));
    parsed(&mut tracker, 1, &hash(2));
    let (origin, scripts) = inventory(&tracker);
    assert_eq!(origin, DOCS);
    assert_eq!(
        scripts.hashes.iter().cloned().collect::<Vec<_>>(),
        [hash(1), hash(2)]
    );
    assert!(scripts.complete);
}

#[test]
fn a_subframe_script_belongs_to_another_document() {
    let mut tracker = page_on("https://docs.example.com/");
    parsed(&mut tracker, 2, &hash(3));
    let (_, scripts) = inventory(&tracker);
    assert!(scripts.hashes.is_empty());
    assert!(scripts.complete);
}

#[test]
fn a_script_the_tracker_cannot_place_or_read_makes_the_inventory_incomplete() {
    let mut unplaced = page_on("https://docs.example.com/");
    parsed(&mut unplaced, 9, &hash(4));
    assert!(!inventory(&unplaced).1.complete);
    assert!(inventory(&unplaced).1.hashes.is_empty());
    for bad in ["not-a-hash", &hash(5)[1..], &format!("{}g", &hash(5)[1..])] {
        let mut unreadable = page_on("https://docs.example.com/");
        parsed(&mut unreadable, 1, bad);
        assert!(!inventory(&unreadable).1.complete, "{bad}");
        assert!(inventory(&unreadable).1.hashes.is_empty(), "{bad}");
    }
}

#[test]
fn the_inventory_stops_at_its_cap_and_says_so() {
    let mut tracker = page_on("https://docs.example.com/");
    for index in 0..=SCRIPT_HASHES_PER_TARGET {
        parsed(&mut tracker, 1, &hash(index));
    }
    let (_, scripts) = inventory(&tracker);
    assert_eq!(scripts.hashes.len(), SCRIPT_HASHES_PER_TARGET);
    assert!(!scripts.hashes.contains(&hash(SCRIPT_HASHES_PER_TARGET)));
    assert!(!scripts.complete);
}

#[test]
fn a_committed_navigation_starts_a_new_inventory() {
    let mut tracker = page_on("https://docs.example.com/");
    parsed(&mut tracker, 9, &hash(6));
    parsed(&mut tracker, 1, &hash(7));
    tracker.note_navigation(None, None);
    assert_eq!(tracker.page_scripts(None), None);
    tracker.observe(
        "Page.frameNavigated",
        &json!({"frame": {"id": "F1", "url": "https://shop.example.com/"}}),
        None,
    );
    let (origin, scripts) = inventory(&tracker);
    assert_eq!(origin, "https://shop.example.com");
    assert_eq!(*scripts, PageScripts::default());
}

#[test]
fn a_subframe_navigation_keeps_the_page_inventory() {
    let mut tracker = page_on("https://docs.example.com/");
    parsed(&mut tracker, 1, &hash(8));
    tracker.observe(
        "Page.frameNavigated",
        &json!({"frame": {"id": "F2", "parentId": "F1", "url": "https://ads.example.net/"}}),
        None,
    );
    assert!(inventory(&tracker).1.hashes.contains(&hash(8)));
}

#[test]
fn command_facts_share_the_inventory_without_copying_it() {
    let mut tracker = page_on("https://docs.example.com/");
    parsed(&mut tracker, 1, &hash(9));
    let command = parse_command(r#"{"id":1,"method":"Page.captureScreenshot"}"#).unwrap();
    let first = facts(&command, &tracker).page_scripts.unwrap();
    let second = facts(&command, &tracker).page_scripts.unwrap();
    assert!(Arc::ptr_eq(&first.1, &second.1));
    assert_eq!(first.0, DOCS);
    parsed(&mut tracker, 1, &hash(10));
    let third = facts(&command, &tracker).page_scripts.unwrap();
    assert!(!Arc::ptr_eq(&first.1, &third.1));
    assert_eq!(
        first.1.hashes.len(),
        1,
        "facts already handed out keep their set"
    );
    assert_eq!(third.1.hashes.len(), 2);
}

#[test]
fn a_target_without_a_site_has_no_inventory() {
    let tracker = Tracker::for_browser();
    let command = parse_command(r#"{"id":1,"method":"Page.captureScreenshot"}"#).unwrap();
    assert_eq!(facts(&command, &tracker).page_scripts, None);
}
