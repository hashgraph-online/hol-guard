//! Held downloads of a browser Guard started (BPN-T062).

use guard_browser_relay::file_kind::FileKind;
use serde_json::json;

use super::tests::{decider, GUARD};
use super::*;

fn download(url: &str, kind: FileKind) -> Download {
    Download {
        url: url.to_owned(),
        name: "report.pdf".to_owned(),
        site: origin(url),
        kind,
        mismatch: false,
        size: 2048,
        sha256: "cd".repeat(32),
        plain: false,
        began: None,
    }
}

#[test]
fn a_held_download_is_asked_as_the_download_command_on_its_site() {
    let mut decider = decider(&["forward"]);
    let held = download("https://files.example.test/report.pdf", FileKind::Document);
    // Through the trait, as the relay calls it: a default that refuses would fail here.
    let relay: &mut dyn RelayDecider = &mut decider;
    assert_eq!(relay.download(&held), RelayDecision::Forward);
    let arguments = &decider.authority.decided[0]["params"]["arguments"];
    assert_eq!(arguments["method"], json!("Browser.setDownloadBehavior"));
    // The kind is readable; the name and size are not on the call.
    assert_eq!(arguments["params"], json!({"kind": "document"}));
    let mut kind = Map::new();
    kind.insert("kind".to_owned(), json!("document"));
    assert_eq!(
        arguments["paramsDigest"],
        json!(guard_browser_relay::command::params_digest(&kind))
    );
}

#[test]
fn approving_one_kind_of_file_never_covers_another() {
    let mut decider = decider(&["forward", "forward"]);
    let url = "https://files.example.test/setup-tool.pkg";
    decider.download(&download(url, FileKind::Document));
    decider.download(&download(url, FileKind::Installer));
    let digest = |index: usize| {
        decider.authority.decided[index]["params"]["arguments"]["paramsDigest"].clone()
    };
    assert_ne!(digest(0), digest(1));
}

#[test]
fn a_download_that_would_prompt_is_deleted_until_approved() {
    let mut decider = decider(&["elicit"]);
    let held = download(
        "https://files.example.test/setup-tool.pkg",
        FileKind::Installer,
    );
    assert!(matches!(
        decider.download(&held),
        RelayDecision::Hold { .. }
    ));
}

#[test]
fn a_file_whose_content_contradicts_its_name_is_refused_without_asking() {
    let mut decider = decider(&[]);
    let mut held = download("https://files.example.test/report.pdf", FileKind::Program);
    held.mismatch = true;
    assert_eq!(decider.download(&held), hold(MISMATCH));
    assert!(decider.authority.decided.is_empty());
}

#[test]
fn a_download_from_a_guard_page_is_refused_without_asking() {
    let mut decider = decider(&[]);
    let held = download(&format!("{GUARD}/export.json"), FileKind::Document);
    assert!(matches!(
        decider.download(&held),
        RelayDecision::Hold { .. }
    ));
    assert!(decider.authority.decided.is_empty());
}

#[test]
fn a_download_handed_to_the_driver_is_recorded_for_the_shell_card() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("setup-tool.pkg");
    std::fs::write(&file, b"payload").unwrap();
    let mut held = download(
        "https://files.example.test/setup-tool.pkg",
        FileKind::Program,
    );
    held.size = 7;
    let mut decider = decider(&[]).recording_downloads(root.path().to_path_buf());
    let relay: &mut dyn RelayDecider = &mut decider;
    relay.downloaded(&held, &file);
    let found = guard_command::browser_download_ledger::find(root.path(), &file).expect("recorded");
    assert_eq!(found.kind, "program");
    assert_eq!(found.site.as_deref(), Some("https://files.example.test"));
}

const FILES: &str = "https://files.example.test";

/// A click on `site` that was written to the driver at `at`.
fn clicked(site: &str, at: Instant) -> CallLedger {
    use crate::browser_relay_call_rules::CallScope;
    let calls = CallLedger::default();
    let scope = CallScope {
        verb: guard_contracts::BrowserVerbV1::Click,
        destination: None,
        origin: Some(site.to_owned()),
        arrived: Vec::new(),
    };
    let mut open = call_cover::lock(&calls);
    open.open("1", scope, at);
    open.arm("1");
    drop(open);
    calls
}

fn plain(began: Instant) -> Download {
    let mut held = download("https://files.example.test/report.pdf", FileKind::Document);
    held.plain = true;
    held.began = Some(began);
    held
}

#[test]
fn a_plain_document_a_click_brought_is_handed_over_once_without_a_card() {
    let now = Instant::now();
    let mut decider = decider(&["elicit"]);
    decider.calls = Some(clicked(FILES, now));
    assert_eq!(decider.download(&plain(now)), RelayDecision::Forward);
    assert!(decider.authority.decided.is_empty());
    // One click brings one file. The page's second one is asked about.
    assert_ne!(decider.download(&plain(now)), RelayDecision::Forward);
    assert_eq!(decider.authority.decided.len(), 1);
}

#[test]
fn a_document_that_begins_soon_after_the_click_was_answered_still_belongs_to_it() {
    let now = Instant::now();
    let second = std::time::Duration::from_secs(1);
    for (after, quiet) in [(2, true), (9, false)] {
        let mut decider = decider(&["elicit"]);
        let calls = clicked(FILES, now);
        call_cover::lock(&calls).close("1", now + second);
        decider.calls = Some(calls);
        let answer = decider.download(&plain(now + second * after));
        assert_eq!(answer == RelayDecision::Forward, quiet, "{after}");
    }
}

#[test]
fn any_other_download_is_asked_about_as_before() {
    let now = Instant::now();
    let later = now + std::time::Duration::from_secs(1);
    let mut unproven = plain(now);
    unproven.plain = false;
    let mut strict = plain(now);
    strict.kind = FileKind::Program;
    let mut undated = plain(now);
    undated.began = None;
    for (why, held, calls) in [
        ("not proven plain", unproven, Some(clicked(FILES, now))),
        ("a strict kind", strict, Some(clicked(FILES, now))),
        ("no known start", undated, Some(clicked(FILES, now))),
        ("before the click", plain(now), Some(clicked(FILES, later))),
        (
            "a click on another site",
            plain(now),
            Some(clicked("https://shop.example.test", now)),
        ),
        ("no click", plain(now), Some(CallLedger::default())),
        ("a browser Guard did not start", plain(now), None),
    ] {
        let mut decider = decider(&["elicit"]);
        decider.calls = calls;
        assert_ne!(decider.download(&held), RelayDecision::Forward, "{why}");
        assert_eq!(decider.authority.decided.len(), 1, "{why}");
    }
}

#[test]
fn a_file_during_the_persons_turn_is_not_saved_and_not_asked_about() {
    let now = Instant::now();
    let mut decider = decider(&["elicit"]);
    decider.calls = Some(clicked(FILES, now));
    decider.persons_turn = || true;
    assert_eq!(
        decider.download(&plain(now)),
        hold(browser_turn_loads::NO_FILES)
    );
    assert!(decider.authority.decided.is_empty());
}
