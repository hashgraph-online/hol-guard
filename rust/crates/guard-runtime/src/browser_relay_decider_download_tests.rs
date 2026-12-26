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
