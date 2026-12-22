use super::*;
use crate::browser_driver_match::{match_browser_driver, BrowserToolCallIdentity};
use crate::browser_first_party_drivers::first_party_browser_drivers;
use guard_contracts::BrowserScriptTouchV1;
use serde_json::json;

#[test]
fn a_loaded_file_counts_its_sites_and_nothing_else() {
    let folder = tempfile::tempdir().expect("folder");
    let path = folder.path().join("state.json");
    let state = json!({
        "cookies": [
            {"name": "a", "value": "synthetic", "domain": ".example.test"},
            {"name": "b", "value": "synthetic", "domain": "app.example.test"},
            {"name": "c", "value": "synthetic", "domain": "other.test"}
        ],
        "origins": [{"origin": "https://third.test", "localStorage": []}]
    });
    std::fs::write(&path, state.to_string()).expect("written");
    assert_eq!(sites_inside(&path), Some(3));
    std::fs::write(&path, "{\"theme\": \"dark\"}").expect("written");
    assert_eq!(sites_inside(&path), None);
    std::fs::write(&path, "not json").expect("written");
    assert_eq!(sites_inside(&path), None);
    assert_eq!(sites_inside(folder.path()), None);
}

#[test]
fn a_secret_shaped_file_name_is_marked_and_never_opened() {
    let folder = tempfile::tempdir().expect("folder");
    std::fs::write(folder.path().join("state.json"), "{\"cookies\": []}").expect("written");
    let facts = |hidden: bool| {
        let secret = move |_: &str| hidden;
        let places = CallPlaces {
            workspace: Some(folder.path()),
            home: None,
            secret: &secret,
            open_files: true,
        };
        sign_in_file(BrowserSignInFileUseV1::Load, Some("state.json"), &places)
    };
    assert_eq!(facts(false).sites, Some(0));
    let hidden = facts(true);
    assert_eq!(hidden.sites, None);
    assert_eq!(
        hidden.file.expect("file").strict,
        Some(BrowserUploadStrictV1::SecretShaped)
    );
}

fn facts_of(server: &str, tool: &str, arguments: Value) -> BrowserCallFactsV1 {
    facts_with(server, tool, arguments, &|_| false)
}

fn facts_with(
    server: &str,
    tool: &str,
    arguments: Value,
    secret: &dyn Fn(&str) -> bool,
) -> BrowserCallFactsV1 {
    let drivers = first_party_browser_drivers();
    let name = format!("mcp__{server}__{tool}");
    let call = BrowserToolCallIdentity::named(&name, Some(server), Some(tool));
    let matched = match_browser_driver(drivers, &call).expect("matched");
    let places = CallPlaces {
        workspace: None,
        home: None,
        secret,
        open_files: true,
    };
    call_facts(&matched, arguments.as_object().expect("object"), &places)
}

#[test]
fn a_script_call_names_what_the_script_touches() {
    let facts = facts_of(
        "playwright",
        "browser_evaluate",
        json!({"function": "() => fetch('/x', {body: document.cookie})"}),
    );
    let touched = facts.script_touches.expect("scanned");
    assert!(touched.contains(&BrowserScriptTouchV1::Cookies));
    assert!(touched.contains(&BrowserScriptTouchV1::Request));
    let plain = facts_of(
        "playwright",
        "browser_evaluate",
        json!({"function": "() => document.title"}),
    );
    assert_eq!(plain.script_touches, Some(Vec::new()));
    let click = facts_of("playwright", "browser_click", json!({"element": "Next"}));
    assert!(click.is_empty());
}

#[test]
fn a_saved_sign_in_names_its_file_and_no_count() {
    let facts = facts_of(
        "playwright",
        "browser_storage_state",
        json!({"filename": "state.json"}),
    );
    let saved = facts.sign_in_file.expect("sign-in file");
    assert_eq!(saved.direction, BrowserSignInFileUseV1::Save);
    assert!(saved.file.is_some());
    assert_eq!(saved.sites, None);
}

#[test]
fn a_script_cut_before_it_was_stored_is_marked_as_partly_read() {
    let cut = |text: &str| text.ends_with('\u{2026}');
    let facts = |script: &str| {
        facts_with(
            "playwright",
            "browser_evaluate",
            json!({ "function": script }),
            &cut,
        )
    };
    let shortened = facts("() => { const rows = []; \u{2026}");
    assert_eq!(shortened.script_touches, Some(Vec::new()));
    assert!(shortened.script_partial);
    assert!(!facts("() => document.title").script_partial);
}
