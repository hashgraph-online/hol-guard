use super::*;
use crate::browser_driver_match::{match_browser_driver, BrowserToolCallIdentity};
use crate::browser_first_party_drivers::first_party_browser_drivers;
use guard_contracts::BrowserScriptTouchV1;
use serde_json::json;

fn sign_in_load(
    workspace: &Path,
    name: &str,
    hidden: bool,
    inspect_file_metadata: bool,
) -> BrowserSignInFileV1 {
    let secret = move |_: &str| hidden;
    let places = CallPlaces {
        workspace: Some(workspace),
        home: None,
        secret: &secret,
        inspect_file_metadata,
    };
    sign_in_file(BrowserSignInFileUseV1::Load, Some(name), &places)
}

#[test]
fn a_loaded_file_shows_metadata_without_reading_sites() {
    let folder = tempfile::tempdir().expect("folder");
    let path = folder.path().join("state.json");
    let state = json!({
        "cookies": [
            {"name": "a", "value": "synthetic", "domain": ".example.test"},
            {"name": "b", "value": "synthetic", "domain": "other.test"}
        ],
        "origins": [{"origin": "https://third.test", "localStorage": []}]
    })
    .to_string();
    std::fs::write(&path, &state).expect("written");
    let facts = sign_in_load(folder.path(), "state.json", false, true);
    assert_eq!(facts.sites, None);
    let file = facts.file.expect("file");
    assert_eq!(file.name, "state.json");
    assert_eq!(file.size, Some(state.len() as u64));
    assert_eq!(file.strict, None);
}

#[test]
fn a_redacted_file_name_is_hidden_in_cards_and_previews() {
    let folder = tempfile::tempdir().expect("folder");
    std::fs::write(folder.path().join("state.json"), "{\"cookies\": []}").expect("written");
    for inspect_file_metadata in [false, true] {
        let facts = sign_in_load(folder.path(), "state.json", true, inspect_file_metadata);
        assert_eq!(facts.sites, None);
        let file = facts.file.expect("file");
        assert_eq!(file.name, "Hidden sign-in file");
        assert_eq!(file.size, None);
        assert_eq!(file.strict, Some(BrowserUploadStrictV1::SecretShaped));
    }
}

#[test]
fn secret_shaped_and_outside_files_have_no_path_size_or_sites() {
    let folder = tempfile::tempdir().expect("workspace");
    let outside = tempfile::tempdir().expect("outside");
    let outside_file = outside.path().join("state.json");
    let state = r#"{"cookies":[{"domain":"example.test"}]}"#;
    std::fs::write(folder.path().join(".env"), state).expect("written");
    std::fs::write(&outside_file, state).expect("written");
    for (name, strict) in [
        (".env", BrowserUploadStrictV1::SecretShaped),
        (
            outside_file.to_str().expect("path"),
            BrowserUploadStrictV1::OutsideWorkspace,
        ),
    ] {
        let facts = sign_in_load(folder.path(), name, false, true);
        assert_eq!(facts.sites, None);
        let file = facts.file.expect("file");
        assert_eq!(file.name, "Hidden sign-in file");
        assert_eq!(file.size, None);
        assert_eq!(file.strict, Some(strict));
    }
}

#[cfg(unix)]
#[test]
fn a_sign_in_symlink_outside_the_workspace_shows_no_target_metadata() {
    let folder = tempfile::tempdir().expect("workspace");
    let outside = tempfile::tempdir().expect("outside");
    let outside_file = outside.path().join("state.json");
    std::fs::write(&outside_file, r#"{"cookies":[{"domain":"example.test"}]}"#).expect("written");
    std::os::unix::fs::symlink(&outside_file, folder.path().join("state.json")).expect("link");
    let facts = sign_in_load(folder.path(), "state.json", false, true);
    assert_eq!(facts.sites, None);
    let file = facts.file.expect("file");
    assert_eq!(file.name, "Hidden sign-in file");
    assert_eq!(file.size, None);
    assert_eq!(file.strict, Some(BrowserUploadStrictV1::OutsideWorkspace));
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
        inspect_file_metadata: true,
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

#[test]
fn a_page_tool_call_shows_the_name_the_call_gives() {
    let name = |facts: BrowserCallFactsV1| facts.page_tool.map(|tool| tool.name);
    let docs = json!({"name": "search_docs", "arguments": {"query": "install"}});
    let called = facts_of("claude-in-chrome", "call_page_tool", docs.clone());
    assert_eq!(name(called), Some(Some("search_docs".to_owned())));
    let unnamed = facts_of("chrome-devtools", "execute_webmcp_tool", json!({}));
    assert_eq!(name(unnamed), Some(None));
    let long = json!({"name": "a".repeat(400)});
    assert_eq!(
        name(facts_of("claude-in-chrome", "call_page_tool", long)),
        Some(None)
    );
    let listed = facts_of("claude-in-chrome", "list_page_tools", json!({}));
    assert_eq!(name(listed), None);
    let hidden = facts_with("claude-in-chrome", "call_page_tool", docs, &|text| {
        text == "search_docs"
    });
    assert_eq!(name(hidden), Some(None));
}
