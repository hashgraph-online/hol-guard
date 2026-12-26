use serde_json::{json, Map, Value};

use super::*;
use crate::browser_grant_eligibility::{grant_tier, surface_clean, GrantTier};

fn upload() -> Value {
    json!({"intent": "browser.transfer", "verb": "upload"})
}

fn arguments(path: &str) -> Map<String, Value> {
    let mut named = Map::new();
    named.insert("paths".to_owned(), json!([path]));
    named
}

fn workspace() -> tempfile::TempDir {
    let folder = tempfile::tempdir().expect("folder");
    std::fs::write(folder.path().join("report.md"), "# Weekly report\n").expect("report");
    std::fs::write(folder.path().join(".env"), "MODE=test\n").expect("environment file");
    folder
}

#[test]
fn only_an_upload_of_ordinary_files_is_marked() {
    let folder = workspace();
    let marked = |mut intent: Value, path: &str, workspace: Option<&Path>| {
        mark(&mut intent, &arguments(path), workspace);
        files_are_ordinary(intent.as_object().expect("intent"))
    };
    assert!(marked(upload(), "report.md", Some(folder.path())));
    assert!(!marked(upload(), ".env", Some(folder.path())));
    assert!(!marked(upload(), "missing.md", Some(folder.path())));
    assert!(!marked(upload(), "report.md", None));
    let download = json!({"intent": "browser.transfer", "verb": "download"});
    assert!(!marked(download, "report.md", Some(folder.path())));
}

#[test]
fn a_mark_the_caller_brought_is_dropped() {
    let folder = workspace();
    let mut intent = upload();
    intent[UPLOAD_FILES] = json!("ordinary");
    mark(&mut intent, &arguments(".env"), Some(folder.path()));
    assert_eq!(intent, upload());
}

#[test]
fn an_unread_upload_is_never_clean() {
    let mut intent = upload();
    assert!(!surface_clean(intent.as_object().expect("intent")));
    intent[UPLOAD_FILES] = json!("ordinary");
    assert!(surface_clean(intent.as_object().expect("intent")));
}

#[test]
fn an_upload_takes_only_the_durable_answer_for_its_site() {
    // The risks a driver's upload call is filed with.
    let filed = [
        "filesystem_access",
        "browser_transfer",
        "browser_sensitive_surface",
    ];
    let tier = grant_tier("browser_transfer", &filed).expect("tier");
    assert_eq!(tier, GrantTier::Upload);
    assert!(tier.allows("site-verb", true));
    assert!(!tier.allows("site-verb", false));
    for target in [
        "exact",
        "category",
        "server",
        "site",
        "site-category",
        "session-site",
    ] {
        assert!(!tier.allows(target, true), "{target}");
    }
    let shared = ["browser_transfer", "browser_shared_profile"];
    assert_eq!(grant_tier("browser_transfer", &shared), None);
}

#[test]
fn an_upload_may_touch_no_other_sensitive_surface() {
    let mut intent = upload();
    intent[UPLOAD_FILES] = json!("ordinary");
    intent["sensitive_surface_flags"] = json!(["upload"]);
    assert!(surface_clean(intent.as_object().expect("intent")));
    intent["sensitive_surface_flags"] = json!(["upload", "password"]);
    assert!(!surface_clean(intent.as_object().expect("intent")));
    // Files Guard did not read are not ordinary, whatever the flags say.
    let mut unread = upload();
    unread["sensitive_surface_flags"] = json!(["upload"]);
    assert!(!surface_clean(unread.as_object().expect("intent")));
    for risk in [
        "secret_access",
        "browser_high_stakes_step",
        "command_execution",
    ] {
        let risks = ["browser_transfer", "browser_sensitive_surface", risk];
        assert_eq!(grant_tier("browser_transfer", &risks), None, "{risk}");
    }
}
