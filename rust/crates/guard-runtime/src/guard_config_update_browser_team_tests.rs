//! The browser team keys on the settings route (BPN-T099).

use super::*;
use crate::guard_config_load::{BROWSER_TEAM_FLAGS, BROWSER_TEAM_LISTS, BROWSER_TEAM_SITES_MAX};
use std::path::Path;

fn save(home: &Path, values: Value) -> Value {
    let request = json!({
        "schema": SCHEMA,
        "guard_home": home,
        "kind": "settings",
        "value_text": values.to_string(),
        "managed": null,
        "cloud_sync_entitled": false,
    });
    let response = run_command(request.to_string().as_bytes()).unwrap();
    serde_json::from_slice(&response).unwrap()
}

fn stored(home: &Path) -> String {
    std::fs::read_to_string(home.join(HOME_CONFIG_FILENAME)).unwrap_or_default()
}

#[test]
fn every_switch_is_saved_and_takes_only_true_or_false() {
    for (key, default) in BROWSER_TEAM_FLAGS {
        let home = tempfile::tempdir().unwrap();
        for refused in [json!("yes"), json!(1), json!([true])] {
            let response = save(home.path(), json!({ key: refused }));
            assert_ne!(response["ok"], json!(true), "{key}: {response}");
        }
        assert!(!stored(home.path()).contains(key), "{key}");
        let response = save(home.path(), json!({ key: !default }));
        assert_eq!(response["ok"], json!(true), "{key}: {response}");
        let saved = stored(home.path());
        assert!(saved.contains(&format!("{key} = {}", !default)), "{saved}");
    }
}

#[test]
fn every_list_is_saved_as_hosts() {
    for key in BROWSER_TEAM_LISTS {
        let home = tempfile::tempdir().unwrap();
        for refused in [json!("docs.example.com"), json!([7]), json!(["not a site"])] {
            let response = save(home.path(), json!({ key: refused }));
            assert_ne!(response["ok"], json!(true), "{key}: {response}");
        }
        assert!(!stored(home.path()).contains(key), "{key}");
        let sites = json!(["docs.example.com", "docs.example.com", "shop.example.com"]);
        let response = save(home.path(), json!({ key: sites }));
        assert_eq!(response["ok"], json!(true), "{key}: {response}");
        let saved = stored(home.path());
        assert_eq!(saved.matches("docs.example.com").count(), 1, "{saved}");
        assert!(saved.contains("shop.example.com"), "{saved}");
    }
}

#[test]
fn a_list_past_the_limit_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let sites: Vec<String> = (0..=BROWSER_TEAM_SITES_MAX)
        .map(|n| format!("site-{n}.example.com"))
        .collect();
    let response = save(home.path(), json!({ "browser_read_sites": sites }));
    assert_ne!(response["ok"], json!(true), "{response}");
}
