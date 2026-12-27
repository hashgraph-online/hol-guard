//! Each team key: its default, who may set it, and which way two settings combine.

use std::fs;
use std::path::PathBuf;

use serde_json::{json, Map, Value};

use super::*;
use crate::managed_policy_registry::{RegistryAuthority, RegistryRead};

fn object(value: Value) -> Map<String, Value> {
    value.as_object().cloned().expect("an object")
}

fn effective(managed: Option<Value>, home: Value) -> BrowserTeamPolicy {
    let managed = managed.map(|settings| ManagedInput {
        settings: object(settings),
        locked_settings: Vec::new(),
    });
    BrowserTeamPolicy::of(&settings(managed.as_ref(), &object(home)))
}

fn restricts(policy: &BrowserTeamPolicy, key: &str) -> bool {
    match key {
        PINNED_ONLY => policy.pinned_only,
        HIGH_STAKES_ASK => policy.high_stakes_ask,
        RELAY_REQUIRED => policy.relay_required,
        SITE_BOUND_PASSWORDS => policy.site_bound_passwords,
        OWN_BROWSER_ALLOWED => !policy.own_browser_allowed,
        other => panic!("no switch named {other}"),
    }
}

#[test]
fn nothing_set_changes_nothing() {
    let policy = effective(None, json!({}));
    assert_eq!(policy, BrowserTeamPolicy::default());
    assert!(policy.own_browser_allowed);
    assert!(!policy.pinned_only && !policy.high_stakes_ask);
    assert!(!policy.relay_required && !policy.site_bound_passwords);
    assert!(settings(None, &Map::new()).is_empty());
}

#[test]
fn a_switch_restricts_when_the_team_or_the_person_turns_it_on() {
    for (key, default) in BROWSER_TEAM_FLAGS {
        let (strict, loose) = (json!({key: !default}), json!({key: default}));
        let mut only = settings(None, &object(strict.clone()));
        assert_eq!(only.remove(key), Some(Value::Bool(!default)), "{key}");
        assert!(only.is_empty(), "{key} sets only itself");
        for (managed, home, expected) in [
            (None, strict.clone(), true),
            (Some(strict.clone()), json!({}), true),
            (Some(strict.clone()), loose.clone(), true),
            (Some(loose.clone()), strict.clone(), true),
            (Some(loose.clone()), loose.clone(), false),
            // A managed value of the wrong type restricts; the person's own is ignored.
            (Some(json!({key: "maybe"})), json!({}), true),
            (None, json!({key: "maybe"}), false),
        ] {
            let label = format!("{key} {managed:?} {home}");
            assert_eq!(
                restricts(&effective(managed, home), key),
                expected,
                "{label}"
            );
        }
    }
}

#[test]
fn a_managed_quiet_list_replaces_and_a_managed_block_adds() {
    for key in [READ_SITES, ACT_SITES] {
        let list = |policy: BrowserTeamPolicy| match key {
            READ_SITES => policy.read_sites,
            _ => policy.act_sites,
        };
        let home = json!({key: ["docs.example"]});
        assert_eq!(list(effective(None, home.clone())), ["docs.example"]);
        let team = json!({key: ["wiki.example"]});
        assert_eq!(list(effective(Some(team), home.clone())), ["wiki.example"]);
        let none = list(effective(Some(json!({key: []})), home));
        assert!(none.is_empty(), "an empty managed list allows no site");
    }
    let home = json!({BLOCKED_SITES: ["one.example", "two.example"]});
    let team = json!({BLOCKED_SITES: ["two.example", "three.example"]});
    assert_eq!(
        effective(Some(team), home.clone()).blocked_sites,
        ["two.example", "three.example", "one.example"]
    );
    let kept = effective(Some(json!({BLOCKED_SITES: []})), home);
    assert_eq!(kept.blocked_sites, ["one.example", "two.example"]);
}

#[test]
fn a_list_entry_is_a_host_and_a_quiet_one_has_one_owner() {
    for (entry, host) in [
        ("docs.example.com", Some("docs.example.com")),
        (" Docs.Example.COM ", Some("docs.example.com")),
        ("*.example.com", Some("example.com")),
        ("https://example.com:8443/a?b=c", Some("example.com")),
        ("example.com.", Some("example.com")),
        ("", None),
        ("ftp://example.com", None),
        ("not a host", None),
    ] {
        for key in BROWSER_TEAM_LISTS {
            assert_eq!(listed_site(key, entry).as_deref(), host, "{key} {entry}");
        }
    }
    for shared in ["com", "co.uk", "github.io"] {
        assert_eq!(listed_site(READ_SITES, shared), None, "{shared}");
        assert_eq!(listed_site(ACT_SITES, shared), None, "{shared}");
        assert_eq!(listed_site(BLOCKED_SITES, shared).as_deref(), Some(shared));
    }
}

#[test]
fn a_long_quiet_list_is_cut_and_a_long_block_is_not() {
    let hosts: Vec<String> = (0..BROWSER_TEAM_SITES_MAX + 5)
        .map(|index| format!("s{index}.example.com"))
        .collect();
    let policy = effective(None, json!({READ_SITES: hosts, BLOCKED_SITES: hosts}));
    assert_eq!(policy.read_sites.len(), BROWSER_TEAM_SITES_MAX);
    assert_eq!(policy.blocked_sites.len(), hosts.len());
}

/// A managed policy document that sets one key, read the way the managed policy file is.
fn managed_document(key: &str, value: Value) -> BrowserTeamPolicy {
    let parsed = crate::managed_policy::parse_managed_policy(&json!({
        "schemaVersion": crate::managed_policy::POLICY_SCHEMA_VERSION,
        "settings": {key: value},
        "lockedSettings": [key],
    }))
    .expect("the document is valid");
    effective(Some(json!(parsed.settings)), json!({}))
}

#[test]
fn a_managed_policy_document_sets_each_key() {
    for (key, default) in BROWSER_TEAM_FLAGS {
        assert!(
            restricts(&managed_document(key, json!(!default)), key),
            "{key}"
        );
        assert_eq!(
            managed_document(key, json!(default)),
            BrowserTeamPolicy::default(),
            "{key}"
        );
    }
    for key in BROWSER_TEAM_LISTS {
        let policy = managed_document(key, json!(["docs.example"]));
        let sites = match key {
            READ_SITES => policy.read_sites,
            ACT_SITES => policy.act_sites,
            _ => policy.blocked_sites,
        };
        assert_eq!(sites, ["docs.example"], "{key}");
    }
}

struct Home(PathBuf);

impl Home {
    fn new(label: &str) -> Self {
        let nonce = crate::unique_nanos::unique_nanos();
        let root = std::env::temp_dir().join(format!(
            "hol-guard-browser-team-{label}-{}-{nonce}",
            std::process::id()
        ));
        for part in ["home", "ws", "machine"] {
            fs::create_dir_all(root.join(part)).unwrap();
        }
        Self(root)
    }

    fn policy(&self) -> BrowserTeamPolicy {
        // A machine root of the test's own, so a policy on this machine does not answer.
        let source = ManagedPolicySource {
            machine_root: Some(self.0.join("machine")),
            registry: RegistryAuthority::Fixed(RegistryRead::Missing),
            write_cache: false,
            ..ManagedPolicySource::native()
        };
        browser_team_policy_under(&self.0.join("home"), &source)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_home_file_sets_the_keys() {
    let home = Home::new("file");
    assert_eq!(home.policy(), BrowserTeamPolicy::default());
    fs::write(
        home.0.join("home/config.toml"),
        "browser_own_browser_allowed = false\nbrowser_blocked_sites = [\"bad.example\"]\n",
    )
    .unwrap();
    let policy = home.policy();
    assert!(!policy.own_browser_allowed);
    assert_eq!(policy.blocked_sites, ["bad.example"]);
}

/// The agent these keys hold back can write a project file.
#[test]
fn a_project_file_sets_none_of_the_keys() {
    let home = Home::new("project");
    let mut text = String::new();
    for (key, default) in BROWSER_TEAM_FLAGS {
        text.push_str(&format!("{key} = {}\n", !default));
    }
    for key in BROWSER_TEAM_LISTS {
        text.push_str(&format!("{key} = [\"docs.example\"]\n"));
    }
    fs::write(home.0.join("ws/.hol-guard.toml"), text).unwrap();
    let request = json!({
        "schema": super::super::SCHEMA,
        "guard_home": home.0.join("home"),
        "workspace": home.0.join("ws"),
        "require_canonical_workspace": false,
        "managed": null,
    });
    let loaded = super::super::load(&serde_json::from_value(request).unwrap()).unwrap();
    let keys = BROWSER_TEAM_FLAGS.iter().map(|(key, _)| *key);
    for key in keys.chain(BROWSER_TEAM_LISTS) {
        assert!(loaded.get(key).is_none(), "{key}");
    }
}
