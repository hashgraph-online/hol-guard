//! `managed_install`, `adapter_install`, `adapter_uninstall` and
//! `managed_update`: installs done under one native installation transaction.

use std::fs;

use serde_json::{json, Value};

use super::Home;

fn interpreter() -> Value {
    json!({
        "executable": crate::test_paths::absolute("/opt/python/bin/python3"),
        "frozen": false,
        "package_interpreter": crate::test_paths::absolute("/opt/python/bin/python3"),
        "python_flags": ["-I", "-P"],
        "import_root": "/opt/site",
        "launcher_env": [],
    })
}

fn owned(extra: Value) -> Value {
    let mut request = json!({
        "client_pid": std::process::id(),
        "thread": 7,
        "actor": "managed.install",
        "process_identity": "test-process",
        "deadline_ms": 2000,
        "transition": {"package_roots": [], "budget": null},
        "interpreter": interpreter(),
        "shell_profile": null,
        "frozen": null,
        "runtime": null,
        "facts": {},
        "now": "2026-11-18T00:00:00+00:00",
        "source": "test",
        "workspace": null,
    });
    for (key, value) in extra.as_object().unwrap() {
        request[key] = value.clone();
    }
    request
}

fn journal(home: &Home) -> Vec<Value> {
    let path = home.guard().join("managed/codex/authority-mutations.jsonl");
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn operations(home: &Home) -> Vec<String> {
    journal(home)
        .iter()
        .map(|line| line["operation"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn an_adapter_install_journals_its_launchers_under_its_own_owner() {
    let home = Home::new();
    fs::create_dir_all(home.guard().join("bin")).unwrap();
    let answer = home.ask("antigravity", "adapter_install", owned(json!({})));
    assert_eq!(answer["ok"], json!(true), "{answer}");
    let manifest: Value = serde_json::from_str(answer["manifest"].as_str().unwrap()).unwrap();
    assert_eq!(manifest["harness"], json!("antigravity"));
    assert_eq!(manifest["active"], json!(true));
    assert_eq!(manifest["config_path"], manifest["shim_path"]);
    let operations = operations(&home);
    assert_eq!(operations.first().map(String::as_str), Some("begin"));
    assert_eq!(operations.last().map(String::as_str), Some("committed"));
    // Between `begin` and `committed` sit the launcher writes this install made.
    assert!(operations.len() > 2, "{operations:?}");
}

#[test]
fn a_hooked_harness_install_writes_its_settings_under_its_own_owner() {
    let home = Home::new();
    let answer = home.ask("muse", "adapter_install", owned(json!({})));
    assert_eq!(answer["ok"], json!(true), "{answer}");
    let manifest: Value = serde_json::from_str(answer["manifest"].as_str().unwrap()).unwrap();
    assert_eq!(manifest["harness"], json!("muse"));
    assert_eq!(manifest["active"], json!(true));
    let operations = operations(&home);
    assert_eq!(operations.first().map(String::as_str), Some("begin"));
    assert_eq!(operations.last().map(String::as_str), Some("committed"));
}

#[test]
fn a_pending_transition_refuses_an_install_before_any_write() {
    let home = Home::new();
    fs::create_dir_all(home.guard().join("managed")).unwrap();
    fs::write(home.guard().join("managed/runtime-transition.json"), "{}").unwrap();
    let answer = home.ask("gemini", "adapter_install", owned(json!({})));
    assert_eq!(answer["ok"], json!(false), "{answer}");
    assert_eq!(answer["failure"]["kind"], json!("transition"));
    assert_eq!(answer["failure"]["reason"], json!("pending_transition"));
    assert!(!home.guard().join("bin").exists());
}

#[test]
fn a_managed_install_with_an_unknown_command_is_invalid() {
    let home = Home::new();
    let answer = home.ask(
        "gemini",
        "managed_install",
        owned(json!({"command": "reinstall", "targets": []})),
    );
    assert_eq!(answer["ok"], json!(false), "{answer}");
    assert_eq!(
        answer["failure"]["reason"],
        json!("native_transition_invalid")
    );
}

#[test]
fn a_managed_install_without_targets_records_nothing() {
    let home = Home::new();
    let answer = home.ask(
        "gemini",
        "managed_install",
        owned(json!({"command": "install", "targets": []})),
    );
    assert_eq!(answer["ok"], json!(true), "{answer}");
    assert_eq!(answer["rows"], json!([]));
    assert_eq!(answer["guidance"], Value::Null);
    assert_eq!(operations(&home), ["begin", "committed"]);
}

#[test]
fn managed_hook_reconciliation_reports_only_active_rows_and_refuses_stale_facts() {
    let home = Home::new();
    let store =
        rusqlite::Connection::open(home.guard().join(crate::local_store_read::STORE_FILE_NAME))
            .unwrap();
    store
        .execute_batch(
            "create table managed_installs (
               harness text primary key, active integer not null, workspace text,
               manifest_json text not null, updated_at text not null);
             insert into managed_installs values ('muse', 0, null, '{}', 't');
             insert into managed_installs values ('antigravity', 1, '/new', '{}', 't');",
        )
        .unwrap();
    let ask = |harness: &str, workspace: Value| {
        home.ask(
            harness,
            "reconcile_managed_hooks",
            owned(json!({
                "verification_context": home.context(json!({"PATH": ""})),
                "interpreter": {"current": null, "guard_home": home.guard()},
                "candidate": {"harness": harness, "workspace": workspace, "facts": {"interpreter": interpreter()}}
            })),
        )
    };
    assert_eq!(
        ask("muse", Value::Null),
        json!({"repaired": [], "failed": []})
    );
    let answer = ask("antigravity", json!("/old"));
    assert_eq!(answer["repaired"], json!([]), "{answer}");
    assert_eq!(answer["failed"], json!(["antigravity"]), "{answer}");
    assert!(journal(&home).is_empty());
    assert!(!home.guard().join("bin").exists());
}

#[test]
fn managed_hook_reconciliation_verifies_the_installed_artifacts_and_is_idempotent() {
    let home = Home::new();
    fs::create_dir_all(home.guard().join("bin")).unwrap();
    let store =
        rusqlite::Connection::open(home.guard().join(crate::local_store_read::STORE_FILE_NAME))
            .unwrap();
    store
        .execute_batch(
            "create table managed_installs (
               harness text primary key, active integer not null, workspace text,
               manifest_json text not null, updated_at text not null);
             create table sync_state (
               state_key text primary key, payload_json text not null, updated_at text);
             create table guard_review_outbox_events (payload_hash text not null);
             insert into managed_installs values ('antigravity', 1, null, '{}', 't');",
        )
        .unwrap();
    let request = owned(json!({
        "verification_context": home.context(json!({"PATH": ""})),
        "interpreter": {"current": crate::test_paths::absolute("/opt/python/bin/python3"), "guard_home": home.guard()},
        "candidate": {"harness": "antigravity", "workspace": null, "facts": {
                "interpreter": interpreter(), "transition": {"package_roots": [], "budget": null}
            }}
    }));
    let repaired = home.ask("antigravity", "reconcile_managed_hooks", request.clone());
    assert_eq!(repaired["repaired"], json!(["antigravity"]), "{repaired}");
    assert_eq!(repaired["failed"], json!([]), "{repaired}");
    assert!(home.guard().join("bin/guard-antigravity").is_file());
    let completed = journal(&home);
    assert!(
        completed.iter().any(|line| line["operation"] == "publish"),
        "{completed:?}"
    );
    let confirmed = home.ask("antigravity", "reconcile_managed_hooks", request);
    assert_eq!(confirmed, json!({"repaired": [], "failed": []}));
    assert_eq!(journal(&home), completed);
}

#[test]
fn daemon_hook_repair_selects_active_rows_and_rejects_facts_for_another_home() {
    use std::time::{Duration, Instant};

    let home = Home::new();
    let other = Home::new();
    fs::create_dir_all(home.guard().join("bin")).unwrap();
    let store =
        rusqlite::Connection::open(home.guard().join(crate::local_store_read::STORE_FILE_NAME))
            .unwrap();
    store
        .execute_batch(
            "create table managed_installs (
               harness text primary key, active integer not null, workspace text,
               manifest_json text not null, updated_at text not null);
             create table sync_state (
               state_key text primary key, payload_json text not null, updated_at text);
             create table guard_review_outbox_events (payload_hash text not null);
             insert into managed_installs values ('antigravity', 1, null, '{}', 't');
             insert into managed_installs values ('claude-code', 0, null, '{}', 't');",
        )
        .unwrap();
    let mut selected = Vec::new();
    let result = super::super::repair_daemon_hooks(
        &home.guard(),
        Instant::now() + Duration::from_secs(5),
        |harness, workspace| {
            assert_eq!(workspace, None);
            selected.push(harness.to_owned());
            Some(json!({"context": other.context(json!({"PATH": ""}))}))
        },
    );
    assert_eq!(selected, ["antigravity"]);
    assert_eq!(result.failed, ["antigravity"]);
    assert!(result.repaired.is_empty());
    assert!(result.has_active && !result.unknown);
    assert!(journal(&home).is_empty());
    assert!(journal(&other).is_empty());

    let result = super::super::repair_daemon_hooks(
        &home.guard(),
        Instant::now() + Duration::from_secs(5),
        |harness, workspace| {
            let context = home.context(json!({"PATH": ""}));
            Some(json!({
                "context": context,
                "verification_context": context,
                "interpreter": {"current": crate::test_paths::absolute("/opt/python/bin/python3")},
                "source": "test",
                "now": "2026-11-18T00:00:00+00:00",
                "candidate": {"harness": harness, "workspace": workspace, "facts": {
                    "owner": "expired-rendering-owner",
                    "interpreter": interpreter(),
                    "transition": {"package_roots": [], "budget": null}
                }}
            }))
        },
    );
    assert!(result.failed.is_empty());
    assert_eq!(result.repaired, ["antigravity"]);
    assert!(result.has_active && !result.unknown);
    assert!(home.guard().join("bin/guard-antigravity").is_file());
    assert!(operations(&home)
        .iter()
        .any(|operation| operation == "publish"));
}

#[test]
fn an_owner_token_that_python_never_registered_is_refused() {
    let home = Home::new();
    let answer = home.ask(
        "gemini",
        "adapter_install",
        owned(json!({"owner": "no-such-owner"})),
    );
    assert_eq!(answer["ok"], json!(false), "{answer}");
    assert_eq!(answer["failure"]["kind"], json!("runtime"));
}

#[test]
fn an_update_repair_with_no_active_install_changes_nothing() {
    let home = Home::new();
    for update in ["grok", "bounded"] {
        let answer = home.ask("grok", "managed_update", owned(json!({"update": update})));
        assert_eq!(answer["installs"], json!([]), "{update}: {answer}");
        assert_eq!(
            answer["notes"].as_array().map(Vec::len),
            Some(0),
            "{update}: {answer}"
        );
    }
    assert!(journal(&home).is_empty());
}
