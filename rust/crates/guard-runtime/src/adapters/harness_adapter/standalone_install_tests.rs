//! `shim_install`, `profile_install`, `cursor_hooks_install` and
//! `workspace_skills_scan`: the installs that stand alone.

use std::fs;

use serde_json::{json, Value};

use super::Home;

fn interpreter() -> Value {
    json!({
        "executable": "/opt/python/bin/python3",
        "frozen": false,
        "package_interpreter": "/opt/python/bin/python3",
        "python_flags": ["-I", "-P"],
        "import_root": "/opt/site",
        "launcher_env": [],
    })
}

fn owned(extra: Value) -> Value {
    let mut request = json!({
        "client_pid": std::process::id(),
        "thread": 9,
        "actor": "harness-shim.install",
        "process_identity": "test-process",
        "deadline_ms": 2000,
        "transition": {"package_roots": [], "budget": null},
        "interpreter": interpreter(),
    });
    for (key, value) in extra.as_object().unwrap() {
        request[key] = value.clone();
    }
    request
}

fn operations(home: &Home) -> Vec<String> {
    let path = home.guard().join("managed/codex/authority-mutations.jsonl");
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| {
            let line: Value = serde_json::from_str(line).unwrap();
            line["operation"].as_str().unwrap().to_owned()
        })
        .collect()
}

fn pending(home: &Home) {
    fs::create_dir_all(home.guard().join("managed")).unwrap();
    fs::write(home.guard().join("managed/runtime-transition.json"), "{}").unwrap();
}

#[test]
fn a_shim_install_journals_the_launcher_under_its_own_owner() {
    let home = Home::new();
    fs::create_dir_all(home.guard().join("bin")).unwrap();
    let answer = home.ask(
        "gemini",
        "shim_install",
        owned(json!({"harness": "gemini", "launcher_name": null, "display_name": null})),
    );
    assert_eq!(answer["ok"], json!(true), "{answer}");
    let manifest: Value = serde_json::from_str(answer["manifest"].as_str().unwrap()).unwrap();
    assert_eq!(manifest["shim_command"], json!("guard-gemini"));
    let operations = operations(&home);
    assert_eq!(operations.first().map(String::as_str), Some("begin"));
    assert_eq!(operations.last().map(String::as_str), Some("committed"));
    assert!(operations.len() > 2, "{operations:?}");
}

#[test]
fn a_pending_transition_refuses_each_standalone_install_before_any_write() {
    for (op, fields) in [
        (
            "shim_install",
            json!({"harness": "gemini", "launcher_name": null, "display_name": null}),
        ),
        (
            "profile_install",
            json!({"shell_profile": {"shell": "zsh", "shim_dir_transient": false}}),
        ),
        ("cursor_hooks_install", json!({})),
    ] {
        let home = Home::new();
        pending(&home);
        let answer = home.ask("cursor", op, owned(fields));
        assert_eq!(answer["ok"], json!(false), "{op}: {answer}");
        assert_eq!(
            answer["failure"]["reason"],
            json!("pending_transition"),
            "{op}: {answer}"
        );
        assert!(!home.guard().join("bin").exists(), "{op}");
    }
}

#[test]
fn a_profile_that_cannot_be_written_answers_its_manifest_without_an_owner() {
    let home = Home::new();
    let answer = home.ask(
        "gemini",
        "profile_install",
        owned(json!({"shell_profile": {"shell": "zsh", "shim_dir_transient": true}})),
    );
    assert_eq!(answer["ok"], json!(true), "{answer}");
    assert_eq!(
        answer["manifest"]["manual_path_reason"],
        json!("transient_guard_home")
    );
    assert!(operations(&home).is_empty());
}

#[test]
fn a_profile_install_writes_the_path_block_under_its_own_owner() {
    let home = Home::new();
    fs::create_dir_all(home.guard().join("bin")).unwrap();
    let answer = home.ask(
        "gemini",
        "profile_install",
        owned(json!({"shell_profile": {"shell": "zsh", "shim_dir_transient": false}})),
    );
    assert_eq!(answer["ok"], json!(true), "{answer}");
    assert_eq!(answer["manifest"]["changed"], json!(true), "{answer}");
    let profile = fs::read_to_string(home.home().join(".zshrc")).unwrap();
    assert!(profile.contains("guard/bin"), "{profile}");
    assert_eq!(
        operations(&home).last().map(String::as_str),
        Some("committed")
    );
}

#[test]
fn claude_refresh_owned_checks_for_a_transition_again_after_requesting_facts() {
    let home = Home::new();
    let path = home.home().join(".claude/settings.json");
    let original = r#"{"theme":"kept","hooks":{"Stop":[{"hooks":[{"type":"command","command":"user-stop"}]}]}}"#;
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, original).unwrap();

    let ask = |extra| home.ask("claude-code", "claude_refresh_owned", owned(extra));
    assert_eq!(
        ask(json!({"native_live_facts": true})),
        json!({"reply": {"facts": null}})
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), original);

    let current = original.replace("user-stop", "updated-stop");
    fs::write(&path, &current).unwrap();
    let fields = json!({"facts": r#"{"daemon_url":"http://127.0.0.1:43123"}"#});
    pending(&home);
    let refused = ask(fields.clone());
    assert_eq!(refused["ok"], false);
    assert_eq!(refused["failure"]["reason"], "pending_transition");
    assert_eq!(fs::read_to_string(&path).unwrap(), current);

    fs::remove_file(home.guard().join("managed/runtime-transition.json")).unwrap();
    let published = ask(fields);
    let written = fs::read_to_string(path).unwrap();
    assert_eq!(published["text"], json!(written));
    assert!(written.contains("updated-stop"), "{written}");
    assert!(!written.contains("user-stop"), "{written}");
    assert!(written.contains("43123"), "{written}");
    assert_eq!(
        operations(&home),
        [
            "begin",
            "committed",
            "begin",
            "failed",
            "begin",
            "committed"
        ]
    );
}

#[cfg(unix)]
#[test]
fn claude_refresh_owned_reuses_the_callers_lifecycle_lock() {
    use crate::transition_files::{dispatch, resolve_lenient};

    for registered in [true, false] {
        let home = Home::new();
        let guard_home = home.guard();
        let path = home.home().join(".claude/settings.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let original = r#"{"theme":"kept","hooks":{}}"#;
        fs::write(&path, original).unwrap();
        let acquired = dispatch(&owned(json!({
            "op": if registered { "owned_begin" } else { "owned_locks" },
            "guard_home": guard_home,
            "target": guard_home.join("managed"),
            "dirs": [&guard_home],
        })))
        .unwrap();
        assert_eq!(acquired["ok"], true, "{acquired}");
        let lease = &acquired["leases"][0];
        let mut fields = owned(json!({
            "held_dirs": [{"identity": resolve_lenient(&guard_home), "lease": lease}],
            "facts": r#"{"daemon_url":"http://127.0.0.1:43123"}"#,
        }));
        if registered {
            fields["owner"] = acquired["owner"].clone();
        }
        let ask = |fields| home.ask("claude-code", "claude_refresh_owned", fields);
        let mut invalid = fields.clone();
        invalid["held_dirs"][0]["lease"] = json!("stale-lease");
        let refused = ask(invalid);
        assert_eq!(refused["ok"], false, "{refused}");
        assert_eq!(fs::read_to_string(&path).unwrap(), original);

        pending(&home);
        let refused = ask(fields.clone());
        assert_eq!(
            refused["failure"]["reason"], "pending_transition",
            "{refused}"
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        fs::remove_file(guard_home.join("managed/runtime-transition.json")).unwrap();

        let written = ask(fields);
        let settings = fs::read_to_string(path).unwrap();
        assert_eq!(written["text"], json!(settings), "{written}");
        assert!(settings.contains("43123"), "{settings}");
        if registered {
            let ended = dispatch(&json!({
                "op": "owned_end", "owner": acquired["owner"], "committed": true,
            }))
            .unwrap();
            assert_eq!(ended["ended"], true, "{ended}");
            assert_eq!(
                operations(&home).iter().filter(|op| *op == "begin").count(),
                1
            );
        } else {
            let completed = dispatch(&json!({"op": "lease_release", "lease": lease})).unwrap();
            assert_eq!(completed["released"], true, "{completed}");
        }
    }
}

#[cfg(unix)]
#[test]
fn claude_refresh_owned_writes_the_verified_daemon_url_and_declines_a_replaced_generation() {
    use crate::claude_session_start_live::tests::{
        live_home, serve, signed_text, Reply, CURRENT_HEALTH,
    };

    let home = Home::new();
    let site = home.root.join("site");
    let package = site.join("codex_plugin_scanner");
    fs::create_dir_all(&package).unwrap();
    fs::write(package.join("__init__.py"), "# installed fixture\n").unwrap();
    let version = crate::PACKAGE_VERSION;
    let fingerprint =
        crate::runtime_fingerprint::installed_fingerprint(site.to_str().unwrap(), version, None)
            .unwrap();
    let executable = home.root.join("fixture-python");
    let settings = home.home().join(".claude/settings.json");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    let original = r#"{"theme":"kept","hooks":{"Stop":[{"hooks":[{"type":"command","command":"user-stop"}]}]}}"#;

    for label in ["owned-refresh-current", "owned-refresh-replaced"] {
        fs::write(&settings, original).unwrap();
        let (daemon_home, listener, state) = live_home(label, |state| {
            state.insert("executable".into(), json!(executable));
            state.insert("source_root".into(), json!(site));
            state.insert("runtime_fingerprint".into(), json!(fingerprint));
        });
        let replaced = label == "owned-refresh-replaced";
        let rewrite = replaced.then(|| {
            let mut replacement = state.clone();
            replacement.insert("state_id".into(), json!("replacement-generation"));
            (daemon_home.state_path.clone(), signed_text(&replacement))
        });
        let port = listener.local_addr().unwrap().port();
        let daemon = serve(
            listener,
            state,
            vec![
                Reply::Challenge,
                Reply::Health(200, CURRENT_HEALTH, rewrite),
            ],
        );
        let mut context = home.context(json!({"PATH": ""}));
        context["guard_home"] = json!(daemon_home.home);
        context["caller"]["executable"] = json!(executable);
        context["caller"]["executable_resolved"] = json!(executable);
        context["caller"]["package_root"] = json!(site);
        context["caller"]["version"] = json!(version);
        let request = owned(json!({
            "harness": "claude-code", "op": "claude_refresh_owned", "context": context,
            "native_live_facts": true,
        }));
        let answer = crate::harness_adapter::dispatch(&request).unwrap();
        let written = fs::read_to_string(&settings).unwrap();
        if replaced {
            assert_eq!(answer, json!({"reply": {"facts": null}}));
            assert_eq!(written, original);
        } else {
            assert_eq!(answer["text"], json!(written));
            assert!(
                written.contains(&format!("http://127.0.0.1:{port}")),
                "{written}"
            );
            assert!(written.contains("user-stop"), "{written}");
        }
        let (done, targets) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(daemon.join().unwrap());
        });
        assert_eq!(
            targets
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap(),
            ["/v1/daemon/identity-challenge", "/healthz"]
        );
    }
}

#[test]
fn a_workspace_without_skills_scans_to_nothing() {
    let home = Home::new();
    let workspace = home.home().join("project");
    fs::create_dir_all(&workspace).unwrap();
    let answer = home.ask(
        "gemini",
        "workspace_skills_scan",
        json!({
            "workspace_dir": workspace,
            "now": "2026-11-18T00:00:00+00:00",
            "source": "test",
        }),
    );
    assert_eq!(answer, json!({"skill_scan": []}));
}

#[test]
fn a_skills_scan_without_a_workspace_is_invalid() {
    let home = Home::new();
    let answer = crate::harness_adapter::dispatch(&json!({
        "harness": "gemini",
        "op": "workspace_skills_scan",
        "context": home.context(json!({"PATH": ""})),
        "now": "2026-11-18T00:00:00+00:00",
        "source": "test",
    }));
    assert!(answer.is_err());
}
