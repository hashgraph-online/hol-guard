//! `live_hook_verification` of a Claude Code install whose settings changed
//! after Guard recorded them.

use std::path::PathBuf;

use super::*;

/// An install whose proof covers `settings.json` and one file only Guard writes.
struct Install {
    home: Home,
    caller: Value,
    written: Value,
    launcher: std::path::PathBuf,
    record: Value,
}

impl Install {
    fn new(frozen: bool) -> Self {
        let home = Home::new();
        let caller = if frozen {
            super::super::frozen_with_runtime(&home).0
        } else {
            stamped(false, Some(RUNTIME))
        };
        let written = installed_as(&home, Some(RUNTIME), frozen);
        fs::create_dir_all(settings(&home).parent().unwrap()).unwrap();
        fs::write(settings(&home), written.to_string()).unwrap();
        let launcher = home.guard().join("claude-launcher");
        fs::write(&launcher, "launcher").unwrap();
        let bound = dispatch(&json!({
            "op": "proof_bind",
            "context": home.context(json!({})),
            "manifest": {"config_path": settings(&home), "shim_path": launcher},
        }))
        .unwrap();
        let proof: Value = serde_json::from_str(bound["proof"].as_str().unwrap()).unwrap();
        let record = json!({
            "harness": "claude-code",
            "active": true,
            "workspace": null,
            "manifest": {"protection_artifact_proof": proof},
        });
        Self {
            home,
            caller,
            written,
            launcher,
            record,
        }
    }

    fn verified_for(&self, caller: &Value) -> bool {
        self.verified_with(caller, json!({"PATH": ""}))
    }

    fn verified_with(&self, caller: &Value, env: Value) -> bool {
        let mut context = self.home.context(env);
        context["caller"] = caller.clone();
        let answer = dispatch(&json!({
            "op": "live_hook_verification",
            "context": context,
            "managed_installs": [self.record],
        }))
        .unwrap();
        answer["verified"]["claude-code"].as_bool().unwrap()
    }

    /// The verdict once `edit` has changed the settings Guard wrote.
    fn after(&self, edit: impl FnOnce(&mut Value)) -> bool {
        let mut changed = self.written.clone();
        edit(&mut changed);
        assert_ne!(changed, self.written);
        fs::write(settings(&self.home), changed.to_string()).unwrap();
        self.verified_for(&self.caller)
    }
}

fn pre_tool(settings: &mut Value) -> &mut Value {
    &mut settings["hooks"]["PreToolUse"][0]["hooks"][0]
}

#[test]
fn a_change_beside_guards_entries_keeps_the_hooks_verified() {
    for frozen in [false, true] {
        let install = Install::new(frozen);
        assert!(install.verified_for(&install.caller));
        assert!(install.after(|settings| settings["theme"] = json!("dark")));
        assert!(install.after(|settings| {
            settings["permissions"] = json!({"allow": ["Bash(ls:*)"]});
            settings["disableAllHooks"] = json!(false);
        }));
        let own = json!({"matcher": "Bash", "hooks": [{"type": "command", "command": "lint"}]});
        assert!(install.after(|settings| {
            let hooks = settings["hooks"].as_object_mut().unwrap();
            for entries in hooks.values_mut() {
                entries.as_array_mut().unwrap().insert(0, own.clone());
            }
            assert!(!hooks.contains_key("PreCompact"));
            hooks.insert("PreCompact".to_owned(), json!([own]));
        }));
    }
}

#[test]
fn guards_own_refresh_for_a_restarted_daemon_keeps_the_hooks_verified() {
    let install = Install::new(false);
    let moved = |url: &str| {
        let text = install
            .written
            .to_string()
            .replace("http://127.0.0.1:4781", url);
        install.after(|settings| *settings = serde_json::from_str(&text).unwrap())
    };
    assert!(moved("http://127.0.0.1:4999"));
    assert!(!moved("http://192.0.2.1:4781"));
    assert!(!moved("http://127.0.0.1:4781@example.test"));
}

#[test]
fn an_altered_or_missing_guard_entry_is_not_verified() {
    let install = Install::new(false);
    // Each keeps Guard's marker, so a search for the marker would pass it.
    assert!(!install.after(|settings| pre_tool(settings)["command"] = json!("/usr/bin/true")));
    assert!(!install.after(|settings| pre_tool(settings)["timeout"] = json!(0)));
    assert!(!install.after(|settings| {
        settings["hooks"]["PreToolUse"][0]["matcher"] = json!("Nothing");
    }));
    assert!(!install.after(|settings| {
        let text = settings.to_string().replace(RUNTIME, "/usr/bin/true");
        *settings = serde_json::from_str(&text).unwrap();
    }));
    for event in ["PreToolUse", "PermissionRequest", "SessionStart", "Stop"] {
        assert!(
            !install.after(|settings| {
                settings["hooks"].as_object_mut().unwrap().remove(event);
            }),
            "{event}"
        );
    }
    assert!(!install.after(|settings| settings["disableAllHooks"] = json!(true)));
}

#[test]
fn hooks_another_settings_file_turns_off_are_not_verified() {
    let install = Install::new(false);
    let managed = install.home.root.join("managed-settings.json");
    for key in ["disableAllHooks", "allowManagedHooksOnly"] {
        fs::write(&managed, json!({key: true}).to_string()).unwrap();
        assert!(!install.after(|settings| settings["theme"] = json!("dark")));
        fs::write(&managed, json!({key: false}).to_string()).unwrap();
        assert!(install.after(|settings| settings["theme"] = json!("dark")));
    }
    // The managed file outranks the user's own switch.
    fs::write(&managed, json!({"disableAllHooks": false}).to_string()).unwrap();
    assert!(install.after(|settings| settings["disableAllHooks"] = json!(true)));
}

#[test]
fn settings_claude_code_does_not_read_are_not_verified() {
    let install = Install::new(false);
    assert!(install.after(|settings| settings["theme"] = json!("dark")));
    let read_from = |dir: &std::path::Path| {
        install.verified_with(
            &install.caller,
            json!({"PATH": "", "CLAUDE_CONFIG_DIR": dir}),
        )
    };
    assert!(read_from(settings(&install.home).parent().unwrap()));
    assert!(!read_from(&install.home.root.join("elsewhere")));
}

#[test]
fn an_empty_matcher_is_the_catch_all_an_install_joins() {
    let install = Install::new(false);
    let matcher = |text: &str| {
        install.after(|settings| settings["hooks"]["Stop"][0]["matcher"] = json!(text))
    };
    assert!(matcher(""));
    assert!(!matcher(" "));
    assert!(!matcher("Bash"));
}

#[test]
#[cfg(unix)]
fn a_sandbox_that_lost_guards_exclusions_is_not_verified() {
    let install = Install::new(false);
    assert!(install.after(|settings| settings["sandbox"]["enabled"] = json!(true)));
    assert!(!install.after(|settings| {
        settings["sandbox"] = json!({"enabled": true, "excludedCommands": ["git:*"]});
    }));
    assert!(install.after(|settings| settings["sandbox"] = json!({"enabled": false})));
    // Another settings file decides when it sets the switch too.
    let managed = install.home.root.join("managed-settings.json");
    for on in [true, false] {
        fs::write(&managed, json!({"sandbox": {"enabled": on}}).to_string()).unwrap();
        let lost = |settings: &mut Value| settings["sandbox"] = json!({"enabled": !on});
        assert_eq!(install.after(lost), !on);
    }
    fs::write(&managed, json!({"sandbox": {"enabled": "yes"}}).to_string()).unwrap();
    assert!(!install.after(|settings| settings["sandbox"] = json!({"enabled": false})));
    // Claude Code skips a switch it cannot read outside managed settings.
    fs::write(&managed, json!({"sandbox": {"enabled": null}}).to_string()).unwrap();
    for unread in [json!(null), json!("yes")] {
        assert!(install.after(|settings| settings["sandbox"] = json!({"enabled": unread})));
    }
}

#[test]
fn managed_switches_that_are_not_booleans_read_as_claude_code_reads_them() {
    let install = Install::new(false);
    let managed = install.home.root.join("managed-settings.json");
    let verified = |settings: Value| {
        fs::write(&managed, settings.to_string()).unwrap();
        install.after(|settings| settings["sandbox"] = json!({}))
    };
    for (value, on) in [
        (json!("true"), true),
        (json!("false"), false),
        (json!("yes"), true),
        (json!(1), true),
        (json!(null), false),
    ] {
        assert_eq!(verified(json!({"allowManagedHooksOnly": value})), !on);
        assert_eq!(verified(json!({"sandbox": {"enabled": value}})), !on);
        // An unreadable disableAllHooks is dropped, quoted or not.
        assert!(verified(json!({"disableAllHooks": value})));
    }
}

#[test]
fn managed_drop_in_files_outrank_the_managed_settings_file() {
    let install = Install::new(false);
    let root = &install.home.root;
    let drop_ins = root.join("managed-settings.d");
    fs::create_dir_all(&drop_ins).unwrap();
    let verified = || install.after(|settings| settings["theme"] = json!("dark"));
    let write = |path: PathBuf, settings: Value| fs::write(path, settings.to_string()).unwrap();
    for key in ["disableAllHooks", "allowManagedHooksOnly"] {
        write(root.join("managed-settings.json"), json!({key: true}));
        write(drop_ins.join("10-first.json"), json!({key: false}));
        assert!(verified());
        write(drop_ins.join("20-second.json"), json!({key: true}));
        assert!(!verified());
        fs::remove_file(drop_ins.join("20-second.json")).unwrap();
        // Claude Code ignores hidden files and other extensions.
        write(drop_ins.join(".hidden.json"), json!({key: true}));
        write(drop_ins.join("30-third.txt"), json!({key: true}));
        assert!(verified());
    }
}

#[test]
#[cfg(unix)]
fn a_workspace_exclusion_covers_only_a_sandbox_the_workspace_turns_on() {
    let mut install = Install::new(false);
    let workspace = install.home.root.join("workspace");
    let project = workspace.join(".claude");
    fs::create_dir_all(&project).unwrap();
    install.record["workspace"] = json!(workspace);
    let mut context = install.home.context(json!({"PATH": ""}));
    context["caller"] = install.caller.clone();
    context["workspace"] = json!(workspace);
    let answer = dispatch(&json!({
        "harness": "claude-code",
        "op": "prepare_install",
        "context": context,
        "shim": shim(),
        "facts": facts(),
    }))
    .unwrap();
    install.written = serde_json::from_str(&after(&answer["files"][0])).unwrap();
    let excluded = install.written["sandbox"]["excludedCommands"].clone();
    assert!(excluded.is_array());
    let write = |path: PathBuf, sandbox: Value| {
        fs::write(path, json!({"sandbox": sandbox}).to_string()).unwrap();
    };
    let lost = |settings: &mut Value| settings["sandbox"] = json!({});
    let lost_and_on = |settings: &mut Value| settings["sandbox"] = json!({"enabled": true});

    write(project.join("settings.json"), json!({"enabled": true}));
    assert!(install.after(|settings| settings["theme"] = json!("dark")));
    assert!(!install.after(lost));
    write(
        project.join("settings.json"),
        json!({"enabled": true, "excludedCommands": excluded}),
    );
    assert!(install.after(lost));

    // The hooks also run in projects without that exclusion.
    assert!(!install.after(lost_and_on));
    // Claude Code can ignore it when managed settings turn the sandbox on.
    let managed = install.home.root.join("managed-settings.json");
    write(managed.clone(), json!({"enabled": true}));
    assert!(!install.after(lost));
    write(
        managed,
        json!({"enabled": true, "excludedCommands": excluded}),
    );
    assert!(install.after(lost));
}

#[test]
#[cfg(unix)]
fn a_large_settings_file_still_gets_the_sandbox_check() {
    let install = Install::new(false);
    let padding = "x".repeat(1024 * 1024 + 1);
    assert!(install.after(|settings| settings["note"] = json!(padding)));
    assert!(!install.after(|settings| {
        settings["note"] = json!(padding);
        settings["sandbox"] = json!({"enabled": true});
    }));
}

#[test]
fn a_check_never_publishes_a_missing_runtime_copy() {
    let install = Install::new(true);
    let copies = install.home.guard().join("native-runtime");
    assert!(copies.exists());
    fs::remove_dir_all(&copies).unwrap();
    assert!(!install.after(|settings| settings["theme"] = json!("dark")));
    assert!(!copies.exists());
}

#[test]
fn unreadable_settings_and_files_only_guard_writes_still_fail() {
    let install = Install::new(false);
    fs::write(settings(&install.home), "{not json").unwrap();
    assert!(!install.verified_for(&install.caller));
    fs::remove_file(settings(&install.home)).unwrap();
    assert!(!install.verified_for(&install.caller));
    assert!(install.after(|settings| settings["theme"] = json!("dark")));
    // A caller that does not say which Guard asks cannot vouch for a change.
    assert!(!install.verified_for(&json!({})));
    fs::write(&install.launcher, "changed").unwrap();
    assert!(!install.verified_for(&install.caller));
}
