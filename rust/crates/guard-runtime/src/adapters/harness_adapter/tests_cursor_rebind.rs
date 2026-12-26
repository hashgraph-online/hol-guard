use std::fs;

use serde_json::{json, Value};

use super::{bridge, dispatch, stamped, write, Home};

fn context(home: &Home) -> Value {
    let mut context = home.context(json!({"PATH": ""}));
    context["caller"] = stamped(home, &bridge());
    context["caller"]["launcher_prune_safe"] = json!(true);
    context["caller"]["launcher_runnable"] = json!(true);
    context
}

fn inspect(context: &Value) -> Value {
    dispatch(&json!({"op": "rebind", "harness": "cursor", "context": context})).unwrap()
}

fn owned(context: &Value, op: &str) -> Value {
    dispatch(&json!({
        "op": op,
        "context": context,
        "client_pid": std::process::id(),
        "thread": 9,
        "actor": "cursor-hook-rebind",
        "process_identity": "test-process",
        "deadline_ms": 2000,
        "transition": {"package_roots": [], "budget": null},
    }))
    .unwrap()
}

#[test]
fn only_a_stale_probe_requests_owned_rebind() {
    let home = Home::new();
    let context = context(&home);
    assert_eq!(
        inspect(&context),
        json!({"rebound": false, "reason": "cursor_hook_script_absent"})
    );
    let absent = dispatch(&json!({"op": "cursor_hooks_reconcile", "context": context})).unwrap();
    assert_eq!(
        absent,
        json!({"rebound": false, "reason": "cursor_hook_script_absent"})
    );
    let journal = home.guard().join("managed/codex/authority-mutations.jsonl");
    assert!(!journal.exists());

    let installed = owned(&context, "cursor_hooks_install");
    assert_eq!(installed["ok"], true, "{installed}");
    let script = home.home().join(".cursor/hooks/hol-guard-cursor-hook.py");
    let original = fs::read_to_string(&script).unwrap();
    write(&script, &format!("{original}\n# Obsolete managed script\n"));
    assert_eq!(
        inspect(&context),
        json!({"install": true, "owned_rebind": true})
    );
    assert_eq!(
        owned(&context, "cursor_hooks_rebind"),
        json!({"rebound": true, "reason": "cursor_hook_script_rebound"})
    );
    assert_eq!(fs::read_to_string(&script).unwrap(), original);
    write(&script, &format!("{original}\n# Obsolete managed script\n"));
    assert_eq!(
        owned(&context, "cursor_hooks_reconcile"),
        json!({"rebound": true, "reason": "cursor_hook_script_rebound"})
    );
    assert_eq!(fs::read_to_string(&script).unwrap(), original);
    let current = dispatch(&json!({"op": "cursor_hooks_reconcile", "context": context})).unwrap();
    assert_eq!(
        current,
        json!({"rebound": false, "reason": "cursor_hook_script_current"})
    );
}

#[test]
fn owned_rebind_leaves_a_replacement_script_untouched() {
    let home = Home::new();
    let context = context(&home);
    let installed = owned(&context, "cursor_hooks_install");
    assert_eq!(installed["ok"], true, "{installed}");
    let script = home.home().join(".cursor/hooks/hol-guard-cursor-hook.py");
    let original = fs::read_to_string(&script).unwrap();
    write(&script, &format!("{original}\n# Obsolete managed script\n"));
    assert_eq!(inspect(&context)["owned_rebind"], true);

    let replacement = "# User-managed hook\n";
    write(&script, replacement);
    assert_eq!(
        owned(&context, "cursor_hooks_rebind"),
        json!({"rebound": false, "reason": "cursor_hook_script_unmanaged"})
    );
    assert_eq!(fs::read_to_string(&script).unwrap(), replacement);
}

#[test]
fn rebind_plan_checks_ownership_of_the_publication_baseline() {
    let home = Home::new();
    let context = context(&home);
    let installed = owned(&context, "cursor_hooks_install");
    assert_eq!(installed["ok"], true, "{installed}");
    let live = home.home().join(".cursor/hooks/hol-guard-cursor-hook.py");
    let managed = home.guard().join("managed/cursor/hol-guard-cursor-hook.py");
    assert!(live.is_file() && managed.is_file());
    let replacement = "# User-managed hook\n";

    for path in [live, managed] {
        let original = fs::read_to_string(&path).unwrap();
        write(&path, replacement);
        let plan = dispatch(&json!({
            "op": "hooks_install",
            "harness": "cursor",
            "context": context,
            "require_managed_scripts": true
        }))
        .unwrap();
        assert_eq!(
            plan["transition_error"], "cursor_hook_script_changed_during_rebind",
            "{plan}"
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), replacement);
        write(&path, &original);
    }
}

#[test]
fn owned_rebind_preserves_the_pending_transition_refusal() {
    let home = Home::new();
    let context = context(&home);
    let installed = owned(&context, "cursor_hooks_install");
    assert_eq!(installed["ok"], true, "{installed}");
    let script = home.home().join(".cursor/hooks/hol-guard-cursor-hook.py");
    let original = fs::read_to_string(&script).unwrap();
    let outdated = format!("{original}\n# Obsolete managed script\n");
    write(&script, &outdated);
    assert_eq!(inspect(&context)["owned_rebind"], true);
    write(&home.guard().join("managed/runtime-transition.json"), "{}");
    let failed = owned(&context, "cursor_hooks_rebind");
    assert_eq!(
        failed["failure"]["reason"], "pending_transition",
        "{failed}"
    );
    assert_eq!(fs::read_to_string(script).unwrap(), outdated);
}

fn descriptor_context(mut context: Value) -> Value {
    context["caller"]["native_runtime"]["features"]
        .as_array_mut()
        .unwrap()
        .push(json!(crate::cursor_hook_descriptor::FEATURE));
    context
}

#[test]
fn owned_rebind_publishes_a_descriptor_and_preserves_legacy_clients() {
    let home = Home::new();
    let legacy = context(&home);
    let installed = owned(&legacy, "cursor_hooks_install");
    assert_eq!(installed["ok"], true, "{installed}");
    let legacy_path = home.home().join(".cursor/hooks/hol-guard-cursor-hook.py");
    let legacy_bytes = fs::read(&legacy_path).unwrap();
    let context = descriptor_context(legacy);
    assert_eq!(inspect(&context)["owned_rebind"], true);
    assert_eq!(
        owned(&context, "cursor_hooks_rebind"),
        json!({"rebound": true, "reason": "cursor_hook_script_rebound"})
    );
    let path = home
        .home()
        .join(".cursor/hooks")
        .join(crate::cursor_hook_descriptor::FILE_NAME);
    let descriptor = crate::cursor_hook_descriptor::read(&path).unwrap();
    assert_eq!(
        descriptor.constants.guard_home,
        home.guard().to_string_lossy()
    );
    assert_eq!(fs::read(&legacy_path).unwrap(), legacy_bytes);
    let hooks_path = home.home().join(".cursor/hooks.json");
    let hooks = fs::read_to_string(&hooks_path).unwrap();
    assert!(hooks.contains(crate::cursor_hook_descriptor::FILE_NAME));
    assert!(!hooks.contains("hol-guard-cursor-hook.py"));
    assert_eq!(inspect(&context)["reason"], "cursor_hook_script_current");

    let mut hooks: Value = serde_json::from_str(&hooks).unwrap();
    let other = json!({"command": "./audit.sh"});
    hooks["hooks"]["beforeReadFile"]
        .as_array_mut()
        .unwrap()
        .push(other.clone());
    write(&hooks_path, &hooks.to_string());
    dispatch(&json!({"op": "uninstall", "harness": "cursor", "context": context})).unwrap();
    let cleaned: Value = serde_json::from_str(&fs::read_to_string(hooks_path).unwrap()).unwrap();
    assert_eq!(cleaned["hooks"]["beforeReadFile"], json!([other]));
    assert!(!path.exists());
    assert!(!legacy_path.exists());
}

#[test]
fn descriptor_migration_does_not_overwrite_an_unmanaged_destination() {
    let home = Home::new();
    let legacy = context(&home);
    let installed = owned(&legacy, "cursor_hooks_install");
    assert_eq!(installed["ok"], true, "{installed}");
    let descriptor = home
        .home()
        .join(".cursor/hooks")
        .join(crate::cursor_hook_descriptor::FILE_NAME);
    write(&descriptor, "{}");
    let context = descriptor_context(legacy);
    let plan = dispatch(&json!({
        "op": "hooks_install",
        "harness": "cursor",
        "context": context,
        "require_managed_scripts": true
    }))
    .unwrap();
    assert_eq!(plan["transition_error"], "cursor_hook_descriptor_unmanaged");
    assert_eq!(fs::read_to_string(descriptor).unwrap(), "{}");
    let hooks = fs::read_to_string(home.home().join(".cursor/hooks.json")).unwrap();
    assert!(hooks.contains("hol-guard-cursor-hook.py"));
}

#[cfg(unix)]
#[test]
fn descriptor_in_a_linked_hooks_directory_stays_registered_and_uninstalls() {
    use std::os::unix::fs::symlink;

    let home = Home::new();
    let context = descriptor_context(context(&home));
    let registration = home.home().join(".cursor/hooks");
    let target = home.home().join("cursor-hooks");
    fs::create_dir_all(registration.parent().unwrap()).unwrap();
    fs::create_dir(&target).unwrap();
    symlink(&target, &registration).unwrap();

    let installed = owned(&context, "cursor_hooks_install");
    assert_eq!(installed["ok"], true, "{installed}");
    let descriptor = registration.join(crate::cursor_hook_descriptor::FILE_NAME);
    let hooks = registration.with_file_name("hooks.json");
    let content = fs::read_to_string(&hooks).unwrap();
    assert!(content.contains(descriptor.to_str().unwrap()), "{content}");
    assert!(crate::cursor_hook_descriptor::read(&descriptor).is_some());
    assert_eq!(inspect(&context)["reason"], "cursor_hook_script_current");
    let health =
        dispatch(&json!({"op": "health", "harness": "cursor", "context": context})).unwrap();
    assert_eq!(health["verified"], true, "{health}");

    let old_descriptor = descriptor.canonicalize().unwrap();
    let old_content = content.replace(
        descriptor.to_str().unwrap(),
        old_descriptor.to_str().unwrap(),
    );
    write(&hooks, &old_content);
    assert_eq!(inspect(&context)["owned_rebind"], true);
    let rebound = owned(&context, "cursor_hooks_rebind");
    assert_eq!(rebound["rebound"], true, "{rebound}");
    assert_eq!(fs::read_to_string(&hooks).unwrap(), content);

    write(&hooks, &old_content);
    let installed = owned(&context, "cursor_hooks_install");
    assert_eq!(installed["ok"], true, "{installed}");
    assert_eq!(fs::read_to_string(&hooks).unwrap(), content);

    write(&hooks, &old_content);
    dispatch(&json!({"op": "uninstall", "harness": "cursor", "context": context})).unwrap();
    assert!(!hooks.exists());
    assert!(!descriptor.exists());
    assert!(registration.is_symlink());
    assert!(target.is_dir());
}

#[cfg(unix)]
#[test]
fn descriptor_with_writable_permissions_is_inactive_and_cannot_rebind() {
    use std::os::unix::fs::PermissionsExt;

    let home = Home::new();
    let context = descriptor_context(context(&home));
    let installed = owned(&context, "cursor_hooks_install");
    assert_eq!(installed["ok"], true, "{installed}");
    let path = home
        .home()
        .join(".cursor/hooks")
        .join(crate::cursor_hook_descriptor::FILE_NAME);
    let original = fs::read(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o622)).unwrap();

    assert!(crate::cursor_hook_descriptor::read(&path).is_none());
    let health =
        dispatch(&json!({"op": "health", "harness": "cursor", "context": context})).unwrap();
    assert_eq!(health["verified"], false, "{health}");
    let state =
        dispatch(&json!({"op": "hook_state", "harness": "cursor", "context": context})).unwrap();
    let state: Value = serde_json::from_str(state["state"].as_str().unwrap()).unwrap();
    assert_eq!(state["protection_active"], false, "{state}");
    assert_eq!(state["integrity_status"], "tampered", "{state}");
    assert_eq!(inspect(&context)["reason"], "cursor_hook_script_unmanaged");
    let plan = dispatch(&json!({
        "op": "hooks_install",
        "harness": "cursor",
        "context": context,
        "require_managed_scripts": true,
    }))
    .unwrap();
    assert_eq!(plan["transition_error"], "cursor_hook_descriptor_unmanaged");
    assert_eq!(fs::read(path).unwrap(), original);
}
