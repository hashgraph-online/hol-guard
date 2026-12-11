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
