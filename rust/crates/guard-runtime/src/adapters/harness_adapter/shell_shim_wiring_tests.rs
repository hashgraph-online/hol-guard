use guard_command::harness_delivery::known_shell_selection;
use serde_json::json;

use super::super::files::Object;
use super::super::Ctx;
use super::{launch_environment, launch_environment_check, settings_env};
use crate::pyjson::PyVal;

fn ctx(home: &std::path::Path, shell: &str) -> Ctx {
    let home = home.to_str().unwrap();
    Ctx::parse(Some(&json!({
        "home": home,
        "workspace": null,
        "guard_home": format!("{home}/.hol-guard"),
        "home_override_explicit": false,
        "cwd": home,
        "user_home": home,
        "env": {"PATH": "", "SHELL": shell},
        "caller": {
            "executable": "/py/bin/python",
            "executable_resolved": "/py/bin/python3.12",
            "frozen": false,
            "launcher": "/py/bin/python",
            "package_root": "/site",
            "version": "1.0.0",
            "native_runtime": null,
        },
    })))
    .unwrap()
}

fn settings(text: &str) -> Object {
    Object::parse(text).unwrap().unwrap()
}

fn env_value(payload: &Object) -> Option<String> {
    let (_, PyVal::Dict(env)) = payload.entries.iter().find(|(key, _)| key == "env")? else {
        return None;
    };
    env.iter().find_map(|(key, value)| match value {
        PyVal::Str(text) if key == "CLAUDE_CODE_SHELL" => Some(text.clone()),
        _ => None,
    })
}

#[test]
fn a_selected_harness_gets_the_shim_and_uninstall_takes_only_guards_value_back() {
    let home = tempfile::tempdir().unwrap();
    let ctx = ctx(home.path(), "/bin/zsh");
    let runtime = home.path().join("runtime");
    let chosen = known_shell_selection("claude-code");
    let mut payload = settings(r#"{"env": {"OTHER": "1"}}"#);
    let changed = settings_env(&ctx, "claude-code", &mut payload, chosen, Some(&runtime));
    assert!(changed.unwrap());
    let shim = home.path().join(".hol-guard/shell/claude-code/bash");
    assert_eq!(env_value(&payload).as_deref(), shim.to_str());
    assert_eq!(std::fs::read_link(&shim).unwrap(), runtime);

    let changed = settings_env(&ctx, "claude-code", &mut payload, None, None);
    assert!(changed.unwrap());
    assert_eq!(env_value(&payload), None);
    assert!(!shim.parent().unwrap().exists());
    assert!(payload.render().unwrap().contains("OTHER"));
}

#[test]
fn a_shell_the_person_chose_is_kept_and_no_shim_is_wired() {
    let home = tempfile::tempdir().unwrap();
    let ctx = ctx(home.path(), "/bin/bash");
    let runtime = home.path().join("runtime");
    let chosen = known_shell_selection("claude-code");
    let mut payload = settings(r#"{"env": {"CLAUDE_CODE_SHELL": "/opt/shells/bash"}}"#);
    let changed = settings_env(&ctx, "claude-code", &mut payload, chosen, Some(&runtime));
    assert!(!changed.unwrap());
    assert_eq!(env_value(&payload).as_deref(), Some("/opt/shells/bash"));
    assert!(!home.path().join(".hol-guard/shell/claude-code").exists());
    let changed = settings_env(&ctx, "claude-code", &mut payload, None, None);
    assert!(!changed.unwrap());
    assert_eq!(env_value(&payload).as_deref(), Some("/opt/shells/bash"));
}

#[test]
fn an_unselected_harness_changes_nothing_and_a_bad_env_refuses_only_when_wiring() {
    let home = tempfile::tempdir().unwrap();
    let ctx = ctx(home.path(), "/bin/bash");
    let runtime = home.path().join("runtime");
    let mut payload = settings(r#"{"env": []}"#);
    assert!(!settings_env(&ctx, "claude-code", &mut payload, None, Some(&runtime)).unwrap());
    let chosen = known_shell_selection("claude-code");
    assert!(settings_env(&ctx, "claude-code", &mut payload, chosen, Some(&runtime)).is_err());
    // Codex has no shell switch Guard can set.
    assert!(!settings_env(&ctx, "codex", &mut payload, chosen, Some(&runtime)).unwrap());
}

#[test]
fn a_launch_environment_harness_loses_a_stale_shim_and_is_never_selected_without_a_writer() {
    let home = tempfile::tempdir().unwrap();
    let ctx = ctx(home.path(), "/bin/bash");
    let folder = home.path().join(".hol-guard/shell/grok");
    std::fs::create_dir_all(&folder).unwrap();
    std::os::unix::fs::symlink(home.path().join("runtime"), folder.join("bash")).unwrap();
    assert!(launch_environment(&ctx, "grok", None).unwrap());
    assert!(!folder.exists());
    assert!(!launch_environment(&ctx, "grok", None).unwrap());
    // Settings-file harnesses and harnesses with no switch are not this writer's.
    assert!(!launch_environment(&ctx, "claude-code", None).unwrap());
    assert!(!launch_environment(&ctx, "omp", None).unwrap());
    let chosen = known_shell_selection("grok");
    assert!(launch_environment(&ctx, "grok", chosen).is_err());
}

#[test]
fn the_launch_environment_check_refuses_without_touching_the_links() {
    let home = tempfile::tempdir().unwrap();
    let ctx = ctx(home.path(), "/bin/bash");
    let folder = home.path().join(".hol-guard/shell/grok");
    std::fs::create_dir_all(&folder).unwrap();
    std::os::unix::fs::symlink(home.path().join("runtime"), folder.join("bash")).unwrap();
    let chosen = known_shell_selection("grok");
    assert!(launch_environment_check(&ctx, "grok", chosen).is_err());
    assert!(folder.exists());
    assert!(launch_environment_check(&ctx, "grok", None).is_ok());
    assert!(folder.exists());
}
