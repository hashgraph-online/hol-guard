use std::path::Path;

use serde_json::json;

use super::super::files::Object;
use super::super::Ctx;
use super::wire;
use crate::pyjson::PyVal;

const RUNTIME: &str = "/opt/guard/hol-guard-runtime";

fn ctx(frozen: bool) -> Ctx {
    Ctx::parse(Some(&json!({
        "home": "/home/dev",
        "workspace": null,
        "guard_home": "/home/dev/.hol-guard",
        "home_override_explicit": false,
        "cwd": "/home/dev",
        "user_home": "/home/dev",
        "env": {"PATH": ""},
        "caller": {
            "executable": "/py/bin/python",
            "executable_resolved": "/py/bin/python3.12",
            "frozen": frozen,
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

fn excluded(payload: &Object) -> Option<Vec<String>> {
    let (_, PyVal::Dict(sandbox)) = payload.entries.iter().find(|(key, _)| key == "sandbox")?
    else {
        return None;
    };
    let (_, PyVal::List(items)) = sandbox.iter().find(|(key, _)| key == "excludedCommands")? else {
        return None;
    };
    Some(
        items
            .iter()
            .map(|item| match item {
                PyVal::Str(text) => text.clone(),
                other => format!("{other:?}"),
            })
            .collect(),
    )
}

fn python_entry() -> String {
    let argv = crate::hook_process_spawn::isolated_guard_cli_command(
        "/py/bin/python",
        Path::new("/site"),
        &["guard".to_owned(), "execute-contained-test".to_owned()],
    );
    format!("{}:*", crate::mcp_proxy_shlex::join(&argv))
}

#[test]
fn install_lets_only_guards_sinks_out_and_keeps_the_persons_entries() {
    let mut payload =
        settings(r#"{"sandbox": {"enabled": true, "excludedCommands": ["docker:*"]}}"#);
    assert!(wire(&ctx(false), &mut payload, true, Some(Path::new(RUNTIME))).unwrap());
    let entries = excluded(&payload).unwrap();
    assert_eq!(
        entries,
        vec![
            "docker:*".to_owned(),
            format!("{RUNTIME} contained-workspace-sink:*"),
            python_entry(),
        ]
    );
    // The Python entry names only the sink subcommand, not the whole CLI.
    assert!(entries[2].ends_with(" guard execute-contained-test:*"));
    // A second run changes nothing.
    assert!(!wire(&ctx(false), &mut payload, true, Some(Path::new(RUNTIME))).unwrap());
}

#[test]
fn a_new_runtime_path_replaces_the_old_entry_and_uninstall_removes_only_guards() {
    let mut payload =
        settings(r#"{"sandbox": {"enabled": true, "excludedCommands": ["docker:*"]}}"#);
    wire(
        &ctx(false),
        &mut payload,
        true,
        Some(Path::new("/old/hol-guard-runtime")),
    )
    .unwrap();
    assert!(wire(&ctx(false), &mut payload, true, Some(Path::new(RUNTIME))).unwrap());
    let entries = excluded(&payload).unwrap();
    assert_eq!(entries.len(), 3);
    assert!(!entries.iter().any(|entry| entry.starts_with("/old/")));

    assert!(wire(&ctx(false), &mut payload, false, None).unwrap());
    assert_eq!(excluded(&payload).unwrap(), vec!["docker:*".to_owned()]);
    let enabled = payload.entries.iter().find(|(key, _)| key == "sandbox");
    assert!(matches!(enabled, Some((_, PyVal::Dict(sandbox))) if sandbox.len() == 2));
}

#[test]
fn uninstall_drops_a_sandbox_object_guard_alone_created() {
    let mut payload = settings(r#"{"env": {"A": "1"}}"#);
    assert!(wire(&ctx(false), &mut payload, true, Some(Path::new(RUNTIME))).unwrap());
    assert!(wire(&ctx(false), &mut payload, false, None).unwrap());
    assert!(payload.entries.iter().all(|(key, _)| key != "sandbox"));
    assert!(!wire(&ctx(false), &mut payload, false, None).unwrap());
}

#[test]
fn a_frozen_build_adds_only_the_runtime_entry() {
    let mut payload = settings("{}");
    wire(&ctx(true), &mut payload, true, Some(Path::new(RUNTIME))).unwrap();
    assert_eq!(
        excluded(&payload).unwrap(),
        vec![format!("{RUNTIME} contained-workspace-sink:*")]
    );
}

#[test]
fn a_malformed_sandbox_value_refuses_install_and_is_left_alone_on_uninstall() {
    for text in [
        r#"{"sandbox": true}"#,
        r#"{"sandbox": {"excludedCommands": "docker"}}"#,
    ] {
        let mut payload = settings(text);
        assert!(wire(&ctx(false), &mut payload, true, Some(Path::new(RUNTIME))).is_err());
        let mut payload = settings(text);
        assert!(!wire(&ctx(false), &mut payload, false, None).unwrap());
    }
}

#[test]
fn a_persons_entry_that_merely_mentions_the_sink_is_kept() {
    let mut payload = settings(
        r#"{"sandbox": {"excludedCommands": ["contained-workspace-sink:*", "make test:*"]}}"#,
    );
    assert!(!wire(&ctx(false), &mut payload, false, None).unwrap());
    assert_eq!(excluded(&payload).unwrap().len(), 2);
}

#[cfg(unix)]
#[test]
fn the_excluded_verb_is_the_one_the_runtime_answers() {
    assert_eq!(
        super::NATIVE_SINK_VERB,
        crate::contained_workspace_sink::SINK_COMMAND
    );
}
