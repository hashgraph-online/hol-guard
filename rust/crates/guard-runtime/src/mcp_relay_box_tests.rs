use std::collections::BTreeMap;
use std::path::PathBuf;

use super::*;
use crate::mcp_relay_args::parse;

fn all() -> Facts {
    Facts {
        local: true,
        linux: true,
        entry_on: true,
        box_available: true,
        at_workspace: true,
        reachable: true,
    }
}

fn relay_args(extra: &[&str]) -> RelayArgs {
    let mut argv: Vec<String> = [
        "python",
        "guard",
        "codex-mcp-proxy",
        "--guard-home=/guard/home",
        "--server-name=files",
        "--config-path=/project/config.toml",
        "--command=/opt/example-server/bin/server",
    ]
    .iter()
    .map(|token| (*token).to_owned())
    .collect();
    argv.extend(extra.iter().map(|token| (*token).to_owned()));
    parse(&argv).unwrap()
}

fn launch(args: &RelayArgs, child_env: &[(&str, &str)]) -> Launch {
    let mut argv = vec![args.command.clone()];
    argv.extend(args.args.iter().cloned());
    Launch {
        argv,
        launch_env: BTreeMap::new(),
        child_env: child_env
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect(),
        identity: serde_json::Value::Null,
        cwd: PathBuf::from("/project"),
    }
}

#[test]
fn a_local_server_qualifies_only_when_every_fact_holds() {
    assert!(in_box(&all()));
    let off: [fn(&mut Facts); 6] = [
        |facts| facts.local = false,
        |facts| facts.linux = false,
        |facts| facts.entry_on = false,
        |facts| facts.box_available = false,
        |facts| facts.at_workspace = false,
        |facts| facts.reachable = false,
    ];
    for turn_off in off {
        let mut facts = all();
        turn_off(&mut facts);
        assert!(!in_box(&facts), "{facts:?} qualified a launch");
    }
}

#[test]
fn an_eligible_server_refuses_before_spawning_any_command() {
    let args = relay_args(&["--arg=--root", "--arg=/data"]);
    let launch = launch(&args, &[]);
    assert_eq!(
        guarded_argv(&all(), &launch.argv),
        Err(BOX_REFUSED.to_owned())
    );
}

#[test]
fn a_remote_server_is_never_started_in_the_box() {
    let args = relay_args(&["--transport=http"]);
    assert_eq!(args.transport, "http");
    let facts = Facts {
        local: matches!(args.transport.as_str(), "stdio" | "local"),
        ..all()
    };
    assert!(!in_box(&facts));
}

#[test]
fn with_contained_entry_off_the_server_starts_as_it_did_before() {
    // The Guard home names no gate, so contained entry is off and the launch
    // is the server's own command, whatever the platform.
    let args = relay_args(&["--arg=--root"]);
    let launch = launch(&args, &[]);
    assert_eq!(argv(&args, &launch), Ok(launch.argv.clone()));
}

fn scratch() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

#[test]
fn a_server_under_the_workspace_or_the_system_roots_is_reachable_without_a_grant() {
    let workspace = scratch();
    let server = workspace.path().join("server");
    std::fs::write(&server, b"#!/bin/sh\n").unwrap();
    assert!(reachable(&server, workspace.path()));
    assert!(reachable(Path::new("/usr/bin/env"), workspace.path()));
}

#[test]
fn a_server_installed_elsewhere_starts_as_it_did_before() {
    let workspace = scratch();
    let elsewhere = scratch();
    let server = elsewhere.path().join("server");
    std::fs::write(&server, b"#!/bin/sh\n").unwrap();
    assert!(!reachable(&server, workspace.path()));
    assert!(!reachable(
        &workspace.path().join("missing"),
        workspace.path()
    ));
}

#[test]
fn a_linked_worktree_is_not_boxed() {
    let workspace = scratch();
    let server = workspace.path().join("server");
    std::fs::write(&server, b"#!/bin/sh\n").unwrap();
    std::fs::write(workspace.path().join(".git"), b"gitdir: ../elsewhere\n").unwrap();
    assert!(!reachable(&server, workspace.path()));
}

#[test]
fn an_eligible_server_refuses_even_with_declared_environment_values() {
    let args = relay_args(&[
        "--server-env-key=EXAMPLE_API_KEY",
        "--server-env-key=LD_PRELOAD",
    ]);
    let launch = launch(
        &args,
        &[
            ("EXAMPLE_API_KEY", "synthetic"),
            ("LD_PRELOAD", "/project/library.so"),
        ],
    );
    assert_eq!(
        guarded_argv(&all(), &launch.argv),
        Err(BOX_REFUSED.to_owned())
    );
}

#[test]
fn every_ineligible_route_preserves_the_original_guarded_command() {
    let args = relay_args(&["--arg=--root"]);
    let launch = launch(&args, &[]);
    let off: [fn(&mut Facts); 6] = [
        |facts| facts.local = false,
        |facts| facts.linux = false,
        |facts| facts.entry_on = false,
        |facts| facts.box_available = false,
        |facts| facts.at_workspace = false,
        |facts| facts.reachable = false,
    ];
    for turn_off in off {
        let mut facts = all();
        turn_off(&mut facts);
        assert_eq!(guarded_argv(&facts, &launch.argv), Ok(launch.argv.clone()));
    }
}
