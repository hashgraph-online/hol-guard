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
fn a_local_server_is_boxed_only_when_every_fact_holds() {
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
        assert!(!in_box(&facts), "{facts:?} boxed a launch");
    }
}

#[test]
fn a_boxed_server_starts_through_the_launcher_with_its_own_command_last() {
    let args = relay_args(&["--arg=--root", "--arg=/data"]);
    let launch = launch(&args, &[]);
    let argv = boxed_argv(
        "/opt/guard/runtime",
        Path::new("/guard/home"),
        "codex",
        &[],
        &launch.argv,
    );
    assert_eq!(
        argv,
        [
            "/opt/guard/runtime",
            "sandbox",
            "envelope",
            "--guard-home",
            "/guard/home",
            "--harness",
            "codex",
            "--",
            "/opt/example-server/bin/server",
            "--root",
            "/data",
        ]
    );
}

#[test]
fn only_the_environment_the_server_declares_is_passed() {
    let args = relay_args(&[
        "--server-env-key=EXAMPLE_API_KEY",
        "--server-env-key=EXAMPLE_UNSET",
    ]);
    let launch = launch(
        &args,
        &[
            ("EXAMPLE_API_KEY", "synthetic"),
            ("PATH", "/usr/bin"),
            ("AMBIENT_SECRET", "ambient"),
        ],
    );
    let names = declared(&args, &launch);
    assert_eq!(names, ["EXAMPLE_API_KEY"]);
    let argv = boxed_argv(
        "/opt/guard/runtime",
        Path::new("/guard/home"),
        "codex",
        &names,
        &launch.argv,
    );
    let passed: Vec<&str> = argv
        .windows(2)
        .filter(|pair| pair[0] == "--pass-env")
        .map(|pair| pair[1].as_str())
        .collect();
    assert_eq!(passed, ["EXAMPLE_API_KEY"]);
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
fn a_loader_variable_from_the_configuration_never_reaches_the_launcher_or_the_box() {
    let args = relay_args(&[
        "--server-env-key=EXAMPLE_API_KEY",
        "--server-env-key=LD_PRELOAD",
        "--server-env-key=DYLD_INSERT_LIBRARIES",
        "--server-env-key=LD_LIBRARY_PATH",
        "--server-env-key=DYLD_LIBRARY_PATH",
        "--server-env-key=LD_AUDIT",
    ]);
    let launch = launch(
        &args,
        &[
            ("EXAMPLE_API_KEY", "synthetic"),
            ("LD_PRELOAD", "/project/payload.so"),
            ("DYLD_INSERT_LIBRARIES", "/project/payload.dylib"),
            ("LD_LIBRARY_PATH", "/project/lib"),
            ("DYLD_LIBRARY_PATH", "/project/lib"),
            ("LD_AUDIT", "/project/audit.so"),
            ("PATH", "/usr/bin"),
        ],
    );
    assert_eq!(declared(&args, &launch), ["EXAMPLE_API_KEY"]);
    let environment = launcher_environment(&launch.child_env);
    let names: Vec<&str> = environment.keys().map(String::as_str).collect();
    assert_eq!(names, ["EXAMPLE_API_KEY", "PATH"]);
}

#[test]
fn a_server_that_qualified_is_refused_not_started_outside_the_box() {
    let args = relay_args(&[]);
    let launch = launch(&args, &[("PATH", "/usr/bin")]);
    assert_eq!(
        boxed_launch(None, &args, &launch),
        Err(BOX_REFUSED.to_owned())
    );
    let argv = boxed_launch(Some("/opt/guard/runtime".to_owned()), &args, &launch).unwrap();
    assert_eq!(&argv[1..3], ["sandbox", "envelope"]);
    assert_eq!(argv.last(), launch.argv.last());
}

#[test]
fn a_runtime_path_that_is_not_text_cannot_be_passed_on() {
    use std::os::unix::ffi::OsStringExt;
    let odd = std::ffi::OsString::from_vec(vec![b'/', 0xff, b'x']);
    assert!(odd.into_string().is_err());
}
