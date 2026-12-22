use super::*;

fn root(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("guard-env-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for directory in [
        "ws",
        "session/upper",
        "session/work",
        "home/.harness",
        "tools",
    ] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    root.canonicalize().unwrap()
}

fn input(root: &Path) -> EnvelopeInput {
    EnvelopeInput {
        // Any root-owned system executable stands in for bubblewrap here.
        backend_executable: PathBuf::from("/bin/sh"),
        workspace: root.join("ws"),
        upper: root.join("session/upper"),
        work: root.join("session/work"),
        exec_roots: vec![root.join("tools")],
        state_dirs: vec![root.join("home/.harness")],
        config_files: Vec::new(),
        hook_socket: None,
        broker: None,
        trust_dir: None,
        home: Some(root.join("home")),
        guard_home: Some(root.join("home/.guard")),
        premounted: None,
        probe: None,
        command: vec!["/opt/harness/bin/agent".to_owned()],
        _search_path: String::new(),
    }
}

fn after(argv: &[String], flag: &str, value: &str) -> bool {
    argv.windows(2)
        .any(|pair| pair[0] == flag && pair[1] == value)
}

#[test]
fn the_harness_runs_on_an_overlay_at_the_workspace_path_with_its_state_bound() {
    let root = root("argv");
    let argv = envelope_argv(&input(&root)).unwrap();
    let ws = root.join("ws").to_string_lossy().into_owned();
    let state = root.join("home/.harness").to_string_lossy().into_owned();
    assert!(argv.iter().any(|value| value == "--unshare-all"));
    assert!(after(&argv, "--overlay-src", &ws));
    assert!(after(&argv, "--bind", &state));
    assert!(after(&argv, "--chdir", &ws));
    assert_eq!(&argv[argv.len() - 2..], ["--", "/opt/harness/bin/agent"]);
    // The upper layer is synced by the launcher, never bound into the box.
    let upper = root.join("session/upper").to_string_lossy().into_owned();
    assert!(!after(&argv, "--bind", &upper));
    assert!(!argv.iter().any(|value| value == "--share-net"));
}

#[test]
fn inside_the_strict_vm_the_box_binds_the_mounted_overlay_and_maps_the_host_user() {
    let root = root("premounted");
    let mut input = input(&root);
    input.premounted = Some(BoxIds { uid: 501, gid: 20 });
    // Any root-owned file no one else can write stands in for the marker.
    let argv = envelope_argv_in(&input, Path::new("/etc/passwd")).unwrap();
    let ws = root.join("ws").to_string_lossy().into_owned();
    assert!(after(&argv, "--bind", &ws));
    assert!(!argv.iter().any(|value| value == "--overlay-src"));
    assert!(after(&argv, "--unshare-user", "--uid"));
    assert!(after(&argv, "--uid", "501"));
    assert!(after(&argv, "--gid", "20"));
    assert!(argv.iter().any(|value| value == "--unshare-all"));
    assert!(!argv.iter().any(|value| value == "--share-net"));
}

#[test]
fn the_conformance_probe_is_bound_at_its_own_path() {
    let root = root("probe");
    let probe = root.join("tools/hol-guard-runtime");
    std::fs::write(&probe, "").unwrap();
    let mut input = input(&root);
    input.probe = Some(probe.clone());
    let argv = envelope_argv(&input).unwrap();
    let text = probe.to_string_lossy().into_owned();
    assert!(argv.windows(3).any(|triple| triple[0] == "--ro-bind"
        && triple[1] == text
        && triple[2] == ENVELOPE_PROBE));
    // A probe inside the workspace could be the box's own file.
    let planted = root.join("ws/hol-guard-runtime");
    std::fs::write(&planted, "").unwrap();
    input.probe = Some(planted);
    assert!(envelope_argv(&input).is_err());
}

#[test]
fn the_premounted_mode_is_refused_outside_the_strict_vm_or_for_root() {
    let root = root("premounted-refused");
    let mut input = input(&root);
    input.premounted = Some(BoxIds { uid: 501, gid: 20 });
    // No marker, and a marker the user could have written.
    let forged = root.join("marker");
    std::fs::write(&forged, "strict\n").unwrap();
    // Group-writable whoever runs the test, root included: a marker any
    // group member could have written is not the VM's.
    std::fs::set_permissions(&forged, std::os::unix::fs::PermissionsExt::from_mode(0o664)).unwrap();
    for marker in [root.join("missing"), forged] {
        assert!(envelope_argv_in(&input, &marker).is_err());
    }
    input.premounted = Some(BoxIds { uid: 0, gid: 20 });
    assert!(envelope_argv_in(&input, Path::new("/etc/passwd")).is_err());
    // The operation itself checks the real marker path.
    let request = json!({
        "backend_executable": "/bin/sh",
        "workspace": root.join("ws"),
        "upper": root.join("session/upper"),
        "work": root.join("session/work"),
        "exec_roots": [],
        "premounted": {"uid": 501, "gid": 20},
        "command": ["agent"],
    });
    if !Path::new(STRICT_VM_MARKER).exists() {
        let reply = evaluate("session_envelope_argv", &request).unwrap();
        assert!(reply.get("value").is_none());
    }
}

#[test]
fn a_state_directory_that_reaches_the_home_the_workspace_or_guard_state_is_refused() {
    let root = root("state");
    std::fs::create_dir_all(root.join("home/.guard/state")).unwrap();
    for directory in [
        root.join("home"),
        root.clone(),
        root.join("ws"),
        root.join("home/.guard/state"),
        root.join("session"),
        root.join("home/missing"),
    ] {
        let mut input = input(&root);
        input.state_dirs = vec![directory.clone()];
        assert!(envelope_argv(&input).is_err(), "{}", directory.display());
    }
}

#[test]
fn the_overlay_layers_must_stay_apart_from_the_workspace() {
    let root = root("layers");
    let mut inside = input(&root);
    inside.upper = root.join("ws/upper");
    assert!(envelope_argv(&inside).is_err());
    let mut nested = input(&root);
    nested.work = root.join("session/upper/work");
    assert!(envelope_argv(&nested).is_err());
    let mut empty = input(&root);
    empty.command.clear();
    assert!(envelope_argv(&empty).is_err());
}

#[test]
fn a_linked_worktree_is_not_offered_the_envelope_yet() {
    let root = root("linked");
    std::fs::write(root.join("ws/.git"), "gitdir: ../main/.git/worktrees/ws\n").unwrap();
    assert!(envelope_argv(&input(&root)).is_err());
}

#[test]
fn the_guard_home_as_the_workspace_is_refused() {
    let root = root("guard-home");
    let mut input = input(&root);
    input.guard_home = Some(root.join("ws"));
    assert!(envelope_argv(&input).is_err());
}

#[cfg(unix)]
#[test]
fn the_hook_and_broker_sockets_appear_at_fixed_paths_inside() {
    let root = root("sk");
    let hook = root.join("session/h");
    let broker = root.join("session/b");
    let _hook = std::os::unix::net::UnixListener::bind(&hook).unwrap();
    let _broker = std::os::unix::net::UnixListener::bind(&broker).unwrap();
    let trust = root.join("session/t");
    std::fs::create_dir(&trust).unwrap();
    let mut input = input(&root);
    input.hook_socket = Some(hook.clone());
    input.broker = Some(EnvelopeBroker {
        port: 18080,
        socket: broker.clone(),
        forwarder: PathBuf::from("/usr/bin/env"),
    });
    // A broker route without its certificate files is refused.
    assert!(envelope_argv(&input).is_err());
    input.trust_dir = Some(trust.clone());
    let argv = envelope_argv(&input).unwrap();
    assert!(after(&argv, &hook.to_string_lossy(), ENVELOPE_HOOK_SOCKET));
    assert!(after(&argv, &trust.to_string_lossy(), ENVELOPE_TRUST_DIR));
    assert!(after(
        &argv,
        &broker.to_string_lossy(),
        ENVELOPE_BROKER_SOCKET
    ));
    let tail: Vec<&str> = argv
        .iter()
        .skip_while(|value| *value != EGRESS_FORWARDER_IN_BOX)
        .skip(1)
        .map(String::as_str)
        .collect();
    assert!(tail.ends_with(&[
        EGRESS_FORWARD_VERB,
        "18080",
        ENVELOPE_BROKER_SOCKET,
        "--",
        "/opt/harness/bin/agent",
    ]));
    // A regular file named as the hook socket is refused.
    let mut wrong = self::input(&root);
    std::fs::write(root.join("session/not-a-socket"), "").unwrap();
    wrong.hook_socket = Some(root.join("session/not-a-socket"));
    assert!(envelope_argv(&wrong).is_err());
}

#[test]
fn the_operation_answers_with_the_argv() {
    let root = root("operation");
    let reply = evaluate(
        "session_envelope_argv",
        &json!({
            "backend_executable": "/bin/sh",
            "workspace": root.join("ws"),
            "upper": root.join("session/upper"),
            "work": root.join("session/work"),
            "exec_roots": [],
            "command": ["/opt/harness/bin/agent"],
        }),
    )
    .unwrap();
    assert!(reply["value"].is_array(), "{reply}");
    assert!(evaluate("other_operation", &json!({})).is_none());
}

#[test]
fn an_executable_root_that_reaches_the_home_or_guard_state_or_is_missing_is_refused() {
    let root = root("exec");
    std::fs::create_dir_all(root.join("home/.guard")).unwrap();
    for exec_root in [
        root.join("home"),
        root.clone(),
        root.join("home/.guard"),
        PathBuf::from("/"),
        root.join("missing"),
    ] {
        let mut input = input(&root);
        input.exec_roots = vec![exec_root];
        assert!(envelope_argv(&input).is_err());
    }
    // A root inside the workspace is dropped: the workspace is already there.
    let mut input = input(&root);
    input.exec_roots = vec![root.join("ws")];
    assert!(envelope_argv(&input).is_ok());
}

#[test]
fn credential_files_in_a_bound_state_directory_or_executable_root_are_hidden() {
    let root = root("creds");
    std::fs::write(root.join("home/.harness/.env"), "TOKEN=synthetic\n").unwrap();
    std::fs::write(root.join("tools/.env"), "TOKEN=synthetic\n").unwrap();
    let argv = envelope_argv(&input(&root)).unwrap();
    for file in [root.join("home/.harness/.env"), root.join("tools/.env")] {
        let file = file.to_string_lossy().into_owned();
        assert!(argv
            .windows(3)
            .any(|mount| mount[0] == "--ro-bind" && mount[1] == "/dev/null" && mount[2] == file));
    }
    // The state directory's mask comes after its read-write bind.
    let state = root.join("home/.harness").to_string_lossy().into_owned();
    let masked = root
        .join("home/.harness/.env")
        .to_string_lossy()
        .into_owned();
    let bound = argv.iter().position(|value| *value == state).unwrap();
    let hidden = argv.iter().position(|value| *value == masked).unwrap();
    assert!(bound < hidden);
}

#[test]
fn a_bind_source_the_credential_class_names_is_refused() {
    for name in [".envrc", ".authrc", ".netrc"] {
        assert!(secret(&Path::new("/srv/example-home").join(name)), "{name}");
    }
    assert!(!secret(Path::new("/srv/example-home/settings.toml")));
}
