//! A leading `cd` to or below a sibling repository's root takes the native
//! sink, which runs the call from that root as Guard's own sink does, and so
//! does a package directory flag naming that root. A `cwd` argument is
//! decided as that `cd`, which the native sink writes it as.

#![cfg(unix)]

use super::{directory_input, native_shape, WORKSPACE_PROFILE};
use serde_json::json;
use std::fs;

#[test]
fn a_cd_to_or_below_a_sibling_root_takes_the_native_sink() {
    // `/tmp`, not `$TMPDIR`, which macOS keeps below `/private/var`.
    let fixture = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
    let root = fs::canonicalize(fixture.path()).unwrap();
    for directory in [
        "home/app/.git",
        "home/app/sub",
        "home/report/.git",
        "home/report/web",
    ] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    let (home, report) = (root.join("home"), root.join("home/report"));
    let workspace = root.join("home/app");
    let denial = json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": WORKSPACE_PROFILE,
    });
    let shape = |command: String| {
        let input = json!({ "command": command }).as_object().unwrap().clone();
        native_shape(
            &denial,
            &input,
            workspace.to_str().unwrap(),
            home.to_str().unwrap(),
        )
    };
    assert!(shape(format!("cd {}/web && npm test", report.display())));
    // A `cd` into the workspace still runs whole from its root.
    assert!(shape(format!("cd {}/sub && npm test", workspace.display())));
    // At the sibling's root both sinks peel the `cd` and ask about the
    // rest again from there. A directory in no repository keeps the
    // daemon's sink.
    assert!(shape(format!("cd {} && npm test", report.display())));
    assert!(shape(format!("cd {} && npm test", workspace.display())));
    assert!(shape("cd ../report && npm test".to_owned()));
    assert!(shape("cd '../report' && npm test".to_owned()));
    assert!(!shape(format!("cd {}/home && npm test", root.display())));
}

#[test]
fn a_package_directory_at_a_sibling_root_takes_the_native_sink() {
    let fixture = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
    let root = fs::canonicalize(fixture.path()).unwrap();
    for directory in ["home/app/.git", "home/report/.git", "home/report/web"] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    let (home, report) = (root.join("home"), root.join("home/report"));
    let workspace = root.join("home/app");
    let denial = json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": WORKSPACE_PROFILE,
    });
    let shape = |command: String| {
        let input = json!({ "command": command }).as_object().unwrap().clone();
        native_shape(
            &denial,
            &input,
            workspace.to_str().unwrap(),
            home.to_str().unwrap(),
        )
    };
    // Both sinks peel the flag at the sibling's root and ask about the
    // rest again from there, as for `cd <root> &&`.
    assert!(shape(format!("npm --prefix {} test", report.display())));
    assert!(shape("bun --cwd ../report run build".to_owned()));
    assert!(shape(
        "pnpm -C ../report run lint 2>&1 | tail -5".to_owned()
    ));
    // Below the sibling's root, or in no repository, keeps the daemon's sink.
    assert!(!shape("npm --prefix ../report/web test".to_owned()));
    assert!(!shape(format!("npm --prefix {}/home test", root.display())));
}

#[test]
fn a_cwd_argument_is_decided_as_the_directory_change_the_sink_runs() {
    let fixture = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
    let root = fs::canonicalize(fixture.path()).unwrap();
    for directory in [
        "home/app/.git",
        "home/app/sub",
        "home/report/.git",
        "home/report/web",
    ] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    let (home, report) = (root.join("home"), root.join("home/report"));
    let workspace = root.join("home/app");
    let (workspace, home) = (workspace.to_str().unwrap(), home.to_str().unwrap());
    let denial = json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": WORKSPACE_PROFILE,
    });
    let decided = |cwd: String| {
        let input = json!({ "command": "npm test", "cwd": cwd })
            .as_object()
            .unwrap()
            .clone();
        // The call as sent names its own directory, which the sink settles.
        assert!(!native_shape(&denial, &input, workspace, home));
        let decided = directory_input(&input, workspace, home)?;
        assert!(!decided.contains_key("cwd"));
        Some(native_shape(&denial, &decided, workspace, home))
    };
    assert_eq!(decided("sub".to_owned()), Some(true));
    assert_eq!(decided(format!("{}/web", report.display())), Some(true));
    // The session directory drops the argument and runs the call as sent.
    assert_eq!(decided(String::new()), Some(true));
    // A sibling's own root is peeled and asked about again there by either
    // sink. An argument the sink refuses keeps the daemon's sink.
    assert_eq!(decided(report.display().to_string()), Some(true));
    assert_eq!(decided("@sub".to_owned()), None);
}

/// Every call contained entry can admit reaches a launcher that runs it: the
/// native sink, or Guard's own sink for a shape it prepares itself.
#[test]
fn no_admitted_form_reaches_a_launcher_that_refuses_it() {
    // The default prefix would make a hidden folder, which the box refuses.
    let fixture = tempfile::Builder::new()
        .prefix("relay_")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(fixture.path()).unwrap();
    fs::create_dir_all(root.join("home/app/.git")).unwrap();
    fs::create_dir_all(root.join("home/app/sub")).unwrap();
    fs::create_dir_all(root.join("home/report/.git")).unwrap();
    fs::create_dir_all(root.join("scratch")).unwrap();
    let own = std::os::unix::fs::PermissionsExt::from_mode(0o755);
    fs::set_permissions(root.join("scratch"), own).unwrap();
    let (workspace, home) = (root.join("home/app"), root.join("home"));
    let (workspace, home) = (workspace.to_str().unwrap(), home.to_str().unwrap());
    let scratch = root.join("scratch");
    let scratch = scratch.to_str().unwrap();
    let denial = json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": WORKSPACE_PROFILE,
    });
    let runtime_only = |command: &str| {
        let input = json!({ "command": command }).as_object().unwrap().clone();
        super::only_the_runtime_sink_launches(&denial, &input, workspace, home)
    };
    let reaches_native = |command: &str| {
        let input = json!({ "command": command }).as_object().unwrap().clone();
        native_shape(&denial, &input, workspace, home) || runtime_only(command)
    };
    let typed = "python3 - <<'EOF'\nprint(1)\nEOF";
    for command in [
        format!("cd {home}/report && {typed}"),
        format!("cd {scratch} && {typed}"),
        format!("cd {scratch} && python3 s.py"),
        format!("cd {scratch} && bash s.sh | head -5"),
        format!("ls {scratch}; cd {scratch}"),
        "cdb-summary ../shared/report".to_owned(),
        "grep -C 3 needle notes".to_owned(),
    ] {
        assert!(reaches_native(&command), "{command}");
    }
    // The box refuses a hidden temporary folder, so nothing is marked sandbox-only.
    let hidden = root.join(".hidden");
    fs::create_dir_all(&hidden).unwrap();
    for command in [
        format!("cd {} && python3 s.py", hidden.display()),
        format!("ls sub; cd {}", hidden.display()),
    ] {
        assert!(!runtime_only(&command), "{command}");
    }
    // A reader's `-C` is not a directory flag.
    for command in [
        "rg -C 2 needle",
        "diff -C 1 notes other",
        "git grep -C 3 needle",
        "cat notes | grep -C 3 needle",
        "ls --directory sub",
    ] {
        let input = json!({ "command": command }).as_object().unwrap().clone();
        assert!(native_shape(&denial, &input, workspace, home), "{command}");
    }
    // A directory flag that leaves the workspace keeps the daemon's sink.
    for command in [
        format!("make -C {scratch}"),
        format!("git -C {scratch} status"),
        format!("grep -C 3 needle notes && make -C {scratch}"),
        format!("env -C {scratch} grep -C 1 needle notes"),
        "npm --prefix sub test && grep -C 3 needle notes".to_owned(),
    ] {
        let input = json!({ "command": command }).as_object().unwrap().clone();
        assert!(!native_shape(&denial, &input, workspace, home), "{command}");
    }
    // Guard's own sink prepares these, so their route does not move.
    for command in ["pytest -q", "cd sub && pytest", "pytest && git push"] {
        assert!(!runtime_only(command), "{command}");
    }
}

/// Guard's own sink takes one Python or JavaScript file from outside the
/// workspace, so a shell script or a data file needs the runtime's sink.
#[test]
fn a_script_or_data_file_outside_the_workspace_takes_the_runtime_sink() {
    let fixture = tempfile::Builder::new()
        .prefix("outside-reads_")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(fixture.path()).unwrap();
    let [workspace, scratch, home] = ["workspace", "scratch", "home"].map(|name| {
        fs::create_dir(root.join(name)).unwrap();
        root.join(name)
    });
    for (name, text) in [
        ("listing.sh", "#!/bin/sh\nls\n"),
        ("count.py", "import sys\nprint(open(sys.argv[1]).read())\n"),
        ("rows.json", "[]\n"),
        ("more.json", "[]\n"),
    ] {
        fs::write(scratch.join(name), text).unwrap();
    }
    let denial = json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": WORKSPACE_PROFILE,
    });
    let runtime_only = |command: &str| {
        let input = json!({ "command": command }).as_object().unwrap().clone();
        super::only_the_runtime_sink_launches(
            &denial,
            &input,
            workspace.to_str().unwrap(),
            home.to_str().unwrap(),
        )
    };
    let folder = scratch.display();
    for command in [
        format!("bash {folder}/listing.sh"),
        format!("sh -eu {folder}/listing.sh 2>&1 | tail -20"),
        format!("python3 {folder}/count.py {folder}/rows.json {folder}/more.json"),
        format!("python3 {folder}/count.py < {folder}/rows.json 2>&1 | tail -5"),
        // No file is granted, only the folder, which that sink refuses too.
        format!("cd {folder} && pytest -q"),
    ] {
        assert!(runtime_only(&command), "{command}");
    }
    assert!(!runtime_only("pytest -q"));
}

/// Guard's own sink never writes a script and then judges its run again, so
/// the chain must reach the runtime's.
#[test]
fn a_script_written_and_then_run_takes_the_runtime_sink() {
    let fixture = tempfile::Builder::new()
        .prefix("written-script_")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(fixture.path()).unwrap();
    let [workspace, scratch, home] = ["workspace", "scratch", "home"].map(|name| {
        fs::create_dir(root.join(name)).unwrap();
        root.join(name)
    });
    fs::create_dir(workspace.join("docs")).unwrap();
    let denial = json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": WORKSPACE_PROFILE,
        "reason": guard_command::pretool::CONTAINED_WRITTEN_SCRIPT_REASON,
    });
    let script = scratch.join("rows.py");
    let script = script.display();
    let chain = format!("cat > {script} <<'PY'\nprint(1)\nPY\npython3 {script} | tail -5");
    for command in [chain.clone(), format!("cd docs && {chain}")] {
        let input = json!({ "command": command }).as_object().unwrap().clone();
        assert!(
            super::only_the_runtime_sink_launches(
                &denial,
                &input,
                workspace.to_str().unwrap(),
                home.to_str().unwrap(),
            ),
            "{command}"
        );
    }
}
