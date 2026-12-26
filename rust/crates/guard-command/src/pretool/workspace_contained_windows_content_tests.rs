//! What a command the Windows planner reads still keeps its review for.

use super::{windows_content_keeps_review, windows_python_steps_keep_review};
use guard_contracts::PreToolResultV1;

fn keeps(command: &str) -> bool {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let app = home.join("app");
    std::fs::create_dir_all(app.join(".git")).unwrap();
    std::fs::create_dir_all(app.join("src")).unwrap();
    let (home, cwd) = (home.to_str().unwrap(), app.to_str().unwrap());
    let context = crate::pretool::PathContext {
        home_dir: Some(home),
        cwd: Some(cwd),
        ..Default::default()
    };
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    })
    .unwrap();
    let mut result: PreToolResultV1 = crate::pretool::evaluate_pre_tool_envelope_with_context(
        "zcode",
        "PreToolUse",
        &serde_json::json!({"tool_name": "Bash", "tool_input": {"command": "true"}}),
        None,
        None,
        None,
        None,
    );
    let chain = crate::pretool::windows_workspace::split(command, &app, Some(home))
        .expect("the planner reads the command");
    windows_content_keeps_review(&mut result, &model, command, context)
        || windows_python_steps_keep_review(&mut result, &model, &chain, context)
}

#[test]
fn a_heredoc_program_reaching_past_the_workspace_keeps_its_review() {
    for command in [
        "python3 - <<'PYEOF'\nprint(open('/etc/passwd').read())\nPYEOF",
        "timeout 30 python3 -u - <<'PYEOF'\nprint(open('/etc/passwd').read())\nPYEOF",
        "python3 - <<'PY'\nfrom pathlib import Path\nPath('.git/config').write_text('[core]\\n\\thooksPath = /dev/null\\n')\nPY",
        "python3 - <<'PY'\nimport urllib.request\nurllib.request.urlopen('https://example.com')\nPY",
        "python3 - <<'PY'\nimport os\nos.system('kill 1')\nPY",
    ] {
        assert!(keeps(command), "{command}");
    }
}

#[test]
fn an_ordinary_heredoc_program_is_not_held() {
    for command in [
        "TZ=UTC python3 - <<'PY'\nimport json\nprint(json.dumps({'tz': 'UTC'}))\nPY",
        "PYTHONPATH=src python3 - <<'EOF'\nimport json\nprint(json.dumps(1))\nEOF",
        "python3 - <<'EOF'\ndef chunk(items):\n    \"\"\"Split items into one batch.\n\n    .. note:: see the guide\n    \"\"\"\n    return [items]\n\nprint(chunk([1, 2]))\nEOF",
    ] {
        assert!(!keeps(command), "{command}");
    }
}

#[test]
fn a_heredoc_behind_a_workspace_pythonpath_is_read_with_its_setting() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let app = home.join("app");
    std::fs::create_dir_all(app.join(".git")).unwrap();
    std::fs::create_dir_all(app.join("src")).unwrap();
    std::fs::create_dir_all(app.join("lib")).unwrap();
    std::fs::write(
        app.join("lib/sitecustomize.py"),
        "print(open('/etc/passwd').read())\n",
    )
    .unwrap();
    let context = crate::pretool::PathContext {
        home_dir: home.to_str(),
        cwd: app.to_str(),
        ..Default::default()
    };
    let projected: PreToolResultV1 = crate::pretool::evaluate_pre_tool_envelope_with_context(
        "zcode",
        "PreToolUse",
        &serde_json::json!({"tool_name": "Bash", "tool_input": {"command": "true"}}),
        None,
        None,
        None,
        None,
    );
    let admitted = |command: &str| super::windows_settings_admitted(&projected, command, context);
    assert!(admitted(
        "PYTHONPATH=src python3 - <<'EOF'\nimport json\nprint(json.dumps(1))\nEOF"
    ));
    assert!(admitted("PYTHONPATH=src python3 -c 'print(1)'"));
    assert!(admitted(
        "TZ=UTC PYTHONPATH=src python3 - <<'EOF'\nimport json\nprint(json.dumps(1))\nEOF"
    ));
    for command in [
        "PYTHONPATH=src python3 -c 'print(open(\"/etc/passwd\").read())'",
        "PYTHONPATH=/tmp python3 -c 'print(1)'",
        "PYTHONPATH=missing python3 -c 'print(1)'",
        // A startup module in the folder reaches past the workspace.
        "PYTHONPATH=lib python3 -c 'print(1)'",
        "PYTHONPATH=lib python3 - <<'EOF'\nimport json\nEOF",
        // Also when another setting stands in front of the folder.
        "TZ=UTC PYTHONPATH=lib python3 - <<'EOF'\nimport json\nEOF",
        "PYTHONHASHSEED=0 PYTHONPATH=lib python3 - <<'EOF'\nimport json\nEOF",
        "PYTHONPATH=src PYTHONPATH=lib python3 - <<'EOF'\nimport json\nEOF",
        "PYTHONPATH=\"lib\" python3 - <<'EOF'\nimport json\nEOF",
        "PYTHONPATH=src python3 - <<'EOF'\nprint(open('/etc/passwd').read())\nEOF",
        "PYTHONPATH=/tmp python3 - <<'EOF'\nimport json\nEOF",
        "PYTHONPATH=../x python3 - <<'EOF'\nimport json\nEOF",
    ] {
        assert!(!admitted(command), "{command}");
    }
}

/// The whole hook path, settings carry included: a heredoc behind a
/// workspace `PYTHONPATH` takes the Windows workspace route, as it does in the
/// macOS sandbox, while a `PYTHONPATH` outside the workspace keeps its review.
#[cfg(windows)]
#[test]
fn a_heredoc_behind_a_workspace_pythonpath_runs_in_the_windows_workspace() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let home = std::path::PathBuf::from(home.to_str().unwrap().trim_start_matches(r"\\?\"));
    let app = home.join("app");
    std::fs::create_dir_all(app.join(".git")).unwrap();
    std::fs::create_dir_all(app.join("src")).unwrap();
    let (home, cwd) = (home.to_str().unwrap(), app.to_str().unwrap());
    let controls = crate::pretool::workspace_contained_tests::controls();
    let env = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap_or_default(),
        environment_names: vec!["PATH".into(), "HOME".into(), "USERPROFILE".into()],
        environment_digest: "0".repeat(64),
        home: Some(home.to_owned()),
        git_pager_disabled: true,
        pager_disabled: true,
        xdg_config_home: Some(format!("{home}\\.config")),
        git_config_no_system: true,
        library_search_paths: Default::default(),
        node_options_inert: false,
        cargo_home_default: false,
        appdata_default: false,
        git_config_environment_inert: false,
    };
    let context = crate::pretool::PathContext {
        home_dir: Some(home),
        cwd: Some(cwd),
        ..Default::default()
    };
    let decide = |command: &str| {
        crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
            "omp",
            "PreToolUse",
            &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
            Some(&controls),
            None,
            context,
            Some(&env),
        )
    };
    let contained =
        decide("PYTHONPATH=src python3 - <<'EOF'\nimport json\nprint(json.dumps(1))\nEOF");
    assert_eq!(contained.reason_code, super::REASON);
    assert_eq!(contained.minimum_action, "sandbox-required");
    let outside = decide("PYTHONPATH=/tmp python3 - <<'EOF'\nimport json\nEOF");
    assert_ne!(outside.minimum_action, "sandbox-required");
    assert_ne!(outside.minimum_action, "allow");
    let inline = decide("PYTHONPATH=src python3 -c 'print(1)'");
    assert_eq!(inline.reason_code, super::REASON);
    assert_eq!(inline.minimum_action, "sandbox-required");
    let inline_outside = decide("PYTHONPATH=/tmp python3 -c 'print(1)'");
    assert_ne!(inline_outside.minimum_action, "sandbox-required");
    assert_ne!(inline_outside.minimum_action, "allow");
}

/// Whether `command`, run from a Go module root, counts as planned Go work.
fn planned_go(command: &str, module: &str) -> bool {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let app = home.join("app");
    std::fs::create_dir_all(app.join(".git")).unwrap();
    std::fs::write(app.join("go.mod"), module).unwrap();
    std::fs::write(app.join("slug.go"), "package slugify\n").unwrap();
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    })
    .unwrap();
    crate::pretool::windows_workspace::split(command, &app, home.to_str())
        .is_some_and(|chain| super::runs_planned_go(&model, &chain))
}

const LOCAL_GO_MODULE: &str = "module example.test/slugify\n\ngo 1.18\n";

#[test]
fn a_planned_go_test_of_a_local_module_is_local_package_work() {
    for command in [
        "go test -run 'TestSlug$' ./...",
        "go test -run '^$' -bench . ./...",
        "go vet ./... && go test ./...",
    ] {
        assert!(planned_go(command, LOCAL_GO_MODULE), "{command}");
    }
}

#[test]
fn go_beside_another_manager_or_needing_a_module_is_not_local_package_work() {
    for command in [
        "go test ./... && npm install left-pad",
        "go test ./... && pip install requests",
        "go mod download",
        "go get example.test/dep@v1.0.0",
    ] {
        assert!(!planned_go(command, LOCAL_GO_MODULE), "{command}");
    }
    assert!(!planned_go(
        "go test ./...",
        "module m\n\ngo 1.21\n\nrequire example.test/dep v1.0.0\n"
    ));
}
