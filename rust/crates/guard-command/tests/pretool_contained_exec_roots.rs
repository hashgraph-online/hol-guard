#![cfg(unix)]

use crate::git_helper_fixture::git_github_controls;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const OUTSIDE_ROOTS: &str = "native_workspace_containment_executable_outside_roots";

fn fixture() -> PathBuf {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/contained-exec-root-fixtures")
        .join(format!("fixture-{}-{nonce}", std::process::id()));
    std::fs::create_dir_all(root.join("project/tools")).unwrap();
    std::fs::create_dir_all(root.join("installed")).unwrap();
    std::fs::canonicalize(root).unwrap()
}

fn tool(path: &Path, body: &str) {
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn decide(root: &Path, search_path: &str, command: &str) -> guard_contracts::PreToolResultV1 {
    let project = root.join("project");
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: search_path.to_owned(),
        environment_names: Vec::new(),
        environment_digest: "0".repeat(64),
        home: root.to_str().map(str::to_owned),
        git_pager_disabled: false,
        pager_disabled: false,
        xdg_config_home: None,
        git_config_no_system: false,
        ..Default::default()
    };
    // Containment only converts a review when the device's controls are present.
    let controls = git_github_controls("default", "default");
    guard_command::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "codex",
        "PreToolUse",
        &json!({"tool_name":"bash","tool_input":{"command":command}}),
        Some(&controls),
        None,
        guard_command::pretool::PathContext {
            home_dir: root.to_str(),
            cwd: project.to_str(),
            cdpath_unset: true,
            ..guard_command::pretool::PathContext::default()
        },
        Some(&environment),
    )
}

#[test]
fn a_cli_installed_outside_the_sandbox_roots_stays_a_setup_review() {
    let root = fixture();
    tool(&root.join("installed/lanectl"), "#!/bin/sh\necho up\n");
    let search_path = format!("{}:/usr/bin:/bin", root.join("installed").display());

    let result = decide(&root, &search_path, "lanectl status");

    assert_ne!(result.minimum_action, "sandbox-required");
    assert_eq!(result.minimum_action, "review");
    if cfg!(target_os = "macos") {
        assert_eq!(result.reason_code, OUTSIDE_ROOTS);
        assert!(!result.reason.contains("http"));
    }
}

#[test]
fn a_workspace_script_with_an_outside_interpreter_stays_a_review() {
    let root = fixture();
    let interpreter = root.join("installed/lanectl-python");
    tool(&interpreter, "");
    tool(
        &root.join("project/tools/lanectl"),
        &format!("#!{}\n", interpreter.display()),
    );

    let result = decide(&root, "/usr/bin:/bin", "./tools/lanectl status");

    assert_ne!(result.minimum_action, "sandbox-required");
}

#[test]
fn a_workspace_program_the_sandbox_can_run_is_still_contained() {
    let root = fixture();
    tool(&root.join("project/tools/lanectl"), "#!/bin/sh\necho up\n");

    let result = decide(&root, "/usr/bin:/bin", "./tools/lanectl status");

    if cfg!(target_os = "macos") {
        assert_eq!(result.minimum_action, "sandbox-required");
        assert_eq!(result.reason_code, "native_workspace_containment_required");
    }
}

#[test]
fn a_relative_program_after_a_cd_is_judged_from_that_directory() {
    let root = fixture();
    let interpreter = root.join("installed/lanectl-python");
    tool(&interpreter, "");
    tool(
        &root.join("project/tools/lanectl"),
        &format!("#!{}\n", interpreter.display()),
    );
    tool(&root.join("project/tools/ready"), "#!/bin/sh\necho up\n");

    let outside = decide(&root, "/usr/bin:/bin", "cd tools && ./lanectl status");
    let inside = decide(&root, "/usr/bin:/bin", "cd tools && ./ready status");

    assert_ne!(outside.minimum_action, "sandbox-required");
    if cfg!(target_os = "macos") {
        assert_eq!(inside.minimum_action, "sandbox-required");
    }
}

#[test]
fn a_version_manager_release_named_by_its_path_runs_in_the_sandbox() {
    // The session PATH names no release of this manager; the command starts
    // one by spelling its path, the way an agent pins a Node version.
    let root = fixture();
    let release = root.join(".nvm/versions/node/v22.1.0/bin");
    std::fs::create_dir_all(&release).unwrap();
    tool(&release.join("node"), "#!/bin/sh\necho up\n");
    tool(&root.join("installed/node"), "#!/bin/sh\necho up\n");
    std::fs::write(root.join("project/tools/check.js"), "console.log(1)\n").unwrap();

    let named = decide(
        &root,
        "/usr/bin:/bin",
        &format!("{} tools/check.js", release.join("node").display()),
    );
    let outside = decide(
        &root,
        "/usr/bin:/bin",
        &format!("{} tools/check.js", root.join("installed/node").display()),
    );

    assert_ne!(outside.minimum_action, "sandbox-required");
    if cfg!(target_os = "macos") {
        assert_eq!(named.minimum_action, "sandbox-required", "{named:?}");
        assert_eq!(outside.reason_code, OUTSIDE_ROOTS);
    }
}

#[test]
fn a_tool_codex_bundles_on_its_shell_path_runs_in_the_sandbox() {
    // Codex's standalone install and its app's background server put their
    // bundled tools in each release's `codex-path` and put that directory
    // first on their shells' PATH.
    for releases in [
        ".codex/packages/standalone/releases",
        ".codex/packages/app-server-daemon/releases",
    ] {
        let root = fixture();
        let bundled = root.join(releases).join("0.1.0-synthetic/codex-path");
        std::fs::create_dir_all(&bundled).unwrap();
        tool(&bundled.join("lanectl"), "#!/bin/sh\necho up\n");
        let search_path = format!("{}:/usr/bin:/bin", bundled.display());

        let result = decide(&root, &search_path, "lanectl status");

        assert_ne!(result.reason_code, OUTSIDE_ROOTS, "{releases}");
        if cfg!(target_os = "macos") {
            assert_eq!(result.minimum_action, "sandbox-required", "{releases}");
        }
    }
}

#[test]
fn a_look_alike_codex_path_folder_stays_outside_the_sandbox() {
    // The folder's name grants nothing: only the release roots Codex installs
    // into do.
    let root = fixture();
    let planted = root.join(".codex/tmp/releases/0.1.0-synthetic/codex-path");
    std::fs::create_dir_all(&planted).unwrap();
    tool(&planted.join("lanectl"), "#!/bin/sh\necho up\n");
    let search_path = format!("{}:/usr/bin:/bin", planted.display());

    let result = decide(&root, &search_path, "lanectl status");

    assert_ne!(result.minimum_action, "sandbox-required", "{result:?}");
}

/// Claude Code's `rm` stand-in, first on its shells' PATH: a script that runs
/// the next `rm` on PATH.
fn claude_rm_guard(root: &Path, name: &str, program: &str) -> PathBuf {
    let guard = root.join(".claude/rm-guard").join(name);
    std::fs::create_dir_all(&guard).unwrap();
    tool(&guard.join(program), "#!/bin/sh\nexec rm \"$@\"\n");
    guard
}

#[test]
fn a_removal_behind_claude_codes_rm_stand_in_runs_in_the_sandbox() {
    let root = fixture();
    std::fs::create_dir_all(root.join("project/.gocache/build")).unwrap();
    std::fs::write(root.join("project/.gocache/build/entry"), "cached").unwrap();
    let guard = claude_rm_guard(&root, "0123456789abcdef0123456789abcdef", "rm");
    let search_path = format!("{}:/usr/bin:/bin", guard.display());

    for command in ["rm -rf .gocache", "find . -name '*.pyc' -exec rm -f {} +"] {
        let result = decide(&root, &search_path, command);

        assert_ne!(result.reason_code, OUTSIDE_ROOTS, "{command}");
        if cfg!(target_os = "macos") {
            assert_eq!(result.minimum_action, "sandbox-required", "{command}");
        }
    }

    // A search that removes a folder nothing rebuilds by itself still asks.
    let command = "find . -type d -name .gocache -exec rm -rf {} +";
    let result = decide(&root, &search_path, command);
    assert_eq!(result.minimum_action, "review", "{command}");
}

#[test]
fn only_claude_codes_rm_stand_in_is_looked_past() {
    let root = fixture();
    std::fs::create_dir_all(root.join("project/.gocache")).unwrap();
    // Another program in a folder of the same shape, and an `rm` in a folder
    // that is not hex-named, are what the session would run.
    let other = claude_rm_guard(&root, "fedcba9876543210fedcba9876543210", "lanectl");
    let named = claude_rm_guard(&root, "not-a-digest", "rm");

    for (search_path, command) in [
        (
            format!("{}:/usr/bin:/bin", other.display()),
            "lanectl status",
        ),
        (
            format!("{}:/usr/bin:/bin", named.display()),
            "rm -rf .gocache",
        ),
    ] {
        let result = decide(&root, &search_path, command);

        assert_ne!(result.minimum_action, "sandbox-required", "{command}");
        if cfg!(target_os = "macos") {
            assert_eq!(result.reason_code, OUTSIDE_ROOTS, "{command}");
        }
    }
}

#[test]
fn a_shim_retry_keeps_a_program_in_the_rm_stand_in_folder() {
    // Past Guard's package shim, the session's next `lanectl` is the one in
    // the stand-in's folder, which the sandbox cannot run. Only a lookup of
    // `rm` steps past that folder, so the bundled `lanectl` behind it never
    // answers for this run.
    let root = fixture();
    let shims = root.join(".hol-guard/package-shims/bin");
    std::fs::create_dir_all(&shims).unwrap();
    tool(&shims.join("lanectl"), "#!/bin/sh\nexit 0\n");
    let guard = claude_rm_guard(&root, "0123456789abcdef0123456789abcdef", "lanectl");
    let bundled = root.join(".codex/packages/standalone/releases/0.1.0-synthetic/codex-path");
    std::fs::create_dir_all(&bundled).unwrap();
    tool(&bundled.join("lanectl"), "#!/bin/sh\necho up\n");
    let search_path = format!(
        "{}:{}:{}:/usr/bin:/bin",
        shims.display(),
        guard.display(),
        bundled.display()
    );

    let result = decide(&root, &search_path, "lanectl status");

    assert_ne!(result.minimum_action, "sandbox-required", "{result:?}");
}
