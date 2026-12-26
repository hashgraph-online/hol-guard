#![cfg(windows)]
//! `ls C:/Users/me/AppData/Local/Temp/hg-stage-1/app/.tmp 2>/dev/null | head -5`
//! on Windows.
//!
//! A Windows profile keeps its temporary directory inside the home, so a
//! scratch folder there is the owner's private temporary tree, not part of
//! the home tree the hidden-name screens guard. Probing it for a missing
//! hidden folder (`.tmp`, `.cache`) prints nothing but `No such file`, the
//! same as the probe below `/tmp` on Unix, and is allowed.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

fn fixture() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/windows-profile-temp-probes")
        .join(format!(
            "root-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    let stage = root.join("home/AppData/Local/Temp/hg-stage-1");
    // Only the stage folder and its sources exist: the probes name a
    // `signup-funnel` folder that was never made, so a whole missing chain
    // (`signup-funnel/.tmp`) hangs below the stage folder.
    std::fs::create_dir_all(&stage).unwrap();
    // The access list Python's `mkdir(mode=0o700)` writes on Windows: a
    // protected list granting `OWNER RIGHTS`, LocalSystem and Administrators.
    // A real profile is as closed, while a build folder on a shared drive
    // lets every account write.
    for folder in [root.join("home"), stage.clone()] {
        let status = std::process::Command::new("icacls")
            .arg(&folder)
            .args([
                "/inheritance:r",
                "/grant:r",
                "*S-1-3-4:(OI)(CI)F",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
            ])
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    }
    std::fs::write(stage.join("funnel.ts"), "export {};\n").unwrap();
    std::fs::create_dir_all(root.join("workspace")).unwrap();
    std::fs::create_dir_all(root.join("home/.ssh")).unwrap();
    let canonical = std::fs::canonicalize(root).unwrap();
    let text = canonical.to_string_lossy();
    PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text))
}

fn action(root: &Path, command: &str) -> String {
    let home = root.join("home");
    let workspace = root.join("workspace");
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap_or_default(),
        environment_digest: "0".repeat(64),
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    evaluate_pre_tool_envelope_with_execution_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        PathContext {
            home_dir: home.to_str(),
            cwd: workspace.to_str(),
            ..PathContext::default()
        },
        Some(&environment),
    )
    .minimum_action
}

fn stage(root: &Path) -> String {
    root.join("home/AppData/Local/Temp/hg-stage-1")
        .to_string_lossy()
        .replace('\\', "/")
}

#[test]
fn probes_of_a_profile_temporary_scratch_folder_are_allowed() {
    let root = fixture();
    let stage = stage(&root);
    let mut wrong = Vec::new();
    for command in [
        format!("ls {stage}/signup-funnel/node_modules 2>/dev/null | wc -l"),
        format!("ls {stage}/signup-funnel/.tmp 2>/dev/null | head -5"),
        format!("ls {stage}/.tmp 2>/dev/null | head -5"),
        format!("ls {stage}/*.ts"),
        format!("ls {stage}/signup-funnel/.tmp"),
    ] {
        let decided = action(&root, &command);
        if decided != "allow" {
            wrong.push(format!("{decided}: {command}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_probe_for_a_home_store_keeps_its_review() {
    let root = fixture();
    let home = root.join("home").to_string_lossy().replace('\\', "/");
    for command in [
        format!("ls {home}/.aws 2>/dev/null | head -5"),
        format!("ls {home}/.ssh/id_ed25519 2>/dev/null"),
    ] {
        assert_ne!(action(&root, &command), "allow", "{command}");
    }
}
