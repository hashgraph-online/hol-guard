//! Fixture and verdict helpers shared by the Windows workspace chain tests.

#![allow(dead_code)]

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::json;
use std::path::{Path, PathBuf};

pub const WORKSPACE: &str = "native_workspace_containment_required";

/// The controls an installed hook evaluates with; without them no command is
/// converted to a sandbox run.
pub fn default_controls() -> guard_command::native_command_controls::CompiledNativeCommandControls {
    let program = guard_command::native_command_program::packaged_command_program().unwrap();
    let mut binding: guard_contracts::NativeCommandControlBindingV1 =
        serde_json::from_value(json!({
            "schema":"guard.native-command-control-binding.v1",
            "program_digest":program.program_digest,
            "catalog_digest":program.catalog_digest,
            "trust_digest":program.trust_digest,
            "health":"protected",
            "revision":1,
            "managed_revision":0,
            "effective_digest":"",
            "layers":[{
                "schema_version":"1.0.0",
                "kind":"local-admin",
                "catalog_digest":program.catalog_digest,
                "global_lockdown":false,
                "controls":[]
            }]
        }))
        .unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    guard_command::native_command_controls::CompiledNativeCommandControls::new(&binding).unwrap()
}

pub fn touch(path: &Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, "x").unwrap();
}

/// A home below the target directory holding the workspace and a sibling
/// repository, each with a flat install.
/// The fixture owns its directory, so each test gets its own and the files go
/// when the test ends.
pub fn project() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/windows-workspace-chains");
    std::fs::create_dir_all(&base).unwrap();
    project_in(&base)
}

/// The same fixture below `base`. A Cargo test needs one outside this
/// checkout: a crate inside it belongs to the workspace above.
pub fn project_in(base: &Path) -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
    let fixture = tempfile::Builder::new()
        .prefix("project-")
        .tempdir_in(base)
        .unwrap();
    let root = fixture.path().to_path_buf();
    let work = root.join("work");
    let other = root.join("other-project");
    for project in [&work, &other] {
        touch(&project.join("package.json"));
        // A real repository, so a Git read in it has a configuration to read.
        assert!(std::process::Command::new("git")
            .args(["init", "--quiet"])
            .arg(project)
            .status()
            .unwrap()
            .success());
        touch(&project.join("node_modules/jest/bin/jest.js"));
    }
    touch(&work.join("dashboard/package.json"));
    touch(&work.join("dashboard/node_modules/.bin/vite"));
    touch(&work.join("dashboard/node_modules/vite/bin/vite.js"));
    touch(&other.join("jest.config.js"));
    let home = std::fs::canonicalize(&root).unwrap();
    let home = PathBuf::from(home.to_str().unwrap().trim_start_matches(r"\\?\"));
    (
        fixture,
        home.clone(),
        home.join("work"),
        home.join("other-project"),
    )
}

pub fn weighed(home: &Path, cwd: &Path, harness: &str, command: &str) -> (String, String) {
    let result = evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        Some(&default_controls()),
        None,
        home.to_str(),
        cwd.to_str(),
    );
    (result.minimum_action, result.reason_code)
}

pub fn contained(weighed: &(String, String)) -> bool {
    weighed.0 == "sandbox-required" && weighed.1 == WORKSPACE
}
