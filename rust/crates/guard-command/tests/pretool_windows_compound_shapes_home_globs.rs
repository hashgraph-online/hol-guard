#![cfg(windows)]

//! Globs and `for` loops over a toolchain kept in a hidden folder of a
//! Windows home, as in
//! `for d in ~/.nvm/versions/node/v22.9.1/lib/node_modules/*; do cat "$d/package.json"; done`.
//!
//! Windows declares the home as a drive path (`C:\Users\dev`). The loop
//! unroller only wrote out a home that started with `/`, and the directory
//! walk refused a drive in its root, so the same reads that pass named one by
//! one, or as `cat ~/.nvm/.../*/package.json`, stopped once a loop or a
//! drive-spelled glob reached them. Both now read the home in its
//! forward-slash drive spelling and hand every expanded word to the literal
//! read proof, so a glob over a credential store, a removal or a climb out of
//! the folder keeps its review.

use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

const HARNESSES: [&str; 3] = ["omp", "claude-code", "codex"];
const MODULES: &str = ".nvm/versions/node/v22.9.1/lib/node_modules";

struct Fixture {
    root: PathBuf,
    home: String,
    project: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// A canonical directory in the `C:\...` spelling a hook declares, without
/// the `\\?\` prefix `canonicalize` adds.
fn spelled(path: &Path) -> String {
    let canonical = std::fs::canonicalize(path).unwrap();
    canonical
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_owned()
}

fn fixture() -> Fixture {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-windows-home-globs")
        .join(format!("{}-{nonce}", std::process::id()));
    let home = root.join("home");
    let project = home.join("work/repo");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    for package in ["widget-lint", "npm"] {
        write(
            home.join(MODULES).join(package).join("package.json"),
            "{\"name\":\"x\",\"version\":\"1.0.0\"}\n",
        );
    }
    write(
        home.join(".aws/profiles/default/credentials"),
        "[default]\n",
    );
    Fixture {
        home: spelled(&home),
        project: spelled(&project),
        root,
    }
}

fn allowed(f: &Fixture, harness: &str, command: &str) -> bool {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_digest: "0".repeat(64),
        home: Some(f.home.clone()),
        ..Default::default()
    };
    evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        PathContext {
            home_dir: Some(&f.home),
            cwd: Some(&f.project),
            ..PathContext::default()
        },
        Some(&environment),
    )
    .minimum_action
        == "allow"
}

#[test]
fn loops_and_drive_globs_over_a_hidden_toolchain_read_like_their_written_out_reads() {
    let f = fixture();
    // The forward-slash drive spelling of the toolchain folder.
    let modules = format!("{}/{MODULES}", f.home.replace('\\', "/"));
    let drive = &f.home[..2];
    for harness in HARNESSES {
        for (command, expected) in [
            (format!("cat ~/{MODULES}/*/package.json"), true),
            (format!("cat {modules}/*/package.json"), true),
            (
                format!("for d in {modules}/*; do printf '%s\\n' \"$d\"; done"),
                true,
            ),
            (
                format!("for d in ~/{MODULES}/*; do echo \"$d\"; done"),
                true,
            ),
            (
                format!("for d in ~/{MODULES}/*; do cat \"$d/package.json\"; done"),
                true,
            ),
            (
                format!("for d in {modules}/*; do cat \"$d/package.json\"; done"),
                true,
            ),
            // Every expanded word is still a read of its own.
            ("cat ~/.aws/*/default/credentials".to_owned(), false),
            (
                "for f in ~/.aws/profiles/*; do cat \"$f/credentials\"; done".to_owned(),
                false,
            ),
            (
                format!("for d in ~/{MODULES}/*; do rm -rf \"$d\"; done"),
                false,
            ),
            (
                format!("for d in {modules}/../*; do cat \"$d\"; done"),
                false,
            ),
            // A wildcard straight under the drive walks the whole volume.
            (format!("cat {drive}/*/package.json"), false),
        ] {
            assert_eq!(
                allowed(&f, harness, &command),
                expected,
                "{harness}: {command}"
            );
        }
    }
}
