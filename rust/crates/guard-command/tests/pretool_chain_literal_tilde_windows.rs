#![cfg(windows)]

//! `f=~/notes/plan.md; sed -n 1,5p $f` on Windows. The shell expands the
//! tilde in an assignment from HOME, and Windows declares that home as a
//! drive path, `D:\home\dev`. The value is the same file whichever
//! separator spells it, so the reads are judged on the drive path in its
//! forward-slash spelling, as a `$HOME` read already is.

use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

const HARNESSES: &[&str] = &["omp", "zcode", "codex", "claude-code"];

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
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-chain-literal-tilde-windows")
        .join(format!(
            "{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
    let home = root.join("home");
    let project = home.join("project");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    write(project.join("src/a.ts"), "export const a = 1;\n");
    write(home.join("notes/plan.md"), "# Plan\n\n## Steps\n");
    write(
        home.join(".codex/plans/plan-todo.md"),
        "# Todo\n- [ ] retry window\n",
    );
    write(home.join(".ssh/id_ed25519"), "fixture\n");
    Fixture {
        home: spelled(&home),
        project: spelled(&project),
        root,
    }
}

fn environment(f: &Fixture) -> guard_contracts::GuardExecutionEnvironmentV1 {
    guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: Vec::new(),
        environment_digest: "0".repeat(64),
        home: Some(f.home.clone()),
        ..Default::default()
    }
}

fn action(f: &Fixture, harness: &str, command: &str) -> String {
    evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        PathContext {
            literal_words: &[],
            guard_home: None,
            home_dir: Some(&f.home),
            cwd: Some(&f.project),
            cdpath_unset: true,
            rustup_override_absent: false,
            go_toolchain_inert: false,
            cargo_config_inert: false,
            cargo_compiler_inert: false,
            npm_config_inert: false,
            pip_config_inert: false,
            python_environment_inert: false,
            perl_environment_inert: false,
            shell_home_matches: true,
            ripgrep_config_absent: false,
            gem_config_absent: false,
            http_config_absent: false,
            openssl_config_absent: false,
            ffreport_absent: false,
            psql_environment: Default::default(),
            creates_nothing: false,
        },
        Some(&environment(f)),
    )
    .minimum_action
}

#[test]
fn a_variable_holding_a_home_path_reads_as_its_file_on_windows() {
    let f = fixture();
    for command in [
        "f=~/notes/plan.md; sed -n 1,5p $f; sed -n 6,9p $f | cut -c1-600",
        "f=~/notes/plan.md && wc -l \"$f\"",
        "f=~/.codex/plans/plan-todo.md; sed -n 1,5p $f; sed -n 1,3p $f | cut -c1-600",
        "f=~/notes/plan.md; grep -n Steps ${f}",
    ] {
        for harness in HARNESSES {
            assert_eq!(
                action(&f, harness, command),
                "allow",
                "{harness}: {command}"
            );
        }
    }
}

#[test]
fn a_tilde_variable_the_shell_may_not_hold_keeps_its_review_on_windows() {
    let f = fixture();
    for command in [
        "f=~/.ssh/id_ed25519; sed -n 1,5p $f",
        "HOME=/c/Windows; f=~/win.ini; sed -n 1,5p $f",
        "f=\"~/notes/plan.md\"; sed -n 1,5p $f",
        "f=~Administrator/notes.md; sed -n 1,5p $f",
        "f=~; sed -n 1,5p ${f}/notes/plan.md",
    ] {
        for harness in HARNESSES {
            assert_ne!(
                action(&f, harness, command),
                "allow",
                "{harness}: {command}"
            );
        }
    }
}
