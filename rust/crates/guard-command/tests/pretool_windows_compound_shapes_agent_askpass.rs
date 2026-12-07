#![cfg(windows)]

//! `git add -A 2>/dev/null; git log -1 --oneline` from an Oh My Pi shell.
//!
//! Oh My Pi exports `SSH_ASKPASS` into every shell it starts, but not into
//! its hook. The hook proved the staging step and contained the list; the
//! contained run then asked again from the agent's shell, where the local
//! write proof refused to answer under `SSH_ASKPASS`, and the run stopped
//! with the Git execution-context review. Git runs that program only to ask
//! for a password, which a local write that pushes and signs nothing never
//! does, so both receipts now agree. A chain that signs or pushes, a write
//! that may start a downloading filter (Git LFS on checkout), or a variable
//! that moves the repository Git reads, keeps its review.

use guard_command::native_command_controls::CompiledNativeCommandControls;
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;

const HARNESSES: [&str; 3] = ["omp", "claude-code", "codex"];
const AGENT_SHELL: [&str; 5] = [
    "GIT_EDITOR",
    "GIT_PAGER",
    "GIT_SEQUENCE_EDITOR",
    "GIT_TERMINAL_PROMPT",
    "SSH_ASKPASS",
];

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

/// A canonical directory in the `C:\...` spelling a hook declares.
fn spelled(path: &Path) -> String {
    let canonical = std::fs::canonicalize(path).unwrap();
    canonical
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_owned()
}

fn git(home: &Path, cwd: &Path, arguments: &[&str]) {
    let status = Command::new("git")
        .args(arguments)
        .current_dir(cwd)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .status()
        .unwrap();
    assert!(status.success(), "git {arguments:?}");
}

fn fixture() -> Fixture {
    let nonce = crate::unique_nanos::unique_nanos();
    let root =
        std::env::temp_dir().join(format!("guard-win-askpass-{}-{nonce}", std::process::id()));
    let home = root.join("home");
    let project = home.join("project");
    std::fs::create_dir_all(project.join("src")).unwrap();
    git(&home, &project, &["init", "--quiet"]);
    std::fs::write(project.join("src/app.py"), "VALUE = 1\n").unwrap();
    git(&home, &project, &["add", "-A"]);
    git(
        &home,
        &project,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture",
            "commit",
            "--quiet",
            "-m",
            "start",
        ],
    );
    std::fs::write(project.join("src/app.py"), "VALUE = 2\n").unwrap();
    Fixture {
        home: spelled(&home),
        project: spelled(&project),
        root,
    }
}

/// The packaged program with the Git permissions these chains use enabled.
fn git_allowed() -> CompiledNativeCommandControls {
    let program = guard_command::native_command_program::packaged_command_program().unwrap();
    let controls: Vec<_> = [
        "add",
        "status",
        "diff",
        "index-inspection",
        "log",
        "stash",
        "switch",
        "branch",
    ]
    .iter()
    .map(|name| {
        json!({"target_kind":"permission",
                "target_id":format!("command.git.permission.{name}"), "state":"enabled"})
    })
    .collect();
    let mut binding: guard_contracts::NativeCommandControlBindingV1 =
        serde_json::from_value(json!({
            "schema":"guard.native-command-control-binding.v1",
            "program_digest":program.program_digest, "catalog_digest":program.catalog_digest,
            "trust_digest":program.trust_digest, "health":"protected", "revision":1,
            "managed_revision":0, "effective_digest":"", "layers":[{
                "schema_version":"1.0.0", "kind":"local-admin",
                "catalog_digest":program.catalog_digest, "global_lockdown":false,
                "controls":controls
            }]
        }))
        .unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    CompiledNativeCommandControls::new(&binding).unwrap()
}

fn verdict(f: &Fixture, harness: &str, command: &str, names: &[&str]) -> (String, String) {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: ["HOME", "PATH", "USERPROFILE", "GIT_CONFIG_NOSYSTEM"]
            .iter()
            .chain(names)
            .map(|name| (*name).to_owned())
            .collect(),
        environment_digest: "0".repeat(64),
        home: Some(f.home.clone()),
        git_config_no_system: true,
        ..Default::default()
    };
    let controls = git_allowed();
    let result = evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls),
        None,
        PathContext {
            home_dir: Some(&f.home),
            cwd: Some(&f.project),
            ..PathContext::default()
        },
        Some(&environment),
    );
    (result.minimum_action, result.reason_code)
}

fn settled(verdict: &(String, String)) -> bool {
    matches!(verdict.0.as_str(), "allow" | "warn" | "sandbox-required")
}

#[test]
fn local_git_writes_judge_the_same_from_an_agent_shell_that_exports_askpass() {
    let f = fixture();
    for harness in HARNESSES {
        for command in ["git add -A", "git add -A 2>/dev/null; git log -1 --oneline"] {
            let hook = verdict(&f, harness, command, &[]);
            assert!(settled(&hook), "{harness}: {command}: {hook:?}");
            assert_eq!(
                verdict(&f, harness, command, &AGENT_SHELL),
                hook,
                "{harness}: {command}"
            );
        }
    }
}

#[test]
fn askpass_still_keeps_signing_pushing_and_moved_repositories_in_review() {
    let f = fixture();
    for harness in HARNESSES {
        for (command, names) in [
            ("git add -A && git commit -S -m wip", &AGENT_SHELL[..]),
            ("git add -A && git push origin HEAD", &AGENT_SHELL[..]),
            ("git add -A", &["SSH_ASKPASS", "GIT_DIR"][..]),
        ] {
            let judged = verdict(&f, harness, command, names);
            assert!(
                !matches!(judged.0.as_str(), "allow" | "warn"),
                "{harness}: {command}: {judged:?}"
            );
        }
    }
}

/// The filter `git lfs install` writes into the user's global configuration.
const LFS: &str = "[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n\trequired = true\n";

#[test]
fn askpass_keeps_review_for_a_write_that_may_download_through_git_lfs() {
    let f = fixture();
    std::fs::write(Path::new(&f.home).join(".gitconfig"), LFS).unwrap();
    let mut flipped = 0;
    for harness in HARNESSES {
        // Staging only cleans files into the object store: no download.
        let staged = verdict(&f, harness, "git add -A", &[]);
        assert!(settled(&staged), "{harness}: {staged:?}");
        assert_eq!(verdict(&f, harness, "git add -A", &AGENT_SHELL), staged);
        // A stash or a branch switch writes files from history, which the
        // LFS smudge filter may fetch, asking through `SSH_ASKPASS`.
        for command in ["git stash", "git switch -c lane"] {
            if !settled(&verdict(&f, harness, command, &[])) {
                continue;
            }
            flipped += 1;
            let judged = verdict(&f, harness, command, &AGENT_SHELL);
            assert!(
                !matches!(judged.0.as_str(), "allow" | "warn"),
                "{harness}: {command}: {judged:?}"
            );
        }
    }
    // The check above is not vacuous: some write settles without the
    // agent shell's variables and keeps its review with them.
    assert!(flipped > 0);
}
