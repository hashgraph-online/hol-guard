#![cfg(windows)]
//! A `cd` into a tool's own folder in the user home on Windows, then a listing
//! or a printed file. The folders from the home down must be ones only the
//! signed-in user, the system or an administrator may change, which Windows
//! says in owners and access lists instead of modes.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const SKILL: &str = ".agents/skills/release-notes";
/// The well-known name of everyone who can sign in.
const EVERYONE: &str = "*S-1-1-0";

struct Home {
    root: PathBuf,
    path: PathBuf,
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn home(name: &str) -> Home {
    let parent = std::env::temp_dir();
    let root = parent.join(format!(
        "guard-cd-tool-{name}-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    // Everything made inside takes over this folder's access list.
    assert!(guard_runtime_windows_process::create_owner_only_directory(&root).unwrap());
    let canonical = std::fs::canonicalize(&root).unwrap();
    let spelling = canonical.to_str().unwrap();
    let path = PathBuf::from(spelling.strip_prefix(r"\\?\").unwrap_or(spelling)).join("home");
    for folder in [SKILL, ".config/tool", ".codex", ".ssh", "work/project"] {
        std::fs::create_dir_all(path.join(folder)).unwrap();
    }
    for file in ["SKILL.md", "notes.md", "run.sh", ".env"] {
        std::fs::write(path.join(SKILL).join(file), "# Rules\n").unwrap();
    }
    std::fs::write(path.join(".config/tool/notes.md"), "# Tool\n").unwrap();
    std::fs::write(path.join(".codex/auth.json"), "{}\n").unwrap();
    std::fs::write(path.join(".ssh/id_ed25519"), "fixture\n").unwrap();
    Home { root, path }
}

fn action(home: &Home, harness: &str, command: &str) -> String {
    let home = &home.path;
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: vec!["HOME".into(), "PATH".into()],
        environment_digest: "0".repeat(64),
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    let cwd = home.join("work").join("project");
    evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        PathContext {
            home_dir: home.to_str(),
            cwd: cwd.to_str(),
            ..PathContext::default()
        },
        Some(&environment),
    )
    .minimum_action
}

/// `warn` still lets the command run, so a negative case must not accept it.
fn asks(home: &Home, harness: &str, command: &str) -> bool {
    !matches!(action(home, harness, command).as_str(), "allow" | "warn")
}

fn succeeds(command: &mut Command) {
    let status = command.stdout(Stdio::null()).status().unwrap();
    assert!(status.success(), "{command:?}");
}

const READS: [&str; 6] = [
    "cd ~/.agents/skills/release-notes && ls",
    "cd ~/.agents/skills/release-notes && cat SKILL.md",
    "cd ~/.agents/skills/release-notes && ls -la && sed -n 1,40p SKILL.md",
    "cd ~/.agents/skills/release-notes && wc -l SKILL.md notes.md",
    "cd ~/.agents/skills/release-notes && cat SKILL.md | grep -n Rules | head -3",
    "cd ~/.config/tool && head -20 notes.md",
];

#[test]
fn a_read_after_entering_a_tool_folder_is_allowed_on_windows() {
    let home = home("allowed");
    for harness in ["claude-code", "codex", "omp"] {
        for command in READS {
            assert_eq!(
                action(&home, harness, command),
                "allow",
                "{harness}: {command}"
            );
        }
    }
}

#[test]
fn a_folder_another_account_may_change_keeps_its_review() {
    for open in ["", ".agents", ".agents/skills", SKILL] {
        let home = home("open");
        let folder = home.path.join(open);
        // This entry alone, so the folders below it stay closed.
        succeeds(
            Command::new("icacls")
                .arg(&folder)
                .args(["/grant", &format!("{EVERYONE}:M")]),
        );
        for command in &READS[..5] {
            assert!(asks(&home, "claude-code", command), "{open:?}: {command}");
        }
    }
}

#[test]
fn a_junction_into_or_on_the_way_to_a_tool_folder_keeps_its_review() {
    let home = home("junction");
    let outside = home.root.join("outside");
    std::fs::create_dir_all(outside.join("release-notes")).unwrap();
    std::fs::write(outside.join("release-notes/SKILL.md"), "# Elsewhere\n").unwrap();
    for (link, command) in [
        (
            ".config/linked",
            "cd ~/.config/linked/release-notes && cat SKILL.md",
        ),
        (".config/direct", "cd ~/.config/direct && ls"),
    ] {
        succeeds(
            Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(home.path.join(link.replace('/', "\\")))
                .arg(&outside),
        );
        assert!(asks(&home, "claude-code", command), "{command}");
    }
}

#[test]
fn a_credential_store_a_write_or_a_step_out_keeps_its_review_on_windows() {
    let home = home("refused");
    for harness in ["claude-code", "codex", "omp"] {
        for command in [
            "cd ~/.ssh && ls",
            "cd ~/.ssh && cat id_ed25519",
            "cd ~/.codex && cat auth.json",
            "cd ~/.agents/skills/release-notes && cat .env",
            "cd ~/.agents/skills/release-notes && cat ../../../.ssh/id_ed25519",
            "cd ~/.agents/skills/release-notes && bash run.sh",
            "cd ~/.agents/skills/release-notes && git status",
            "cd ~/.agents/skills/release-notes && ls && rm notes.md",
            "cd ~/.agents/skills/release-notes && cat SKILL.md > notes.md",
        ] {
            assert!(asks(&home, harness, command), "{harness}: {command}");
        }
    }
}

#[test]
fn a_named_search_or_a_tool_log_is_read_and_a_store_is_not_on_windows() {
    let home = home("named-search");
    let cache = home.path.join(".cache/release-check");
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("run.log"), "check finished\n").unwrap();
    std::fs::write(cache.join("session.json"), "{}\n").unwrap();
    let direct = home.path.to_str().unwrap().replace('\\', "/");
    for harness in ["claude-code", "codex", "omp"] {
        // A temporary folder may hold a space; quoting `~` would keep it as text.
        for (start, quote) in [("~", ""), (direct.as_str(), "'")] {
            for command in [
                format!("cd {quote}{start}/{SKILL}{quote} && grep -n Rules SKILL.md"),
                format!(
                    "cd {quote}{start}/{SKILL}{quote} && grep -nE 'Rules|Steps' SKILL.md | head -5"
                ),
                format!("tail -20 {quote}{start}/.cache/release-check/run.log{quote}"),
                format!("cd {quote}{start}/.cache/release-check{quote} && tail -20 run.log"),
            ] {
                assert_eq!(
                    action(&home, harness, &command),
                    "allow",
                    "{harness}: {command}"
                );
            }
            for command in [
                format!("cd {quote}{start}/{SKILL}{quote} && grep -n x .env"),
                format!("cd {quote}{start}/{SKILL}{quote} && grep -n x ../../../.ssh/id_ed25519"),
                format!("cd {quote}{start}/{SKILL}{quote} && grep -n x SKILL.md:hidden"),
                format!(
                    "cd {quote}{start}/{SKILL}{quote} && grep -n x C:/Windows/win.ini SKILL.md"
                ),
                format!("cd {quote}{start}/{SKILL}{quote} && grep -rn x ."),
                format!("cd {quote}{start}/.codex{quote} && grep -n x auth.json"),
                format!("cat {quote}{start}/.cache/release-check/session.json{quote}"),
                format!("cat {quote}{start}/.cache/release-check/run.log:hidden{quote}"),
            ] {
                assert!(asks(&home, harness, &command), "{harness}: {command}");
            }
        }
    }
}
