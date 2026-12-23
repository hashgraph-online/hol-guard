use super::super::tests::guard_home;
use super::*;
use crate::pretool::workspace_contained_tests::{controls, host, workspace};
use std::path::Path;

fn suggested(command: &str) -> Option<(String, String)> {
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .unwrap();
    safer(model.segments.first()?, "0a1b2c")
}

#[test]
fn a_plain_discard_names_the_command_that_keeps_a_copy() {
    let (instead, back) = suggested("git reset --hard").unwrap();
    assert_eq!(instead, "git stash push -m guard-kept-0a1b2c");
    assert_eq!(
        quoted(&back).collect::<Vec<_>>(),
        ["git stash list", "git stash apply --index 'stash@{N}'"]
    );
    assert!(
        back.ends_with("the line that says guard-kept-0a1b2c."),
        "{back}"
    );
    let (instead, back) = suggested("rm -rf drafts/").unwrap();
    assert_eq!(instead, "mv -- drafts drafts.removed-0a1b2c");
    assert_eq!(
        quoted(&back).collect::<Vec<_>>(),
        ["test ! -e drafts && mv -- drafts.removed-0a1b2c drafts"]
    );
}

#[cfg(unix)]
#[test]
fn the_kept_copy_comes_back_after_a_later_stash() {
    let repo = tempfile::tempdir().unwrap();
    let git = |arguments: &[&str]| {
        let output = std::process::Command::new("git")
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .args(arguments)
            .current_dir(repo.path())
            .env("HOME", repo.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "example")
            .env("GIT_AUTHOR_EMAIL", "example@example.org")
            .env("GIT_COMMITTER_NAME", "example")
            .env("GIT_COMMITTER_EMAIL", "example@example.org")
            .output()
            .unwrap();
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let write = |name: &str, text: &str| std::fs::write(repo.path().join(name), text).unwrap();
    git(&["init", "-q"]);
    write("kept.txt", "base\n");
    write("other.txt", "base\n");
    git(&["add", "."]);
    git(&["commit", "-qm", "base"]);
    write("kept.txt", "work\n");
    git(&["stash", "push", "-q", "-m", "guard-kept-0a1b2c"]);
    write("other.txt", "later\n");
    git(&["stash", "push", "-q", "-m", "later"]);
    let listed = git(&["stash", "list"]);
    let entry = listed
        .lines()
        .find(|line| line.ends_with("guard-kept-0a1b2c"))
        .and_then(|line| line.split(':').next())
        .unwrap();
    git(&["stash", "apply", "-q", "--index", entry]);
    let kept = std::fs::read_to_string(repo.path().join("kept.txt")).unwrap();
    assert_eq!(kept, "work\n");
}

#[test]
fn each_call_keeps_its_copy_under_its_own_name() {
    let one = serde_json::json!({"tool_use_id": "call-1"});
    let two = serde_json::json!({"tool_use_id": "call-2"});
    assert_eq!(tag("rm -r drafts", &one), tag("rm -r drafts", &one));
    assert_ne!(tag("rm -r drafts", &one), tag("rm -r drafts", &two));
}

#[test]
fn a_command_with_no_single_safer_spelling_names_none() {
    for command in [
        "rm -rf .",
        "rm -rf ..",
        "rm -rf /srv/example",
        "rm -rf drafts notes",
        "rm -rf .git",
        "rm -rf $TARGET",
        "rm -rf drafts/*",
        "git reset --hard HEAD~3",
        "git clean -fd",
        "git checkout -- src/app.py",
        "git restore src/app.py",
        "git push --force",
        "npm install left-pad",
    ] {
        assert_eq!(suggested(command), None, "{command}");
    }
}

/// The harnesses the sandbox is on for by default, each with the names its
/// shell tool arrives under.
const SHELL_CALLS: &[(&str, &str)] = &[
    ("claude-code", "Bash"),
    ("codex", "Bash"),
    ("codex", "exec_command"),
    ("oh-my-pi", "bash"),
    ("omp", "bash"),
];

/// A decision made for a user whose home directory is `home`, without this
/// machine's system Git settings.
fn decide_for(
    (harness, tool): (&str, &str),
    home: &Path,
    command: &str,
    cwd: &Path,
    guard_home: &Path,
) -> PreToolResultV1 {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: vec!["GIT_CONFIG_NOSYSTEM".into()],
        environment_digest: "0".repeat(64),
        home: home.to_str().map(str::to_owned),
        git_config_no_system: true,
        ..Default::default()
    };
    let controls = controls();
    let context = crate::pretool::PathContext {
        guard_home: guard_home.to_str(),
        ..crate::pretool::PathContext::for_session(home.to_str(), cwd.to_str(), Some(&environment))
    };
    crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &serde_json::json!({"tool_name": tool, "tool_input": {"command": command}}),
        Some(&controls),
        None,
        context,
        Some(&environment),
    )
}

#[test]
fn a_kept_discard_names_only_commands_that_run_without_review() {
    let ws = workspace("entry-redirect", true);
    // `git stash list` runs quietly only once Git can answer for the
    // repository, and the shared fixture's `.git` holds a config and no HEAD.
    let init = std::process::Command::new("git")
        .args(["init", "--quiet"])
        .current_dir(&ws)
        .status()
        .unwrap();
    assert!(init.success());
    // Git answers for a repository only to a user whose home exists.
    let plain = tempfile::tempdir().unwrap();
    let paged = tempfile::tempdir().unwrap();
    std::fs::write(
        paged.path().join(".gitconfig"),
        "[core]\n\tpager = example-pager\n",
    )
    .unwrap();
    let off = guard_home("redirect-off", &[]);
    let on = guard_home("redirect-on", &["claude-code", "codex", "oh-my-pi", "omp"]);
    std::fs::create_dir_all(ws.join("drafts")).unwrap();
    std::fs::write(ws.join("drafts/note.md"), "draft\n").unwrap();
    for (call, command) in SHELL_CALLS
        .iter()
        .flat_map(|&call| ["git reset --hard", "rm -rf drafts"].map(|command| (call, command)))
    {
        let before = decide_for(call, plain.path(), command, &ws, &off);
        let after = decide_for(call, plain.path(), command, &ws, &on);
        assert_eq!(after.reason_code, before.reason_code, "{call:?} {command}");
        assert_eq!(after.minimum_action, before.minimum_action, "{command}");
        assert!(!before.reason.contains("To go on"), "{command}");
        if !(cfg!(unix) && host()) {
            continue;
        }
        // The command and its undo, taken from the message itself. A stash
        // entry is older than the newest once the user stashes something else.
        let named: Vec<&str> = after.reason.split('`').skip(1).step_by(2).collect();
        assert!(named.len() >= 2, "{call:?} {command}: {}", after.reason);
        for suggestion in named {
            let suggestion = &suggestion.replace("{N}", "{1}");
            let decided = decide_for(call, plain.path(), suggestion, &ws, &on);
            assert!(
                matches!(
                    decided.minimum_action.as_str(),
                    "allow" | "warn" | "sandbox-required"
                ),
                "{call:?} {suggestion}: {} {}",
                decided.minimum_action,
                decided.reason_code
            );
        }
    }
    if !(cfg!(unix) && host()) {
        return;
    }
    // A configured pager makes Guard hold the listing, so the message must
    // not send the agent to it.
    for &call in SHELL_CALLS {
        let listed = decide_for(call, paged.path(), "git stash list", &ws, &on);
        assert_eq!(listed.minimum_action, "review", "{}", listed.reason_code);
        let held = decide_for(call, paged.path(), "git reset --hard", &ws, &on);
        assert!(!held.reason.contains("To go on"), "{}", held.reason);
    }
}
