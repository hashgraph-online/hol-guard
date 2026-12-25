use super::meets_a_closed_hook;
use crate::contained_entry::{write, Gate};
use crate::pretool::workspace_contained_tests::{controls, host, CONTAINED};
use crate::pretool::PathContext;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

/// A repository whose `pre-commit` and `post-checkout` are one script, with a
/// nested repository that shares nothing.
fn workspace(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("guard-shc-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join(".git/hooks")).unwrap();
    fs::create_dir_all(root.join("vendor/lib/.git/hooks")).unwrap();
    fs::create_dir_all(root.join("notes")).unwrap();
    for git in [".git", "vendor/lib/.git"] {
        fs::write(
            root.join(git).join("config"),
            "[alias]\n\tci = commit\n\tcc = ci -v\n\tst = status\n",
        )
        .unwrap();
    }
    let hooks = root.join(".git/hooks");
    fs::write(hooks.join("run-hook"), "#!/bin/sh\n").unwrap();
    symlink("run-hook", hooks.join("pre-commit")).unwrap();
    symlink("run-hook", hooks.join("post-checkout")).unwrap();
    root.canonicalize().unwrap()
}

fn meets(command: &str, cwd: &Path, root: &Path) -> bool {
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .unwrap();
    meets_a_closed_hook(&model, cwd, root)
}

#[test]
fn a_commit_that_runs_the_shared_script_is_seen() {
    let root = workspace("seen");
    for command in [
        "git commit -m x",
        "git ci -m x",
        "git rebase -i HEAD~1",
        "git -c core.editor=true commit --allow-empty -m x",
        "git -C . commit -m x",
        "git --namespace n commit -m x",
        "git --attr-source HEAD commit -m x",
        "git cc -m x",
        "git -c alias.x=commit x -m y",
        "git --config-env=alias.x=TEXT x -m y",
        "git --config-env alias.x=TEXT x -m y",
        "cd notes && git commit -m x",
        "echo ready; git commit -m x",
        "env git commit -m x",
        "GIT commit -m x",
        "/usr/libexec/git-core/git-commit -m x",
        "env /usr/libexec/git-core/git-commit -m x",
        "/usr/libexec/git-core/git-rebase -i HEAD~1",
    ] {
        assert!(meets(command, &root, &root), "{command}");
    }
    let nested = root.join("vendor/lib");
    assert!(meets("cd ../.. && git commit -m x", &nested, &root));
    assert!(meets("git -C ../.. commit -m x", &nested, &root));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn work_that_runs_no_shared_hook_is_left_alone() {
    let root = workspace("quiet");
    for command in [
        "pytest -q",
        "git status",
        "git st",
        "git --namespace n status",
        "git --attr-source commit status",
        "git -c color.ui=never status",
        "git add notes",
        "git log --oneline",
        "git push",
        "github commit -m x",
        "/usr/libexec/git-core/git-status",
        "git -C vendor/lib commit -m x",
        "cd vendor/lib && git commit -m x",
        "grep -r commit notes",
    ] {
        assert!(!meets(command, &root, &root), "{command}");
    }
    let _ = fs::remove_dir_all(root);
}

/// With entry on, the commit keeps its review on macOS and is boxed on Linux;
/// other work in the same repository is boxed on both.
#[test]
fn admission_reviews_only_the_commit_the_box_cannot_run() {
    if !host() {
        return;
    }
    let ws = crate::pretool::workspace_contained_tests::workspace("shc-admit", true);
    let hooks = ws.join(".git/hooks");
    fs::create_dir_all(&hooks).unwrap();
    fs::write(hooks.join("run-hook"), "#!/bin/sh\nexit 0\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(hooks.join("run-hook"), fs::Permissions::from_mode(0o755)).unwrap();
    }
    symlink("run-hook", hooks.join("pre-commit")).unwrap();
    symlink("run-hook", hooks.join("post-checkout")).unwrap();
    let home = ws
        .parent()
        .unwrap()
        .join(format!("shc-home-{}", std::process::id()));
    fs::create_dir_all(&home).unwrap();
    let gate = Gate::new(["omp".to_owned()].into_iter().collect()).unwrap();
    write(&home, &gate).unwrap();
    let controls = controls();
    let decide = |command: &str| {
        let context = PathContext {
            guard_home: home.to_str(),
            ..PathContext::for_session(Some("/Users/nobody"), ws.to_str(), None)
        };
        crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
            "omp",
            "PreToolUse",
            &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
            Some(&controls),
            None,
            context,
            None,
        )
    };
    let commit = decide("git commit --allow-empty -m x");
    if cfg!(target_os = "macos") {
        assert_eq!(commit.minimum_action, "review", "{}", commit.reason_code);
    } else {
        assert_eq!(commit.reason_code, CONTAINED);
    }
    assert_eq!(decide("pytest -q").minimum_action, "sandbox-required");
    let _ = fs::remove_dir_all(home);
}

/// A long command over a repository with many branches once read its whole
/// configuration again for every word, which outlasted the hook.
#[test]
fn a_repository_is_read_once_however_many_words_follow() {
    use crate::pretool::post_merge_hook::memo;
    let root = workspace("read-once");
    let words = "word ".repeat(200);
    let before = memo::reads();
    assert!(!meets(&format!("bash -c 'git {words}'"), &root, &root));
    // Its aliases, and its hooks folder where a word asks for it.
    assert!(memo::reads() - before <= 2);
    // The next pass sees what changed on disk.
    assert!(!meets("git brandnew -m x", &root, &root));
    fs::write(root.join(".git/config"), "[alias]\n\tbrandnew = commit\n").unwrap();
    assert!(meets("git brandnew -m x", &root, &root));
}
