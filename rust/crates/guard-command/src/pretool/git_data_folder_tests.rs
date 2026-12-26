use super::{changes_git_data, inside, review_result};
use crate::pretool::PathContext;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

fn tree() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    for store in [
        "app/.git",
        "app/.git/modules/part",
        "app/.git/worktrees/side",
        "store",
        "named.git",
    ] {
        for folder in ["hooks", "objects", "refs/heads"] {
            fs::create_dir_all(root.join(store).join(folder)).unwrap();
        }
        fs::write(root.join(store).join("HEAD"), "ref: refs/heads/main\n").unwrap();
    }
    for folder in [
        "app/src",
        "store/main/src",
        "store/hooks/fake",
        "plain/hooks",
    ] {
        fs::create_dir_all(root.join(folder)).unwrap();
    }
    for pointer in ["store/main/.git", "store/hooks/fake/.git"] {
        fs::write(root.join(pointer), "gitdir: ../worktrees/main\n").unwrap();
    }
    fs::write(root.join("plain/HEAD"), "title\n").unwrap();
    symlink("app/.git", root.join("alias")).unwrap();
    (directory, root)
}

fn asks(root: &Path, folder: &str, command: &str) -> bool {
    let cwd = root.join(folder);
    changes_git_data(
        Some(command),
        PathContext {
            cwd: cwd.to_str(),
            ..PathContext::default()
        },
    )
}

#[test]
fn git_data_is_found_by_name_link_and_layout() {
    let (_directory, root) = tree();
    for folder in [
        "app/.git",
        "app/.git/hooks",
        "app/.git/refs/heads",
        "app/.git/modules/part",
        "app/.git/worktrees/side",
        "alias",
        "alias/hooks",
        "store",
        "store/hooks",
        "store/hooks/fake",
        "named.git/hooks",
    ] {
        assert!(inside(&root.join(folder)), "{folder}");
    }
    for folder in [
        "app",
        "app/src",
        "store/main",
        "store/main/src",
        "plain",
        "plain/hooks",
    ] {
        assert!(!inside(&root.join(folder)), "{folder}");
    }
}

#[test]
fn only_plain_reads_keep_their_answer_in_git_data() {
    let (_directory, root) = tree();
    for command in [
        "sed -i s/a/b/ config",
        "rm -f HEAD",
        "cp pre-commit post-commit",
        "touch post-commit",
        "chmod +x pre-commit",
        "mkdir -p extra",
        "tar cf out.tar .",
        "bash run.sh",
        "make",
        "./run.sh",
        "echo x > pre-commit",
        "cat HEAD > post-commit",
        "git log > post-commit",
        "git log 2> post-commit",
        "git status > config",
        "git log > /dev/null 2> post-commit",
        "git log --output=post-commit",
        "git config user.name a",
        "cat $(./run.sh)",
        "PATH=. cat HEAD",
        "rg --pre ./run.sh x",
        "ls && touch post-commit",
        "cd ../.. && make",
        "cat HEAD | bash",
    ] {
        for folder in ["app/.git/hooks", "alias/hooks", "store/hooks", "store"] {
            assert!(asks(&root, folder, command), "{folder}: {command}");
        }
        for folder in ["app/src", "store/main", "plain/hooks"] {
            assert!(!asks(&root, folder, command), "{folder}: {command}");
        }
    }
    for command in [
        "ls",
        "ls -la | head -5",
        "cat HEAD",
        "grep -r x .",
        "git log --oneline",
        "git log --oneline 2>/dev/null",
        "git log --oneline > /dev/null",
        "sed -n 1,5p config",
        "find . -name '*.sample'",
    ] {
        assert!(!asks(&root, "app/.git/hooks", command), "{command}");
    }
}

#[test]
fn a_step_into_git_data_counts_as_running_there() {
    let (_directory, root) = tree();
    for command in [
        "cd store/hooks && rm -f pre-commit",
        "cd store && cd hooks && bash run.sh",
        "cd alias/hooks && make",
    ] {
        assert!(asks(&root, "", command), "{command}");
    }
    for command in [
        "cd store/hooks && ls",
        "cd store/main && make",
        "cd plain/hooks && bash run.sh",
    ] {
        assert!(!asks(&root, "", command), "{command}");
    }
}

#[test]
fn only_a_boxed_answer_changes() {
    let (_directory, root) = tree();
    let cwd = root.join("app/.git/hooks");
    let context = PathContext {
        cwd: cwd.to_str(),
        ..PathContext::default()
    };
    let mut result = crate::pretool::generic::evaluate_pre_tool_envelope(
        "claude-code",
        "PreToolUse",
        &serde_json::json!({"tool_name": "Bash", "tool_input": {"command": "ls"}}),
    );
    let before = result.minimum_action.clone();
    review_result(&mut result, Some("rm -f pre-commit"), context);
    assert_eq!(result.minimum_action, before);
    crate::pretool::workspace_contained::mark_contained(&mut result);
    review_result(&mut result, Some("ls"), context);
    assert_eq!(result.minimum_action, "sandbox-required");
    review_result(&mut result, Some("rm -f pre-commit"), context);
    assert_eq!(result.minimum_action, "review");
    assert_eq!(result.policy_action, "review");
    assert_eq!(result.decision, "deny");
}
