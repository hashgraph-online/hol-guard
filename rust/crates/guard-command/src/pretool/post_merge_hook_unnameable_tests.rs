use super::meets_an_unnameable_hook;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

/// A repository, with a nested one below it, in its own scratch folder.
fn workspace(name: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("guard-unh-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let root = base.join("ws");
    for git in [".git", "sub/.git"] {
        fs::create_dir_all(root.join(git).join("hooks")).unwrap();
        fs::write(
            root.join(git).join("config"),
            "[alias]\n\tco = checkout\n\tnew = co -b\n\tst = status\n",
        )
        .unwrap();
    }
    root.canonicalize().unwrap()
}

fn script(path: &Path) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, "#!/bin/sh\n").unwrap();
}

fn meets(command: &str, root: &Path) -> bool {
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .unwrap();
    meets_an_unnameable_hook(&model, root, root)
}

fn clean(root: &Path) {
    let _ = fs::remove_dir_all(root.parent().unwrap());
}

const CHECKOUTS: [&str; 9] = [
    "git checkout topic",
    "git switch topic",
    "git co topic",
    "git new topic",
    "git -C . checkout topic",
    "git --namespace n checkout topic",
    "git -c alias.x=checkout x topic",
    "env git checkout topic",
    "git worktree add ../tree",
];
/// Work that starts no withheld hook, in the same repository.
const QUIET: [&str; 10] = [
    "pytest -q",
    "npm run build",
    "cargo test",
    "git status",
    "git st",
    "git log --oneline",
    "git add notes",
    "git stash",
    "git stash list",
    "git worktree list",
];

fn assert_reviewed(root: &Path, shape: &str) {
    for command in CHECKOUTS {
        assert!(meets(command, root), "{shape}: {command}");
    }
    for command in QUIET {
        assert!(!meets(command, root), "{shape}: {command}");
    }
}

#[test]
fn a_hook_shared_with_a_gating_one_keeps_the_review_of_a_checkout() {
    let root = workspace("shared");
    let hooks = root.join(".git/hooks");
    script(&hooks.join("run-hook"));
    symlink("run-hook", hooks.join("pre-commit")).unwrap();
    symlink("run-hook", hooks.join("post-checkout")).unwrap();
    assert_reviewed(&root, "shared");
    clean(&root);
}

#[test]
fn a_hook_linked_outside_the_repository_keeps_the_review_of_a_checkout() {
    let root = workspace("outside");
    let tool = root.with_file_name("tools").join("hook-tool");
    script(&tool);
    symlink(&tool, root.join(".git/hooks/post-checkout")).unwrap();
    assert_reviewed(&root, "outside");
    clean(&root);
}

#[test]
fn a_linked_git_folder_keeps_the_review_of_a_checkout() {
    let root = workspace("linked");
    let git = root.with_file_name("git-data");
    fs::rename(root.join(".git"), &git).unwrap();
    symlink(&git, root.join(".git")).unwrap();
    script(&git.join("hooks/post-checkout"));
    assert_reviewed(&root, "linked");
    clean(&root);
}

#[test]
fn a_nested_repositorys_linked_hook_keeps_the_review_there_only() {
    let root = workspace("nested");
    let hooks = root.join("sub/.git/hooks");
    script(&hooks.join("run-hook"));
    symlink("run-hook", hooks.join("post-checkout")).unwrap();
    for command in [
        "git -C sub checkout topic",
        "cd sub && git checkout topic",
        "cd sub && git co topic",
        "sh -c 'cd sub && git checkout topic'",
    ] {
        assert!(meets(command, &root), "{command}");
    }
    for command in [
        "git checkout topic",
        "git -C sub status",
        "cd sub && git log",
        "cd sub && pytest -q",
    ] {
        assert!(!meets(command, &root), "{command}");
    }
    clean(&root);
}

/// The ordinary shapes, where the box refuses the hook by its name.
#[test]
fn a_hook_the_box_can_name_changes_nothing() {
    let root = workspace("named");
    for command in CHECKOUTS {
        assert!(!meets(command, &root), "no hook: {command}");
    }
    script(&root.join(".git/hooks/post-checkout"));
    script(&root.join(".git/hooks/pre-commit"));
    script(&root.join("sub/.git/hooks/post-checkout"));
    for command in CHECKOUTS.iter().chain(&["git -C sub checkout topic"]) {
        assert!(!meets(command, &root), "own file: {command}");
    }
    let named = root.join(".git/hooks/post-checkout");
    fs::remove_file(&named).unwrap();
    script(&root.join("tools/after-checkout"));
    symlink("../../tools/after-checkout", &named).unwrap();
    assert!(!meets("git checkout topic", &root), "linked in the tree");
    clean(&root);
}

#[test]
fn a_merge_follows_its_own_hook() {
    let root = workspace("merge");
    let hooks = root.join(".git/hooks");
    script(&hooks.join("run-hook"));
    symlink("run-hook", hooks.join("pre-commit")).unwrap();
    symlink("run-hook", hooks.join("post-merge")).unwrap();
    assert!(meets("git merge topic", &root));
    assert!(meets("git pull", &root));
    assert!(!meets("git checkout topic", &root));
    assert!(!meets("git merge-base main topic", &root));
    clean(&root);
}

#[test]
fn a_checkout_in_a_folder_the_text_hides_keeps_its_review() {
    let root = workspace("hidden");
    assert!(meets("git -C \"$TREE\" checkout topic", &root));
    assert!(meets("git --git-dir other/.git checkout topic", &root));
    assert!(!meets("git -C \"$TREE\" status", &root));
    clean(&root);
}
