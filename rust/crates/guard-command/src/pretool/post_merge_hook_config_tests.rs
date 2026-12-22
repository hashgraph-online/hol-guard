//! Which configuration files count, checked against the Git on this machine:
//! the hooks Guard names must be the ones Git runs.

use super::*;
use std::process::Command;

fn git(root: &Path, args: &[&str]) -> bool {
    let mut command = Command::new("git");
    for name in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_CONFIG",
    ] {
        command.env_remove(name);
    }
    command
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["-c", "user.name=fixture", "-c", "commit.gpgsign=false"])
        .args(["-c", "user.email=fixture@example.invalid"])
        .arg("-C")
        .arg(root)
        .args(args)
        .status()
        .unwrap()
        .success()
}

/// A hook that leaves `mark` in the work tree when Git runs it.
fn marking_hook(path: &Path, mark: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, format!("#!/bin/sh\ntouch {mark}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// A repository with one commit, a hook in its own folder and another in
/// `other/`, then `setting` added to its shared configuration.
fn fixture(name: &str, setting: &str, worktree: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("guard-counted-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let root = root.canonicalize().unwrap();
    assert!(git(&root, &["init", "-q"]));
    assert!(git(
        &root,
        &["commit", "-q", "--allow-empty", "-m", "first"]
    ));
    marking_hook(&root.join(".git/hooks/post-checkout"), "ran-own");
    marking_hook(&root.join("other/post-checkout"), "ran-other");
    let mut config = fs::read_to_string(root.join(".git/config")).unwrap();
    config.push_str(setting);
    fs::write(root.join(".git/config"), config).unwrap();
    fs::write(root.join(".git/config.worktree"), worktree).unwrap();
    root
}

fn refused_or_hidden(root: &Path, hook: &Path) -> bool {
    if cfg!(target_os = "macos") {
        return refused_checkout(root).contains(&hook.to_path_buf());
    }
    match box_hooks(root, root) {
        BoxHooks::AsConfigured(hidden) => hidden.contains(&hook.to_path_buf()),
        BoxHooks::Replaced { folder, .. } => folder.as_deref() == hook.parent(),
    }
}

const BROKEN: &str = "[broken\n";
const NULL: &str = "[core]\n\thooksPath = /dev/null\n";
const OTHER: &str = "[core]\n\thooksPath = other\n";

#[test]
fn config_worktree_counts_only_as_git_counts_it() {
    let settings = [
        ("absent", ""),
        ("false", "[extensions]\n\tworktreeConfig = false\n"),
        ("off", "[extensions]\n\tworktreeConfig = off # note\n"),
        ("empty", "[extensions]\n\tworktreeConfig =\n"),
        (
            "last-off",
            "[extensions]\n\tworktreeConfig\n\tworktreeConfig = 0\n",
        ),
        ("true", "[extensions]\n\tworktreeConfig = true\n"),
        ("bare", "[Extensions]\n\tworktreeconfig\n"),
        ("yes", "[extensions]\n\tworktreeConfig = \"YES\"\n"),
        (
            "last-on",
            "[extensions]\n\tworktreeConfig = no\n\tworktreeConfig = 1\n",
        ),
    ];
    for (name, setting) in settings {
        for (kind, worktree) in [("broken", BROKEN), ("null", NULL), ("other", OTHER)] {
            let row = format!("{name}-{kind}");
            let root = fixture(&row, setting, worktree);
            let succeeded = git(&root, &["switch", "-q", "-c", "next"]);
            let own = root.join("ran-own").exists();
            let other = root.join("ran-other").exists();
            let named = |hook: &str| refused_or_hidden(&root, &root.join(hook));
            if own {
                assert!(named(".git/hooks/post-checkout"), "{row}");
            }
            if other {
                assert!(named("other/post-checkout"), "{row}");
            }
            let found = hooks_folder(&root);
            match (succeeded, own, other) {
                (false, ..) => assert!(found.is_none(), "{row}"),
                (true, false, false) => {
                    assert!(matches!(found, Some(HooksFolder::Off)), "{row}")
                }
                _ => assert!(matches!(found, Some(HooksFolder::At { .. })), "{row}"),
            }
            fs::remove_dir_all(root).unwrap();
        }
    }
}

#[test]
fn an_unclear_setting_leaves_the_hooks_unknown() {
    for (name, setting) in [
        ("number", "[extensions]\n\tworktreeConfig = 2\n"),
        ("word", "[extensions]\n\tworktreeConfig = maybe\n"),
        ("inline", "[extensions] worktreeConfig = true\n"),
        ("continued", "[extensions]\n\tworktreeConfig = tr\\\nue\n"),
    ] {
        for (kind, worktree) in [("broken", BROKEN), ("null", NULL), ("other", OTHER)] {
            let row = format!("unclear-{name}-{kind}");
            let root = fixture(&row, setting, worktree);
            assert!(hooks_folder(&root).is_none(), "{row}");
            assert!(
                matches!(
                    box_hooks(&root, &root),
                    BoxHooks::Replaced { folder: None, .. }
                ),
                "{row}"
            );
            assert!(!box_serves_hooks(&root), "{row}");
            fs::remove_dir_all(root).unwrap();
        }
    }
}

/// A linked worktree reads its own `config.worktree`, never the main one's.
#[test]
fn a_linked_worktree_ignores_the_main_work_trees_file() {
    let root = fixture("linked-main", "[extensions]\n\tworktreeConfig = true\n", "");
    let linked = root.with_extension("linked");
    let _ = fs::remove_dir_all(&linked);
    let path = linked.to_str().unwrap().to_owned();
    assert!(git(&root, &["worktree", "add", "-q", &path]));
    let linked = linked.canonicalize().unwrap();
    let _ = fs::remove_file(linked.join("ran-own"));
    fs::write(root.join(".git/config.worktree"), NULL).unwrap();
    assert!(git(&linked, &["switch", "-q", "-c", "next"]));
    assert!(linked.join("ran-own").exists());
    assert!(matches!(
        hooks_folder(&linked),
        Some(HooksFolder::At { .. })
    ));
    fs::remove_dir_all(linked).unwrap();
    fs::remove_dir_all(root).unwrap();
}

fn reviews(command: &str, root: &Path) -> bool {
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .unwrap();
    keeps_review(&model, root)
}

/// A tracked hooks folder, where every merge keeps its review however it is
/// spelled, and other work does not.
#[test]
fn a_merge_is_seen_behind_options_and_aliases() {
    let root = std::env::temp_dir().join(format!("guard-pmh-alias-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join(".git/hooks")).unwrap();
    fs::write(
        root.join(".git/config"),
        "[core]\n\thooksPath = .githooks\n[alias]\n\tmg = merge\n\tup = mg --ff-only\n\tst = status\n\tmb = merge-base\n",
    )
    .unwrap();
    for command in [
        "git merge topic",
        "git mg topic",
        "git up topic",
        "git --namespace n merge topic",
        "git --attr-source HEAD merge topic",
        "git --config-env alias.x=TEXT x topic",
        "git --config-env=alias.x=TEXT x topic",
        "git -c alias.x=up x topic",
        "GIT_CONFIG_COUNT=1 git x topic",
    ] {
        assert!(reviews(command, &root), "{command}");
    }
    for command in [
        "git status",
        "git st",
        "git mb main topic",
        "git --namespace n status",
        "git --attr-source merge status",
        "git -c color.ui=never status",
        "GIT_CONFIG_NOSYSTEM=1 git status",
        "GIT_EDITOR=true git status",
    ] {
        assert!(!reviews(command, &root), "{command}");
    }
    let _ = fs::remove_dir_all(root);
}
