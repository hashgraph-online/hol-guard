use super::*;
use std::os::unix::fs::symlink;
use std::process::Command;

fn git(root: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=f@example.invalid",
        ])
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "{args:?}");
}

fn repository(name: &str) -> (PathBuf, PathBuf) {
    let base = std::env::temp_dir().join(format!("guard-wlh-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("ws")).unwrap();
    std::fs::create_dir_all(base.join("private")).unwrap();
    let base = base.canonicalize().unwrap();
    git(&base.join("ws"), &["init", "-q"]);
    (base.join("ws"), base.join("private"))
}

fn hook(path: &Path, flag: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, format!("#!/bin/sh\n: > {flag}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Run Git as the box would see it: each copied configuration in place.
fn merge_and_commit_with(workspace: &Path, argv: &[String]) {
    git(workspace, &["commit", "-q", "--allow-empty", "-m", "base"]);
    git(workspace, &["checkout", "-q", "-b", "ahead"]);
    git(workspace, &["commit", "-q", "--allow-empty", "-m", "ahead"]);
    git(workspace, &["checkout", "-q", "-"]);
    let _ = std::fs::remove_file(workspace.join("committed"));
    for mount in argv.chunks(3) {
        if mount[1] != mount[2] {
            std::fs::copy(&mount[1], &mount[2]).unwrap();
        }
    }
    git(workspace, &["merge", "-q", "--ff-only", "ahead"]);
    git(workspace, &["commit", "-q", "--allow-empty", "-m", "after"]);
}

#[test]
fn a_tracked_configured_folder_keeps_every_hook_but_post_merge() {
    let (workspace, private) = repository("configured");
    hook(&workspace.join(".githooks/post-merge"), "merged");
    hook(&workspace.join(".githooks/pre-commit"), "committed");
    git(&workspace, &["config", "core.hooksPath", ".githooks"]);
    let argv = hook_argv(&workspace, &[], &private, &[]).unwrap();
    assert!(private.join("hooks-0/pre-commit").is_file());
    assert!(!private.join("hooks-0/post-merge").exists());
    merge_and_commit_with(&workspace, &argv);
    assert!(!workspace.join("merged").exists());
    assert!(workspace.join("committed").exists());
}

#[test]
fn a_hook_linked_to_a_tracked_file_is_withheld() {
    let (workspace, private) = repository("linked");
    hook(&workspace.join("scripts/after-merge.sh"), "merged");
    symlink(
        workspace.join("scripts/after-merge.sh"),
        workspace.join(".git/hooks/post-merge"),
    )
    .unwrap();
    hook(&workspace.join(".git/hooks/pre-commit"), "committed");
    let argv = hook_argv(&workspace, &[], &private, &[]).unwrap();
    merge_and_commit_with(&workspace, &argv);
    assert!(!workspace.join("merged").exists());
    assert!(workspace.join("committed").exists());
}

#[test]
fn an_included_configuration_runs_no_hook_and_a_hidden_one_is_not_copied() {
    let (workspace, private) = repository("included");
    git(&workspace, &["config", "include.path", "../shared"]);
    let config = workspace.join(".git/config");
    let argv = hook_argv(&workspace, &[], &private, std::slice::from_ref(&config)).unwrap();
    assert!(std::fs::read_dir(private.join("hooks-0"))
        .unwrap()
        .next()
        .is_none());
    let copy = std::fs::read_to_string(private.join("hooks-0.config-0")).unwrap();
    assert!(copy.starts_with("\n[core]"), "{copy}");
    assert_eq!(argv.len(), 6);
}

#[test]
fn a_repository_with_an_ordinary_hooks_folder_is_left_alone() {
    let (workspace, private) = repository("ordinary");
    hook(&workspace.join(".git/hooks/pre-commit"), "committed");
    assert!(hook_argv(&workspace, &[], &private, &[])
        .unwrap()
        .is_empty());
    hook(&workspace.join(".git/hooks/post-merge"), "merged");
    let argv = hook_argv(&workspace, &[], &private, &[]).unwrap();
    assert_eq!(argv[1], "/dev/null");
    assert!(!private.join("hooks-0").exists());
}

#[test]
fn a_nested_repository_keeps_every_hook_but_post_merge() {
    let (workspace, private) = repository("nested");
    let nested = workspace.join("vendor/lib");
    std::fs::create_dir_all(&nested).unwrap();
    git(&nested, &["init", "-q"]);
    hook(&nested.join(".githooks/post-merge"), "merged");
    hook(&nested.join(".githooks/pre-commit"), "committed");
    git(&nested, &["config", "core.hooksPath", ".githooks"]);
    let mut found = Vec::new();
    super::super::masks::credential_masks_listing(
        &workspace,
        super::super::masks::Unreadable::Refuse,
        &mut found,
    )
    .unwrap();
    assert_eq!(found, vec![nested.clone()]);
    let argv = hook_argv(&workspace, &found, &private, &[]).unwrap();
    merge_and_commit_with(&nested, &argv);
    assert!(!nested.join("merged").exists());
    assert!(nested.join("committed").exists());
}

#[test]
fn a_submodules_own_untracked_post_merge_is_hidden() {
    let (workspace, private) = repository("submodule");
    let store = workspace.join(".git/modules/lib");
    let nested = workspace.join("lib");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::create_dir_all(store.parent().unwrap()).unwrap();
    let pointer = format!("--separate-git-dir={}", store.display());
    git(&nested, &["init", "-q", &pointer]);
    hook(&store.join("hooks/post-merge"), "merged");
    let argv = hook_argv(&workspace, std::slice::from_ref(&nested), &private, &[]).unwrap();
    let hidden = store
        .join("hooks/post-merge")
        .to_string_lossy()
        .into_owned();
    assert_eq!(argv, ["--ro-bind", "/dev/null", &hidden]);
}

/// Teams gate work on the other hooks, so only the two withheld ones stop.
#[test]
fn only_post_merge_and_post_checkout_are_withheld() {
    let gates = ["pre-commit", "prepare-commit-msg", "commit-msg", "pre-push"];
    let (workspace, private) = repository("gates");
    for name in gates.iter().chain(&["post-merge", "post-checkout"]) {
        hook(&workspace.join(".githooks").join(name), name);
    }
    git(&workspace, &["config", "core.hooksPath", ".githooks"]);
    let argv = hook_argv(&workspace, &[], &private, &[]).unwrap();
    assert!(!argv.is_empty());
    for name in gates {
        assert!(private.join("hooks-0").join(name).is_file(), "{name}");
    }
    for name in ["post-merge", "post-checkout"] {
        assert!(!private.join("hooks-0").join(name).exists(), "{name}");
    }
}

#[test]
fn an_untracked_post_checkout_is_hidden_and_the_gating_hooks_are_not() {
    let (workspace, private) = repository("checkout");
    hook(&workspace.join(".git/hooks/pre-commit"), "committed");
    hook(&workspace.join(".git/hooks/post-checkout"), "checked-out");
    let argv = hook_argv(&workspace, &[], &private, &[]).unwrap();
    let hidden = workspace
        .join(".git/hooks/post-checkout")
        .to_string_lossy()
        .into_owned();
    assert_eq!(argv, ["--ro-bind", "/dev/null", &hidden]);
}
