//! The undo journal leaves a repository's objects out of its snapshot, so a
//! box must not be able to lose one: it may add objects, but never remove,
//! rewrite, rename or change the mode of an existing one or of a directory
//! that holds them. This holds for the workspace's own `.git` and for a
//! linked worktree's shared one.

#[cfg(target_os = "macos")]
use std::fs;
use std::path::{Path, PathBuf};

use super::*;

#[cfg(target_os = "macos")]
const LOOSE: &str = "objects/ab/cdef0123456789";
#[cfg(target_os = "macos")]
const PACK: &str = "objects/pack/pack-0123abcd.pack";
#[cfg(target_os = "macos")]
const INDEX: &str = "objects/pack/pack-0123abcd.idx";

#[cfg(target_os = "macos")]
fn repository(git: &Path) {
    for directory in ["objects/ab", "objects/pack", "objects/info", "refs/heads"] {
        fs::create_dir_all(git.join(directory)).unwrap();
    }
    for file in [LOOSE, PACK, INDEX] {
        fs::write(git.join(file), "object").unwrap();
    }
    fs::write(git.join("refs/heads/main"), "main\n").unwrap();
}

#[cfg(target_os = "macos")]
fn scratch(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("guard-wp-seal-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    for directory in ["workspace", "private/home"] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    root.canonicalize().unwrap()
}

fn input(root: &Path, linked_git: Option<super::super::workspace_linked::LinkedGit>) -> Input {
    let workspace = root.join("workspace");
    Input {
        profile_version: WORKSPACE_CONTAINED_PROFILE.into(),
        workspace: workspace.clone(),
        cwd: workspace,
        private_root: root.join("private"),
        command: vec!["/bin/sh".into(), "-c".into(), "true".into()],
        linked_git,
        ..Input::default()
    }
}

#[cfg(target_os = "macos")]
/// Every write the seal must refuse to `git`, and the additions a commit or a
/// fetch makes, which it must still allow.
fn assert_sealed(root: &Path, input: &Input, git: &Path) {
    let profile =
        workspace_profile::compose(input, &existing(MAC_ROOTS), &existing(MAC_FILES)).unwrap();
    let g = git.to_str().unwrap();
    // A profile Seatbelt cannot read refuses everything, which would pass
    // every denial below.
    assert!(workspace_profile_tests::contained(
        &input.workspace,
        &profile,
        "true"
    ));
    for script in [
        format!("rm -f '{g}/{LOOSE}'"),
        format!("printf x > '{g}/{LOOSE}'"),
        format!("chmod 644 '{g}/{LOOSE}'"),
        format!("mv '{g}/{LOOSE}' '{g}/objects/ab/moved'"),
        format!("printf x > '{g}/objects/ab/new' && mv '{g}/objects/ab/new' '{g}/{LOOSE}'"),
        format!("mv '{g}/objects/ab' '{g}/objects/moved'"),
        format!("rm -rf '{g}/objects'"),
        format!("mv '{g}/objects' '{g}/moved'"),
        format!("rm -f '{g}/{PACK}'"),
        format!("rm -f '{g}/{INDEX}'"),
        format!("printf x > '{g}/{PACK}'"),
        format!("rm -f '{g}/OBJECTS/AB/CDEF0123456789'"),
    ] {
        assert!(
            !workspace_profile_tests::contained(&input.workspace, &profile, &script),
            "{script}"
        );
    }
    for script in [
        format!("mkdir '{g}/objects/cd' && printf x > '{g}/objects/cd/tmp_obj' && mv '{g}/objects/cd/tmp_obj' '{g}/objects/cd/0123'"),
        format!("printf x > '{g}/objects/pack/tmp_pack' && mv '{g}/objects/pack/tmp_pack' '{g}/objects/pack/pack-4567.pack'"),
        format!("printf x > '{g}/objects/pack/pack-4567.keep' && rm '{g}/objects/pack/pack-4567.keep'"),
        format!("printf next > '{g}/refs/heads/main'"),
    ] {
        assert!(
            workspace_profile_tests::contained(&input.workspace, &profile, &script),
            "{script}"
        );
    }
    for file in [LOOSE, PACK, INDEX] {
        assert_eq!(fs::read_to_string(git.join(file)).unwrap(), "object");
    }
    let _ = fs::remove_dir_all(root);
}

#[cfg(target_os = "macos")]
#[test]
fn a_box_cannot_lose_an_object_of_the_workspace_repository() {
    let root = scratch("checkout");
    let git = root.join("workspace/.git");
    repository(&git);
    assert_sealed(&root, &input(&root, None), &git);
}

#[cfg(target_os = "macos")]
#[test]
fn a_box_cannot_lose_an_object_of_a_linked_worktrees_shared_repository() {
    let root = scratch("linked");
    let common = root.join("main/.git");
    repository(&common);
    fs::create_dir_all(common.join("worktrees/topic")).unwrap();
    fs::write(
        root.join("workspace/.git"),
        format!("gitdir: {}\n", common.join("worktrees/topic").display()),
    )
    .unwrap();
    let linked = super::super::workspace_linked::LinkedGit {
        admin: common.join("worktrees/topic"),
        common: common.clone(),
    };
    assert_sealed(&root, &input(&root, Some(linked)), &common);
}

#[test]
fn the_seal_comes_after_every_rule_that_allows_writing_the_repository() {
    let root = PathBuf::from("/w");
    let linked = super::super::workspace_linked::LinkedGit {
        common: root.join("main/.git"),
        admin: root.join("main/.git/worktrees/proj"),
    };
    let mut value = input(&root, Some(linked));
    value.workspace = root.join("proj");
    value.cwd = value.workspace.clone();
    value.private_root = root.join("private");
    let profile = workspace_profile::compose(&value, &[], &[]).unwrap();
    let lines: Vec<&str> = profile.lines().collect();
    let last_allow = lines
        .iter()
        .rposition(|line| line.starts_with("(allow file-write*"))
        .unwrap();
    for git in [
        "/[wW]/[pP][rR][oO][jJ]/[.][gG][iI][tT]/",
        "/[wW]/[mM][aA][iI][nN]/[.][gG][iI][tT]/",
    ] {
        let seal = lines
            .iter()
            .position(|line| {
                line.starts_with("(deny file-write-unlink file-write-data file-write-mode")
                    && line.contains(git)
            })
            .unwrap_or_else(|| panic!("{git}"));
        assert!(seal > last_allow, "{git}");
    }
}
