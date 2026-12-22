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
/// Changes a mode through the program's own system call. The box refuses to
/// run `chmod`, so a refusal of that command proves nothing about the seal.
#[cfg(target_os = "macos")]
const CHMOD: &str = "/usr/bin/perl -e 'chmod(0600, $ARGV[0]) or exit 1'";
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
        format!("{CHMOD} '{g}/{LOOSE}'"),
        format!("mv '{g}/{LOOSE}' '{g}/objects/ab/moved'"),
        format!("printf x > '{g}/objects/ab/new' && mv '{g}/objects/ab/new' '{g}/{LOOSE}'"),
        format!("mv '{g}/objects/ab' '{g}/objects/moved'"),
        format!("rm -rf '{g}/objects'"),
        format!("mv '{g}/objects' '{g}/moved'"),
        format!("rm -f '{g}/{PACK}'"),
        format!("rm -f '{g}/{INDEX}'"),
        format!("printf x > '{g}/{PACK}'"),
    ] {
        assert!(
            !workspace_profile_tests::contained(&input.workspace, &profile, &script),
            "{script}"
        );
    }
    // The seal matches path names without regard to case, which a
    // case-insensitive volume needs to name the same file in capitals. A
    // case-sensitive volume names no file there, so the check is skipped.
    if git.join("OBJECTS/AB/CDEF0123456789").exists() {
        let script = format!("rm -f '{g}/OBJECTS/AB/CDEF0123456789'");
        assert!(
            !workspace_profile_tests::contained(&input.workspace, &profile, &script),
            "{script}"
        );
    }
    for script in [
        // A helper that changes a mode on a file the seal does not cover,
        // so the refusals above come from the seal and not from a missing
        // `chmod`.
        format!("{CHMOD} '{g}/refs/heads/main'"),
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
        "/[wW]/[pP][rR][oO][jJ]/[.][gG][iI][tT]",
        "/[wW]/[mM][aA][iI][nN]/[.][gG][iI][tT]",
    ] {
        // Two file rules and four directory rules: every one of them
        // must come after the last write allow.
        let seals: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line.starts_with("(deny file-write-unlink") && line.contains(git))
            .map(|(index, _)| index)
            .collect();
        assert!(seals.len() >= 6, "{git}: {seals:?}");
        for index in seals {
            assert!(index > last_allow, "{git}: {}", lines[index]);
        }
    }
}

/// A merge made by a script names no `git merge` for Guard to read, so the box
/// itself has to refuse the hook.
#[cfg(target_os = "macos")]
#[test]
fn a_script_that_merges_cannot_start_the_post_merge_hook() {
    let root = scratch("post-merge");
    let workspace = root.join("workspace");
    let setup = "git init -q -b main . && git config user.name f && \
        git config user.email f@example.invalid && git config core.hooksPath .githooks && \
        mkdir .githooks && printf '#!/bin/sh\\ntouch hook-ran\\n' > .githooks/post-merge && \
        chmod 755 .githooks/post-merge && printf 'git merge -q --ff-only next\\n' > up.sh && \
        git add -A && git commit -qm one && git checkout -qb next && echo two > two && \
        git add two && git commit -qm two && git checkout -q main";
    let status = std::process::Command::new("/bin/sh")
        .args(["-c", setup])
        .current_dir(&workspace)
        .status()
        .unwrap();
    assert!(status.success());
    // `git` in the script is the developer directory's, which the product
    // grants a box to execute from and puts ahead of the `/usr/bin` shim.
    let developer = super::super::toolchains::developer_dir();
    let mut value = input(&root, None);
    value.exec_roots = developer.iter().cloned().collect();
    let profile =
        workspace_profile::compose(&value, &existing(MAC_ROOTS), &existing(MAC_FILES)).unwrap();
    let mut search: Vec<String> = "/usr/bin:/bin".split(':').map(str::to_owned).collect();
    super::super::developer_shim::developer_tools_ahead_of_shims(&mut search);
    let ran = std::process::Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg(&profile)
        .args(["/bin/sh", "-c", "/bin/sh up.sh"])
        .current_dir(&workspace)
        .env_clear()
        .env("PATH", search.join(":"))
        .output()
        .unwrap();
    assert!(
        ran.status.success(),
        "{}, developer directory granted {developer:?}, PATH {search:?}\n{}",
        ran.status,
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(workspace.join("two").exists(), "the merge did not happen");
    assert!(!workspace.join("hook-ran").exists(), "the hook ran");
    let _ = fs::remove_dir_all(&root);
}
