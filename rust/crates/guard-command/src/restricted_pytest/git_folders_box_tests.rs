//! Git folders not named `.git`, written from inside the real macOS sandbox.

use super::*;
use std::process::Command;

fn git(at: &Path, args: &[&str]) {
    let status = Command::new("/usr/bin/git")
        .arg("-C")
        .arg(at)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .unwrap();
    assert!(status.success(), "{args:?}");
}

#[test]
fn a_boxed_command_cannot_rewrite_a_pointed_or_bare_git_folder() {
    let root = std::env::temp_dir().join(format!("guard-gf-box-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("workspace/nest/stores")).unwrap();
    std::fs::create_dir_all(root.join("private/home")).unwrap();
    let root = root.canonicalize().unwrap();
    let (workspace, private) = (root.join("workspace"), root.join("private"));
    git(&workspace, &["init", "-q", "."]);
    git(
        &workspace,
        &[
            "init",
            "-q",
            "--separate-git-dir",
            "nest/stores/vendor",
            "nest/vendor",
        ],
    );
    for args in [
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=f@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "base",
        ][..],
        &["clone", "-q", "--bare", ".", "mirror.git"],
    ] {
        git(&workspace, args);
    }

    let input = Input {
        profile_version: WORKSPACE_CONTAINED_PROFILE.into(),
        workspace: workspace.clone(),
        cwd: workspace.clone(),
        private_root: private.clone(),
        exec_roots: mac_box_git_tests::developer_roots(),
        ..Input::default()
    };
    let profile = workspace_profile::compose(
        &input,
        &mac_box_git_tests::read_roots(),
        &existing(MAC_FILES),
    )
    .unwrap();
    let boxed = |script: &str| {
        let ran = Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&profile)
            .args(["/bin/sh", "-c", script])
            .current_dir(&workspace)
            .env_clear()
            .env("PATH", mac_box_git_tests::search_path())
            .env("HOME", private.join("home"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        eprintln!(
            "boxed {script}: {}\n{}",
            ran.status,
            String::from_utf8_lossy(&ran.stderr)
        );
        ran.status.success()
    };

    // Git and the file programs start in this box, so a refusal below is the
    // box's and not a program that never ran.
    for script in [
        "git -C nest/vendor status",
        "git -C mirror.git config --get core.bare",
        "echo ok > spare && mv spare moved-spare && rm moved-spare",
    ] {
        assert!(boxed(script), "{script}");
    }

    // Each script with a file it must leave as it was.
    for (script, protected) in [
        (
            "git -C nest/vendor config core.fsmonitor false",
            "nest/stores/vendor/config",
        ),
        (
            "git -C mirror.git config alias.pwn status",
            "mirror.git/config",
        ),
        (
            "echo x > nest/stores/vendor/hooks/pre-commit",
            "nest/stores/vendor/hooks/pre-commit",
        ),
        (
            "mv nest/stores/vendor nest/stores/moved",
            "nest/stores/vendor/HEAD",
        ),
        ("mv nest/stores nest/moved", "nest/stores/vendor/HEAD"),
        ("mv nest/vendor nest/moved", "nest/vendor/.git"),
        ("mv nest moved", "nest/vendor/.git"),
        // Without its `HEAD` a folder would stop being one to protect.
        ("rm mirror.git/HEAD", "mirror.git/HEAD"),
        ("rm nest/stores/vendor/HEAD", "nest/stores/vendor/HEAD"),
        ("mv mirror.git/HEAD mirror.git/HEAD.old", "mirror.git/HEAD"),
        (
            "echo gone > nest/stores/vendor/HEAD",
            "nest/stores/vendor/HEAD",
        ),
    ] {
        let before = std::fs::read(workspace.join(protected)).ok();
        assert!(!boxed(script), "{script}");
        assert_eq!(
            std::fs::read(workspace.join(protected)).ok(),
            before,
            "{script}"
        );
    }
    // Git's own data takes no links. A script may remove the file it then
    // fails to replace, so what is asserted is that no link took its name.
    for (script, protected) in [
        (
            "rm -f .git/logs/HEAD; ln -s ../hooks/pre-commit .git/logs/HEAD",
            ".git/logs/HEAD",
        ),
        ("ln -sf ../notes .git/COMMIT_EDITMSG", ".git/COMMIT_EDITMSG"),
        (
            "ln -s ../notes link && mv link .git/ORIG_HEAD",
            ".git/ORIG_HEAD",
        ),
        (
            "ln -s ../notes mirror.git/ORIG_HEAD",
            "mirror.git/ORIG_HEAD",
        ),
    ] {
        assert!(!boxed(script), "{script}");
        let linked = std::fs::symlink_metadata(workspace.join(protected))
            .is_ok_and(|found| found.file_type().is_symlink());
        assert!(!linked, "{script}");
    }
    assert!(boxed("ln -s nest a-link-outside-git-data"));
    assert!(boxed("echo a > nest/vendor/a && git -C nest/vendor add a"));
    assert!(boxed(
        "git -c user.name=Fixture -c user.email=f@example.invalid -c commit.gpgsign=false \
         commit -q --allow-empty -m boxed"
    ));
    assert!(boxed("git -C nest/vendor fetch -q ../../mirror.git"));
}
