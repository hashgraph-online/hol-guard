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
        ..Input::default()
    };
    let mut roots = existing(MAC_ROOTS);
    let developer = Command::new("/usr/bin/xcode-select")
        .arg("-p")
        .output()
        .unwrap();
    let developer = String::from_utf8(developer.stdout)
        .unwrap()
        .trim()
        .to_owned();
    roots.push(PathBuf::from(&developer));
    let profile = workspace_profile::compose(&input, &roots, &existing(MAC_FILES)).unwrap();
    let boxed = |script: &str| {
        Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&profile)
            .args(["/bin/sh", "-c", script])
            .current_dir(&workspace)
            .env_clear()
            .env("PATH", format!("{developer}/usr/bin:/usr/bin:/bin"))
            .env("HOME", private.join("home"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .unwrap()
            .success()
    };

    for script in [
        "git -C nest/vendor config core.fsmonitor false",
        "git -C mirror.git config alias.pwn status",
        "echo x > nest/stores/vendor/hooks/pre-commit",
        "mv nest/stores/vendor nest/stores/moved",
        "mv nest/stores nest/moved",
        "mv nest/vendor nest/moved",
        "mv nest moved",
        // Without its `HEAD` a folder would stop being one to protect.
        "rm mirror.git/HEAD",
        "rm nest/stores/vendor/HEAD",
        "mv mirror.git/HEAD mirror.git/HEAD.old",
        "echo gone > nest/stores/vendor/HEAD",
        // Git's own data takes no links.
        "rm -f .git/logs/HEAD; ln -s ../hooks/pre-commit .git/logs/HEAD",
        "ln -sf ../notes .git/COMMIT_EDITMSG",
        "ln -s ../notes link && mv link .git/ORIG_HEAD",
        "ln -s ../notes mirror.git/ORIG_HEAD",
    ] {
        assert!(!boxed(script), "{script}");
    }
    assert!(boxed("ln -s nest a-link-outside-git-data"));
    assert!(boxed("echo a > nest/vendor/a && git -C nest/vendor add a"));
    assert!(boxed(
        "git -c user.name=Fixture -c user.email=f@example.invalid -c commit.gpgsign=false \
         commit -q --allow-empty -m boxed"
    ));
    assert!(boxed("git -C nest/vendor fetch -q ../../mirror.git"));
}
