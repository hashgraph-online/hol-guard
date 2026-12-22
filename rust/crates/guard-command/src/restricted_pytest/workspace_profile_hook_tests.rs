//! The hooks a macOS box withholds, run through Git in the real sandbox.

use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::process::Command;

fn output(program: &str, args: &[&str]) -> String {
    let found = Command::new(program).args(args).output().unwrap();
    assert!(found.status.success(), "{program}");
    String::from_utf8(found.stdout).unwrap().trim().to_owned()
}

fn scratch(name: &str) -> (PathBuf, PathBuf) {
    let root = std::env::temp_dir().join(format!("guard-wp-hook-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("workspace")).unwrap();
    std::fs::create_dir_all(root.join("private/home")).unwrap();
    let root = root.canonicalize().unwrap();
    (root.join("workspace"), root.join("private"))
}

/// One script every hook runs: it records its name and fails as `pre-commit`.
fn dispatcher(path: &Path, workspace: &Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let log = workspace.join("ran");
    std::fs::write(
        path,
        format!(
            "#!/bin/sh\nname=$(basename \"$0\")\necho \"$name\" >>'{}'\n[ \"$name\" != pre-commit ]\n",
            log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Whether `git` succeeds for `args` in `repository` inside the box, with
/// what it said printed for a failing test to show.
fn boxed_git(workspace: &Path, private: &Path, repository: &Path, args: &[&str]) -> bool {
    let granted = mac_box_git_tests::developer_roots();
    let git = output("/usr/bin/xcrun", &["-f", "git"]);
    let input = Input {
        profile_version: WORKSPACE_CONTAINED_PROFILE.into(),
        workspace: workspace.to_path_buf(),
        cwd: workspace.to_path_buf(),
        private_root: private.to_path_buf(),
        exec_roots: granted.clone(),
        ..Input::default()
    };
    let roots = mac_box_git_tests::read_roots();
    let profile = match workspace_profile::compose(&input, &roots, &existing(MAC_FILES)) {
        Ok(profile) => profile,
        Err(error) => {
            eprintln!("no profile: {error:?}");
            return false;
        }
    };
    let ran = Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg(&profile)
        .arg(&git)
        .arg("-C")
        .arg(repository)
        .args(args)
        .current_dir(workspace)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", private.join("home"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    eprintln!(
        "boxed {git} {args:?} in {}: {}, developer directory granted {granted:?}\n{}",
        repository.display(),
        ran.status,
        String::from_utf8_lossy(&ran.stderr)
    );
    ran.status.success()
}

fn composes(workspace: &Path, private: &Path) -> bool {
    let input = Input {
        profile_version: WORKSPACE_CONTAINED_PROFILE.into(),
        workspace: workspace.to_path_buf(),
        cwd: workspace.to_path_buf(),
        private_root: private.to_path_buf(),
        ..Input::default()
    };
    workspace_profile::compose(&input, &existing(MAC_ROOTS), &existing(MAC_FILES)).is_ok()
}

/// A commit ahead of the current branch, for a merge inside the box.
fn branch_ahead(workspace: &Path) {
    let at = workspace.to_str().unwrap();
    for args in [
        &["checkout", "-q", "-b", "ahead"][..],
        &["commit", "-q", "--allow-empty", "-m", "ahead"],
        &["checkout", "-q", "-"],
    ] {
        output("/usr/bin/git", &[&["-C", at][..], args].concat());
    }
}

fn repository(at: &Path) {
    std::fs::create_dir_all(at).unwrap();
    let at = at.to_str().unwrap();
    output("/usr/bin/git", &["init", "-q", at]);
    for (key, value) in [
        ("user.name", "Fixture"),
        ("user.email", "f@example.invalid"),
        ("commit.gpgsign", "false"),
    ] {
        output("/usr/bin/git", &["-C", at, "config", key, value]);
    }
    output(
        "/usr/bin/git",
        &["-C", at, "commit", "-q", "--allow-empty", "-m", "base"],
    );
}

#[test]
fn a_shared_dispatcher_still_gates_a_commit_in_the_box() {
    // Every shape runs, so one failing run names all that fail.
    let mut failed = Vec::new();
    for shape in ["dispatcher", "sibling", "copies"] {
        for nested in [false, true] {
            let checked = std::panic::catch_unwind(|| {
                let (workspace, private) = scratch(&format!("{shape}-{nested}"));
                repository(&workspace);
                let at = if nested {
                    workspace.join("vendor/lib")
                } else {
                    workspace.clone()
                };
                if nested {
                    repository(&at);
                }
                let hooks = at.join(".git/hooks");
                match shape {
                    "dispatcher" => {
                        dispatcher(&hooks.join("run-hook"), &workspace);
                        symlink("run-hook", hooks.join("pre-commit")).unwrap();
                        symlink("run-hook", hooks.join("post-checkout")).unwrap();
                    }
                    "sibling" => {
                        dispatcher(&hooks.join("post-checkout"), &workspace);
                        symlink("post-checkout", hooks.join("pre-commit")).unwrap();
                    }
                    _ => {
                        dispatcher(&hooks.join("pre-commit"), &workspace);
                        dispatcher(&hooks.join("post-checkout"), &workspace);
                    }
                }
                assert!(composes(&workspace, &private), "{shape} {nested}");
                let commit = ["commit", "-q", "--allow-empty", "-m", "x"];
                assert!(
                    !boxed_git(&workspace, &private, &at, &commit),
                    "{shape} {nested}"
                );
                let ran = std::fs::read_to_string(workspace.join("ran"));
                if shape == "copies" {
                    assert_eq!(
                        ran.ok().as_deref(),
                        Some("pre-commit\n"),
                        "{shape} {nested}: the pre-commit hook did not run"
                    );
                } else {
                    // Seatbelt judges the file a link leads to, so the box
                    // closes the shared script and the commit fails with
                    // neither hook run. Linux runs `pre-commit` from its
                    // stand-in hooks folder. The commit keeps its review.
                    assert!(ran.is_err(), "{shape} {nested}: a hook ran");
                    let model = crate::parse_command(&crate::CommandModelRequestV1 {
                        command: "git commit --allow-empty -m x".into(),
                        dialect: "posix".into(),
                        transport: "shell_string".into(),
                        extraction_provenance: "pre-tool-generic".into(),
                    })
                    .unwrap();
                    assert!(
                        crate::pretool::post_merge_hook::shared_commit_keeps_review(
                            &model, &at, &workspace
                        ),
                        "{shape} {nested}"
                    );
                }
                // A copy is its own file, so it is still withheld. A nested
                // repository's `HEAD` cannot be rewritten in the box.
                if shape == "copies" && !nested {
                    assert!(boxed_git(
                        &workspace,
                        &private,
                        &at,
                        &["checkout", "-q", "-b", "next"]
                    ));
                    let ran = std::fs::read_to_string(workspace.join("ran")).unwrap();
                    assert_eq!(ran, "pre-commit\n", "{shape} {nested}");
                }
                let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
            });
            if checked.is_err() {
                failed.push((shape, nested));
            }
        }
    }
    assert!(failed.is_empty(), "failing shapes: {failed:?}");
}

#[test]
fn a_post_merge_shared_with_a_gating_hook_keeps_the_review() {
    for shape in ["dispatcher", "sibling", "copies"] {
        let (workspace, _) = scratch(&format!("merge-{shape}"));
        repository(&workspace);
        let hooks = workspace.join(".git/hooks");
        match shape {
            "dispatcher" => {
                dispatcher(&hooks.join("run-hook"), &workspace);
                symlink("run-hook", hooks.join("pre-commit")).unwrap();
                symlink("run-hook", hooks.join("post-merge")).unwrap();
            }
            "sibling" => {
                dispatcher(&hooks.join("post-merge"), &workspace);
                symlink("post-merge", hooks.join("pre-commit")).unwrap();
            }
            _ => {
                dispatcher(&hooks.join("pre-commit"), &workspace);
                dispatcher(&hooks.join("post-merge"), &workspace);
            }
        }
        let found = crate::pretool::post_merge_hook::resolve(&workspace);
        assert_eq!(found.sandbox_safe, shape == "copies", "{shape}");
        assert_eq!(found.refused.is_empty(), shape != "copies", "{shape}");
        let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
    }
}

#[test]
fn a_decoy_link_or_folder_never_reopens_post_merge() {
    for shape in ["link", "folder", "nested-name"] {
        let (workspace, private) = scratch(&format!("decoy-{shape}"));
        repository(&workspace);
        branch_ahead(&workspace);
        let real = workspace.join(".git/hooks/post-merge");
        dispatcher(&real, &workspace);
        let decoy = workspace.join(if shape == "folder" { "x/hooks" } else { "x" });
        std::fs::create_dir_all(&decoy).unwrap();
        if shape == "nested-name" {
            dispatcher(&decoy.join("post-merge"), &workspace);
            symlink("post-merge", decoy.join("pre-commit")).unwrap();
        } else {
            symlink(&real, decoy.join("pre-commit")).unwrap();
        }
        if shape == "folder" {
            dispatcher(&decoy.join("post-merge"), &workspace);
        }
        assert!(
            boxed_git(
                &workspace,
                &private,
                &workspace,
                &["merge", "-q", "--ff-only", "ahead"]
            ),
            "{shape}"
        );
        assert!(!workspace.join("ran").exists(), "{shape}");
        let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
    }
}

#[test]
fn a_link_planted_in_a_writable_hooks_folder_stops_the_box() {
    for through in ["hook", "script"] {
        let (workspace, private) = scratch(&format!("planted-{through}"));
        repository(&workspace);
        let at = workspace.to_str().unwrap();
        output(
            "/usr/bin/git",
            &["-C", at, "config", "core.hooksPath", ".githooks"],
        );
        let hooks = workspace.join(".githooks");
        std::fs::create_dir_all(&hooks).unwrap();
        // The withheld hook itself, or the script it links to.
        let program = if through == "hook" {
            hooks.join("post-merge")
        } else {
            workspace.join("scripts/merged")
        };
        dispatcher(&program, &workspace);
        if through == "script" {
            symlink(&program, hooks.join("post-merge")).unwrap();
        }
        assert!(composes(&workspace, &private), "{through}");
        // Planted after the command was judged.
        symlink(&program, hooks.join("pre-commit")).unwrap();
        assert!(!composes(&workspace, &private), "{through}");
        assert!(!crate::pretool::post_merge_hook::box_serves_hooks(
            &workspace
        ));
        assert!(!crate::pretool::post_merge_hook::resolve(&workspace).sandbox_safe);
        let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
    }
}

/// Run with `--nocapture` to read the time the hooks of 100 nested
/// repositories add to a launch.
#[test]
fn a_hundred_nested_repositories_add_little_to_a_launch() {
    let (workspace, private) = scratch("hundred");
    repository(&workspace);
    for index in 0..100 {
        let git = workspace.join(format!("vendor/{index}/.git"));
        std::fs::create_dir_all(git.join("hooks")).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(git.join("config"), "[core]\n\tbare = false\n").unwrap();
    }
    let started = std::time::Instant::now();
    for index in 0..100 {
        let nested = workspace.join(format!("vendor/{index}"));
        let found = crate::pretool::post_merge_hook::shared_hooks(&nested, &workspace, &[]);
        assert_eq!(
            found,
            crate::pretool::post_merge_hook::SharedHooks::Reopen(Vec::new())
        );
    }
    let hooks = started.elapsed();
    let started = std::time::Instant::now();
    assert!(composes(&workspace, &private));
    eprintln!(
        "100 nested: hooks {hooks:?}, profile {:?}",
        started.elapsed()
    );
    assert!(hooks < std::time::Duration::from_secs(1), "{hooks:?}");
    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

/// A script a gating hook links to is read and run by the box and never
/// written; one a withheld hook links to is neither.
#[test]
fn a_linked_script_runs_only_as_a_gating_hook() {
    let (workspace, private) = scratch("linked-gating");
    repository(&workspace);
    let script = workspace.join("scripts/x");
    dispatcher(&script, &workspace);
    // `dispatcher` fails as `pre-commit`, which shows the script ran.
    symlink("../../scripts/x", workspace.join(".git/hooks/pre-commit")).unwrap();
    let commit = ["commit", "-q", "--allow-empty", "-m", "x"];
    assert!(!boxed_git(&workspace, &private, &workspace, &commit));
    let ran = std::fs::read_to_string(workspace.join("ran"));
    assert_eq!(ran.ok().as_deref(), Some("pre-commit\n"));
    let body = std::fs::read_to_string(&script).unwrap();
    let written = ["log", "-1", "--output=notes.txt"];
    assert!(boxed_git(&workspace, &private, &workspace, &written));
    let write = ["log", "-1", "--output=scripts/x"];
    assert!(!boxed_git(&workspace, &private, &workspace, &write));
    assert_eq!(std::fs::read_to_string(&script).unwrap(), body);
    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());

    for (name, hook) in [("checkout", "post-checkout"), ("merge", "post-merge")] {
        let (workspace, private) = scratch(&format!("linked-{name}"));
        repository(&workspace);
        branch_ahead(&workspace);
        let script = workspace.join("scripts/x");
        dispatcher(&script, &workspace);
        symlink("../../scripts/x", workspace.join(".git/hooks").join(hook)).unwrap();
        if name == "merge" {
            symlink("../../scripts/x", workspace.join(".git/hooks/pre-commit")).unwrap();
        }
        let args: &[&str] = if name == "merge" {
            &["merge", "-q", "--ff-only", "ahead"]
        } else {
            &["checkout", "-q", "-b", "next"]
        };
        boxed_git(&workspace, &private, &workspace, args);
        assert!(!workspace.join("ran").exists(), "{name}");
        let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
    }
}

/// A nested repository names its own hooks folder, where the hook is a link to
/// a script with another name. Restoring a file starts `post-checkout`.
#[test]
fn a_nested_hook_linked_to_a_script_with_another_name_does_not_run() {
    let (workspace, private) = scratch("nested-linked");
    repository(&workspace);
    let nested = workspace.join("vendor/lib");
    repository(&nested);
    let at = nested.to_str().unwrap();
    let kept = nested.join("kept.txt");
    std::fs::write(&kept, "first\n").unwrap();
    output("/usr/bin/git", &["-C", at, "add", "kept.txt"]);
    output("/usr/bin/git", &["-C", at, "commit", "-q", "-m", "kept"]);
    output(
        "/usr/bin/git",
        &["-C", at, "config", "core.hooksPath", "githooks"],
    );
    dispatcher(&nested.join("scripts/after.sh"), &workspace);
    std::fs::create_dir_all(nested.join("githooks")).unwrap();
    symlink("../scripts/after.sh", nested.join("githooks/post-checkout")).unwrap();
    let restore = ["checkout", "-q", "--", "kept.txt"];
    let ran = workspace.join("ran");

    // Outside the box the hook runs, so its absence below means something.
    std::fs::write(&kept, "second\n").unwrap();
    output("/usr/bin/git", &[&["-C", at][..], &restore].concat());
    assert!(ran.exists(), "the hook never runs");
    std::fs::remove_file(&ran).unwrap();

    std::fs::write(&kept, "second\n").unwrap();
    assert!(boxed_git(&workspace, &private, &nested, &restore));
    assert_eq!(std::fs::read_to_string(&kept).unwrap(), "first\n");
    assert!(!ran.exists(), "the hook ran in the box");
    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

/// Refusing the workspace's own `post-checkout` script would also skip a
/// nested repository's `pre-commit` that runs it, without a word. That
/// workspace gets no box: the check ahead of a launch keeps the review, and a
/// launch says why it refuses. Hooks with scripts of their own still run.
#[test]
fn a_nested_gating_hook_is_never_skipped_for_the_workspaces_checkout_hook() {
    for shared in [true, false] {
        let (workspace, private) = scratch(&format!("cross-{shared}"));
        repository(&workspace);
        let nested = workspace.join("vendor/lib");
        repository(&nested);
        let (after, check) = (workspace.join("tools/after"), workspace.join("tools/check"));
        dispatcher(&after, &workspace);
        dispatcher(&check, &workspace);
        symlink(&after, workspace.join(".git/hooks/post-checkout")).unwrap();
        let gate = if shared { &after } else { &check };
        symlink(gate, nested.join(".git/hooks/pre-commit")).unwrap();

        let bounds = crate::restricted_pytest::fit_bounds();
        let fits = crate::restricted_pytest::workspace_fits(&workspace, None, bounds);
        assert_eq!(fits, !shared, "the check ahead of a launch, {shared}");
        let input = Input {
            profile_version: WORKSPACE_CONTAINED_PROFILE.into(),
            workspace: workspace.clone(),
            cwd: workspace.clone(),
            private_root: private.clone(),
            ..Input::default()
        };
        let composed =
            workspace_profile::compose(&input, &existing(MAC_ROOTS), &existing(MAC_FILES));
        if shared {
            let error = format!("{:?}", composed.err());
            assert!(error.contains("gating Git hooks"), "{error}");
        } else {
            assert!(composed.is_ok(), "{:?}", composed.err());
            let commit = ["commit", "-q", "--allow-empty", "-m", "x"];
            assert!(!boxed_git(&workspace, &private, &nested, &commit));
            let ran = std::fs::read_to_string(workspace.join("ran"));
            assert_eq!(ran.ok().as_deref(), Some("pre-commit\n"));
        }
        let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
    }
}
