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

/// Run one Git command in a real box holding the hook mounts.
fn boxed_git(workspace: &Path, argv: &[String], args: &[&str]) -> bool {
    let (_, bwrap) = super::super::select_backend("linux", None, "/usr/bin:/bin").unwrap();
    Command::new(bwrap)
        .args(["--dev-bind", "/", "/"])
        .args(argv)
        .args(["git", "-C"])
        .arg(workspace)
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=f@example.invalid",
        ])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .unwrap()
        .success()
}

/// One script every hook runs: it records its name and fails as `pre-commit`.
fn dispatcher(path: &Path, workspace: &Path) {
    hook(path, "unused");
    let log = workspace.join("ran");
    std::fs::write(
        path,
        format!(
            "#!/bin/sh\nname=$(basename \"$0\")\necho \"$name\" >>'{}'\n[ \"$name\" != pre-commit ]\n",
            log.display()
        ),
    )
    .unwrap();
}

#[test]
fn a_shared_dispatcher_still_gates_a_commit_in_the_box() {
    if !super::super::available() {
        return;
    }
    for (name, shape) in [
        ("shared", "dispatcher"),
        ("sibling", "sibling"),
        ("copies", "copies"),
    ] {
        let (workspace, private) = repository(name);
        git(&workspace, &["commit", "-q", "--allow-empty", "-m", "base"]);
        let hooks = workspace.join(".git/hooks");
        let withheld = ["post-checkout", "post-merge"];
        match shape {
            "dispatcher" => {
                dispatcher(&hooks.join("run-hook"), &workspace);
                for link in ["pre-commit", "post-checkout", "post-merge"] {
                    symlink("run-hook", hooks.join(link)).unwrap();
                }
            }
            "sibling" => {
                dispatcher(&hooks.join("post-checkout"), &workspace);
                symlink("post-checkout", hooks.join("pre-commit")).unwrap();
                symlink("post-checkout", hooks.join("post-merge")).unwrap();
            }
            _ => {
                for copy in withheld.iter().chain(&["pre-commit"]) {
                    dispatcher(&hooks.join(copy), &workspace);
                }
            }
        }
        let argv = hook_argv(&workspace, &[], &private, &[]).unwrap();
        assert!(
            !boxed_git(
                &workspace,
                &argv,
                &["commit", "-q", "--allow-empty", "-m", "x"]
            ),
            "{name}"
        );
        assert!(
            boxed_git(&workspace, &argv, &["checkout", "-q", "-b", "next"]),
            "{name}"
        );
        let ran = std::fs::read_to_string(workspace.join("ran")).unwrap();
        assert_eq!(ran, "pre-commit\n", "{name}");
    }
}

/// A commit ahead of the current branch, for a merge inside the box.
fn branch_ahead(workspace: &Path) {
    git(workspace, &["commit", "-q", "--allow-empty", "-m", "base"]);
    git(workspace, &["checkout", "-q", "-b", "ahead"]);
    git(workspace, &["commit", "-q", "--allow-empty", "-m", "ahead"]);
    git(workspace, &["checkout", "-q", "-"]);
}

#[test]
fn a_planted_link_or_decoy_folder_does_not_start_post_merge() {
    if !super::super::available() {
        return;
    }
    for shape in ["writable", "decoy"] {
        let (workspace, private) = repository(&format!("planted-{shape}"));
        branch_ahead(&workspace);
        let hooks = if shape == "writable" {
            git(&workspace, &["config", "core.hooksPath", ".githooks"]);
            workspace.join(".githooks")
        } else {
            workspace.join(".git/hooks")
        };
        hook(
            &hooks.join("post-merge"),
            &format!("'{}'", workspace.join("merged").display()),
        );
        let decoy = workspace.join("x/hooks");
        std::fs::create_dir_all(&decoy).unwrap();
        let link = if shape == "writable" {
            hooks.join("pre-commit")
        } else {
            decoy.join("pre-commit")
        };
        symlink(hooks.join("post-merge"), link).unwrap();
        let argv = hook_argv(&workspace, &[], &private, &[]).unwrap();
        assert!(
            boxed_git(&workspace, &argv, &["merge", "-q", "--ff-only", "ahead"]),
            "{shape}"
        );
        assert!(!workspace.join("merged").exists(), "{shape}");
    }
}

#[test]
fn a_nested_repository_with_unknown_hooks_gets_no_box() {
    let (workspace, private) = repository("nested-unknown");
    let nested = workspace.join("vendor");
    std::fs::create_dir_all(&nested).unwrap();
    git(&nested, &["init", "-q"]);
    git(&nested, &["config", "include.path", "../shared"]);
    assert!(hook_argv(&workspace, &[nested], &private, &[]).is_err());
}

/// Run with `--nocapture` to read the time the hooks of 100 nested
/// repositories add to a launch.
#[test]
fn a_hundred_nested_repositories_add_little_to_a_launch() {
    let (workspace, private) = repository("hundred");
    let nested: Vec<PathBuf> = (0..100)
        .map(|index| {
            let root = workspace.join(format!("vendor/{index}"));
            std::fs::create_dir_all(root.join(".git/hooks")).unwrap();
            std::fs::write(root.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
            root
        })
        .collect();
    let started = std::time::Instant::now();
    hook_argv(&workspace, &nested, &private, &[]).unwrap();
    let taken = started.elapsed();
    eprintln!("100 nested: hooks {taken:?}");
    assert!(taken < std::time::Duration::from_secs(1), "{taken:?}");
}
