use super::*;
use std::os::unix::fs::symlink;

fn repository(name: &str, config: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("guard-post-merge-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join(".git/hooks")).unwrap();
    fs::write(root.join(".git/config"), config).unwrap();
    root.canonicalize().unwrap()
}

fn hook(path: &Path) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, "#!/bin/sh\n").unwrap();
}

fn hidden_in_box(root: &Path) -> Vec<PathBuf> {
    match box_hooks(root, root) {
        BoxHooks::AsConfigured(hidden) => hidden,
        BoxHooks::Replaced { .. } => Vec::new(),
    }
}

#[test]
fn the_default_hook_is_refused_and_hidden() {
    let root = repository("default", "");
    let file = root.join(".git/hooks/post-merge");
    hook(&file);
    let found = resolve(&root);
    assert!(found.sandbox_safe);
    assert_eq!(found.refused, vec![file.clone()]);
    assert_eq!(hidden_in_box(&root), vec![file]);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_tracked_hooks_folder_keeps_the_review_even_before_it_holds_the_hook() {
    let root = repository("tracked", "[core]\n\thooksPath = .githooks\n");
    assert!(!resolve(&root).sandbox_safe);
    hook(&root.join(".githooks/post-merge"));
    let found = resolve(&root);
    assert!(!found.sandbox_safe);
    assert!(hidden_in_box(&root).is_empty());
    assert_eq!(found.refused, vec![root.join(".githooks/post-merge")]);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_self_ignored_hooks_folder_hides_only_its_post_merge() {
    let root = repository("husky", "[core]\n\thooksPath = .husky/_\n");
    hook(&root.join(".husky/_/post-merge"));
    hook(&root.join(".husky/_/pre-commit"));
    fs::write(root.join(".husky/_/.gitignore"), "*").unwrap();
    let found = resolve(&root);
    assert!(found.sandbox_safe);
    assert_eq!(hidden_in_box(&root), vec![root.join(".husky/_/post-merge")]);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_linked_hook_hides_nothing_tracked_and_never_refuses_outside_the_repository() {
    let root = repository("linked", "");
    let script = root.join("scripts/after-merge.sh");
    hook(&script);
    let link = root.join(".git/hooks/post-merge");
    symlink(&script, &link).unwrap();
    let found = resolve(&root);
    assert_eq!(found.sandbox_safe, cfg!(target_os = "macos"));
    assert!(hidden_in_box(&root).is_empty());
    assert_eq!(found.refused, vec![link.clone(), script]);
    fs::remove_file(&link).unwrap();
    symlink("/bin/sh", &link).unwrap();
    let found = resolve(&root);
    assert!(!found.sandbox_safe);
    assert!(found.refused.is_empty());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn configuration_that_cannot_be_resolved_keeps_the_review() {
    for (name, config) in [
        ("include", "[include]\n\tpath = extra\n"),
        ("outside", "[core]\n\thooksPath = /usr/bin\n"),
        ("tilde", "[core]\n\thooksPath = ~/hooks\n"),
        ("sameline", "[core] hooksPath = x\n"),
    ] {
        let root = repository(name, config);
        assert!(!resolve(&root).sandbox_safe, "{name}");
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn only_a_directory_option_naming_the_root_itself_is_the_same_repository() {
    let root = repository("directory", "");
    hook(&root.join(".git/hooks/post-merge"));
    fs::create_dir_all(root.join("vendor")).unwrap();
    for (command, keeps) in [
        ("git merge --ff-only origin/main", false),
        ("git -C . merge --ff-only origin/main", false),
        ("git -C vendor merge --ff-only origin/main", true),
        ("git -c core.hooksPath=.githooks merge origin/main", true),
    ] {
        let model = crate::parse_command(&crate::CommandModelRequestV1 {
            command: command.into(),
            dialect: "posix".into(),
            transport: "shell_string".into(),
            extraction_provenance: "test".into(),
        })
        .unwrap();
        assert_eq!(keeps_review(&model, &root), keeps, "{command}");
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_wrapper_does_not_hide_the_merge_it_starts() {
    let root = repository(
        "wrapper",
        "[core]\n\thooksPath = .githooks\n[alias]\n\tup = merge --ff-only\n\tsync = !git pull\n",
    );
    hook(&root.join(".githooks/post-merge"));
    let keeps = [
        "command git merge x",
        "exec git merge x",
        "nohup git merge x",
        "nice git merge x",
        "time git merge x",
        "timeout 30 git merge x",
        "env git merge x",
        "env A=b timeout 5 git pull",
        "xargs git merge < refs.txt",
        "sh -c 'git merge x'",
        "bash -c 'git merge x'",
        "zsh -c 'git merge x'",
        "nohup /usr/bin/git pull",
        "find . -maxdepth 0 -exec git merge x ;",
        "python3 -c 'import os; os.system(\"git merge x\")'",
        "git up",
        "git sync",
        "git -c alias.m=merge m x",
        "env git up",
        "xargs git sync < refs.txt",
        "env git -c alias.m=merge m x",
        "git merge x < answers.txt",
    ];
    let passes = [
        "git status",
        "env git status",
        "echo merge",
        "git commit -m 'merge notes'",
        "git log --merges",
        "env git log --merges",
    ];
    for (command, expected) in keeps
        .iter()
        .map(|c| (*c, true))
        .chain(passes.iter().map(|c| (*c, false)))
    {
        let model = crate::parse_command(&crate::CommandModelRequestV1 {
            command: command.into(),
            dialect: "posix".into(),
            transport: "shell_string".into(),
            extraction_provenance: "test".into(),
        })
        .unwrap();
        assert_eq!(keeps_review(&model, &root), expected, "{command}");
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_post_checkout_hook_is_named_wherever_git_would_look_for_it() {
    for (name, config, folder) in [
        ("co-default", "", ".git/hooks"),
        (
            "co-relative",
            "[core]\n\thooksPath = .githooks\n",
            ".githooks",
        ),
        ("co-husky", "[core]\n\thooksPath = .husky/_\n", ".husky/_"),
    ] {
        let root = repository(name, config);
        let named = root.join(folder).join("post-checkout");
        assert_eq!(refused_checkout(&root), vec![named.clone()], "{name}");
        assert!(
            skipped_hook_notice("git checkout -b x", &root).is_none(),
            "{name}"
        );
        hook(&named);
        assert!(
            skipped_hook_notice("git checkout -b x", &root).is_some(),
            "{name}"
        );
        assert!(skipped_hook_notice("git status", &root).is_none(), "{name}");
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn a_linked_post_checkout_hook_is_named_only_inside_the_repository() {
    let root = repository("co-linked", "");
    let script = root.join("scripts/after-checkout.sh");
    hook(&script);
    let link = root.join(".git/hooks/post-checkout");
    symlink(&script, &link).unwrap();
    assert_eq!(refused_checkout(&root), vec![link.clone(), script]);
    fs::remove_file(&link).unwrap();
    symlink("/bin/sh", &link).unwrap();
    assert!(refused_checkout(&root).is_empty());
    assert!(skipped_hook_notice("git switch -c x", &root).is_none());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_broken_or_partial_repository_is_not_unknown() {
    let plain = repository("nested-cases", "");
    for (name, config, serves) in [
        ("missing", None, true),
        ("empty", Some(""), true),
        ("garbage", Some("not a configuration\n"), true),
        ("unterminated", Some("[core\n\tbare = false\n"), true),
        ("include", Some("[include]\n\tpath = extra\n"), false),
        ("hook", Some("[hook \"x\"]\n\tcommand = true\n"), false),
    ] {
        let root = plain.join(name);
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        if let Some(config) = config {
            fs::write(root.join(".git/config"), config).unwrap();
        }
        let found = shared_hooks(&root, &plain, &[]) != SharedHooks::Unservable;
        // Linux reads no `hook.` section: its stand-in folder holds only files.
        let expected = serves || (name == "hook" && !cfg!(target_os = "macos"));
        let found = if cfg!(target_os = "macos") {
            found
        } else {
            !matches!(
                box_hooks(&root, &plain),
                BoxHooks::Replaced { folder: None, .. }
            )
        };
        assert_eq!(found, expected, "{name}");
    }
    let dangling = plain.join("dangling");
    fs::create_dir_all(&dangling).unwrap();
    fs::write(dangling.join(".git"), "gitdir: ../nowhere\n").unwrap();
    assert!(box_serves_hooks(&dangling));
    assert_eq!(
        box_hooks(&dangling, &plain),
        BoxHooks::AsConfigured(Vec::new())
    );
    let fixture = plain.join("bare.git");
    fs::create_dir_all(fixture.join("objects")).unwrap();
    fs::write(fixture.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    assert!(box_serves_hooks(&fixture));
    fs::remove_dir_all(plain).unwrap();
}

#[test]
fn a_nested_hook_is_refused_by_the_file_it_leads_to() {
    let root = repository("nested-refused", "");
    let nested = root.join("vendor/lib");
    fs::create_dir_all(nested.join(".git/hooks")).unwrap();
    fs::write(nested.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        nested.join(".git/config"),
        "[core]\n\thooksPath = githooks\n",
    )
    .unwrap();
    let all = std::collections::BTreeSet::from([nested.clone()]);
    assert!(refused_nested(&all, &root).is_empty(), "no hook");

    let (after, check) = (
        nested.join("scripts/after.sh"),
        nested.join("scripts/check.sh"),
    );
    hook(&after);
    hook(&check);
    fs::create_dir_all(nested.join("githooks")).unwrap();
    symlink(&after, nested.join("githooks/post-checkout")).unwrap();
    symlink(&check, nested.join("githooks/pre-commit")).unwrap();
    assert_eq!(refused_nested(&all, &root), vec![after.clone()]);

    // Another repository's gating hook runs the same file, so it stays.
    let gating = root.join(".git/hooks/pre-commit");
    symlink(&after, &gating).unwrap();
    assert!(refused_nested(&all, &root).is_empty(), "shared");
    fs::remove_file(&gating).unwrap();

    // A program outside the workspace is not refused everywhere in the box.
    let link = nested.join("githooks/post-checkout");
    fs::remove_file(&link).unwrap();
    symlink("/bin/sh", &link).unwrap();
    assert!(refused_nested(&all, &root).is_empty(), "outside");
    fs::remove_dir_all(root).unwrap();
}
