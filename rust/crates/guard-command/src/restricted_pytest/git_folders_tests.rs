use super::*;
use crate::restricted_pytest::workspace_overlay::apply;
use std::fs;

fn layers(name: &str) -> (PathBuf, PathBuf) {
    let root = std::env::temp_dir().join(format!("guard-gf-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("ws")).unwrap();
    fs::create_dir_all(root.join("upper")).unwrap();
    let root = root.canonicalize().unwrap();
    (root.join("ws"), root.join("upper"))
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

#[test]
fn only_a_repository_head_marks_a_git_folder() {
    let (workspace, _) = layers("head");
    let object = "0".repeat(40);
    for (index, (text, marks)) in [
        ("ref: refs/heads/main\n".to_owned(), true),
        (format!("{object}\n"), true),
        ("ref: refs/remotes/origin/main\n".to_owned(), false),
        (
            format!("{object} {object} Fixture <f@example.invalid>\n"),
            false,
        ),
        ("a heading\n".to_owned(), false),
    ]
    .iter()
    .enumerate()
    {
        let head = workspace.join(format!("{index}/HEAD"));
        write(&head, text);
        assert_eq!(marks_git_folder(&head), *marks, "{text}");
    }
    assert!(!marks_git_folder(&workspace.join("missing/HEAD")));
}

// Git takes a folder with either of these for a repository, so with Git's
// `objects` beside it, it is one.
#[test]
fn a_loose_head_marks_a_git_folder_only_beside_objects() {
    let (workspace, _) = layers("loose-head");
    let object = "0".repeat(40);
    for (index, text) in [
        "ref: refs/remotes/origin/main\n".to_owned(),
        format!("{object} {object} Fixture <f@example.invalid>\n"),
    ]
    .iter()
    .enumerate()
    {
        let head = workspace.join(format!("{index}/HEAD"));
        write(&head, text);
        assert!(!marks_git_folder(&head), "{text}");
        fs::create_dir(workspace.join(format!("{index}/objects"))).unwrap();
        assert!(marks_git_folder(&head), "{text}");
    }
    let heading = workspace.join("docs/HEAD");
    write(&heading, "a heading\n");
    fs::create_dir(workspace.join("docs/objects")).unwrap();
    assert!(!marks_git_folder(&heading));
}

#[test]
fn a_pointed_or_bare_folder_keeps_its_config_and_hooks() {
    let protected = [
        "stores/vendor/config",
        "stores/vendor/config.worktree",
        "stores/vendor/hooks/pre-commit",
        "stores/vendor/info/attributes",
        "stores/vendor/commondir",
        "stores/vendor/Config",
    ];
    for (index, path) in protected.iter().enumerate() {
        let (workspace, upper) = layers(&format!("protected-{index}"));
        write(
            &workspace.join("stores/vendor/HEAD"),
            "ref: refs/heads/main\n",
        );
        write(&upper.join("ok.txt"), "x");
        write(&upper.join(path), "x");
        assert!(apply(&upper, &workspace, &[]).is_err(), "{path}");
        assert!(!workspace.join("ok.txt").exists(), "{path}");
    }
}

#[test]
fn ordinary_writes_beside_a_git_folder_are_applied() {
    let (workspace, upper) = layers("ordinary");
    write(
        &workspace.join("stores/vendor/HEAD"),
        "ref: refs/heads/main\n",
    );
    write(&workspace.join("docs/HEAD"), "a heading\n");
    write(&upper.join("stores/vendor/index"), "x");
    write(&upper.join("stores/vendor/objects/ab/cd"), "x");
    write(&upper.join("stores/vendor/refs/remotes/origin/main"), "x");
    write(&upper.join("docs/config"), "x");
    write(&upper.join("app/config/settings.py"), "x");
    apply(&upper, &workspace, &[]).unwrap();
    assert!(workspace.join("stores/vendor/index").is_file());
    assert!(workspace.join("docs/config").is_file());
}

// The protection stands on the `HEAD` rule: with `HEAD` gone, a later run
// would no longer see a Git folder and could rewrite its config.
#[test]
fn a_git_folder_head_cannot_be_rewritten() {
    let (workspace, upper) = layers("head-rewrite");
    let head = workspace.join("stores/vendor/HEAD");
    write(&head, "ref: refs/heads/main\n");
    write(&upper.join("stores/vendor/HEAD"), "not a repository\n");
    assert!(apply(&upper, &workspace, &[]).is_err());
    assert_eq!(fs::read_to_string(&head).unwrap(), "ref: refs/heads/main\n");
}

// Removing and renaming away both reach the upper layer as a whiteout, and a
// renamed `HEAD` also as a new file.
#[cfg(target_os = "linux")]
#[test]
fn a_git_folder_head_cannot_be_removed_or_renamed_away() {
    use nix::sys::stat::{mknod, Mode, SFlag};
    for (name, renamed) in [
        ("removed", None),
        ("renamed", Some("stores/vendor/HEAD.old")),
    ] {
        let (workspace, upper) = layers(name);
        let head = workspace.join("stores/vendor/HEAD");
        write(&head, "ref: refs/heads/main\n");
        fs::create_dir_all(upper.join("stores/vendor")).unwrap();
        let gone = upper.join("stores/vendor/HEAD");
        mknod(&gone, SFlag::S_IFCHR, Mode::from_bits_truncate(0o600), 0).unwrap();
        if let Some(new) = renamed {
            write(&upper.join(new), "ref: refs/heads/main\n");
        }
        assert!(apply(&upper, &workspace, &[]).is_err(), "{name}");
        assert!(head.is_file(), "{name}");
        assert!(!workspace.join("stores/vendor/HEAD.old").exists(), "{name}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn removing_the_folder_above_a_git_folder_is_denied() {
    use nix::sys::stat::{mknod, Mode, SFlag};
    let (workspace, upper) = layers("removal");
    write(
        &workspace.join("stores/vendor/HEAD"),
        "ref: refs/heads/main\n",
    );
    write(&workspace.join("stores/vendor/config"), "x");
    // A 0/0 character device is the overlay whiteout.
    mknod(
        &upper.join("stores"),
        SFlag::S_IFCHR,
        Mode::from_bits_truncate(0o600),
        0,
    )
    .unwrap();
    assert!(apply(&upper, &workspace, &[]).is_err());
    assert!(workspace.join("stores/vendor/config").is_file());
}

#[test]
fn the_walk_keeps_pointer_folders_and_git_folders() {
    let (workspace, _) = layers("walk");
    let mut found = Found::default();
    write(&workspace.join("store/HEAD"), "ref: refs/heads/main\n");
    write(&workspace.join("sub/.git/HEAD"), "ref: refs/heads/main\n");
    for relative in ["store/HEAD", "sub/.git/HEAD", "vendor/.git"] {
        found.visit(&workspace.join(relative), relative);
    }
    assert_eq!(found.git_folders, BTreeSet::from([workspace.join("store")]));
    assert_eq!(
        found.pointer_holders,
        BTreeSet::from([workspace.join("vendor")])
    );
}

#[test]
fn a_link_into_git_data_is_not_applied() {
    for (index, path) in [
        ".git/logs/HEAD",
        ".git/logs/refs/heads/main",
        ".git/COMMIT_EDITMSG",
        "sub/.git/ORIG_HEAD",
        "stores/vendor/logs/HEAD",
        "stores/vendor/refs/heads/main",
    ]
    .iter()
    .enumerate()
    {
        let (workspace, upper) = layers(&format!("link-{index}"));
        write(
            &workspace.join("stores/vendor/HEAD"),
            "ref: refs/heads/main\n",
        );
        write(&upper.join("ok.txt"), "x");
        fs::create_dir_all(upper.join(path).parent().unwrap()).unwrap();
        fs::create_dir_all(workspace.join(path).parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("/nonexistent", upper.join(path)).unwrap();
        assert!(apply(&upper, &workspace, &[]).is_err(), "{path}");
        assert!(!workspace.join("ok.txt").exists(), "{path}");
    }
    let (workspace, upper) = layers("link-outside");
    std::os::unix::fs::symlink("/nonexistent", upper.join("current")).unwrap();
    apply(&upper, &workspace, &[]).unwrap();
}
