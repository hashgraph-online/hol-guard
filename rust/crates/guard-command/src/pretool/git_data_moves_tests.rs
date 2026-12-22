use super::keeps_review;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

fn workspace(name: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("guard-gdm-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let root = base.join("ws");
    for folder in [
        ".git/refs/heads",
        "sub/.git/refs",
        "store.git/refs",
        "notes",
    ] {
        fs::create_dir_all(root.join(folder)).unwrap();
    }
    for head in [".git/HEAD", "sub/.git/HEAD", "store.git/HEAD"] {
        fs::write(root.join(head), "ref: refs/heads/main\n").unwrap();
    }
    symlink(".git/refs", root.join("shortcut")).unwrap();
    root.canonicalize().unwrap()
}

fn keeps(command: &str, root: &Path) -> bool {
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .unwrap();
    keeps_review(&model, root, root)
}

#[test]
fn a_move_into_git_data_keeps_its_review() {
    let root = workspace("into");
    for command in [
        "mv notes .git/refs/heads/notes",
        "mv notes .git",
        "mv -n notes .git/refs",
        "mv notes .GIT/refs/",
        "mv -t .git/refs notes",
        "mv -vt .git/refs notes",
        "mv --target-directory=.git/refs notes",
        "mv --target .git/refs notes",
        "mv notes sub/.git/refs/",
        "mv notes shortcut/heads",
        "mv notes store.git/refs/",
        "mv notes ./sub/../.git/refs/",
        "mv notes .gi?/refs",
        "mv notes .git/refs > moved.log",
        "cp -R notes .git/refs/heads/",
        "cp -R notes .git/refs -S .old",
        "rsync -a notes/ .git/refs/heads/",
        "ditto notes .git/refs/notes",
        "install -m 644 notes/a .git/info/",
        "ln -s ../notes .git/refs/heads/notes",
        "cd .git && mv ../notes refs/",
        "cd .git/refs && ln -s ../../notes",
        "cd store.git && mv ../notes refs/",
        "sh -c 'mv notes .git/refs/'",
        "sh -c 'cd .git && mv ../notes refs/'",
        "env mv notes .git/refs/",
        "echo notes | xargs -I{} mv {} .git/refs/",
        "find notes -name part -exec mv {} .git/refs/ \\;",
        "G=.git; mv notes $G/refs/",
    ] {
        assert!(keeps(command, &root), "{command}");
    }
    let _ = fs::remove_dir_all(root.parent().unwrap());
}

#[test]
fn an_ordinary_move_changes_nothing() {
    let root = workspace("quiet");
    for command in [
        "mv notes records",
        "mv -n notes sub/",
        "mv notes .github/",
        "mv notes old.git-notes",
        "cp .git/config notes/config.txt",
        "cp -t notes .git/HEAD",
        "rsync -at .git/refs/ notes/refs/",
        "cp -R notes \"$OUT\"",
        "mv notes/* sub/",
        "mv .gitignore \"$OUT\"",
        "ln -s notes latest",
        "cd sub && mv ../notes records",
        "sh -c 'mv notes records'",
        "find notes -name part -exec cp {} records \\;",
        "grep -rn mv .git/config",
        "echo mv notes .git",
        "git status",
        "pytest -q",
    ] {
        assert!(!keeps(command, &root), "{command}");
    }
    let _ = fs::remove_dir_all(root.parent().unwrap());
}

/// Work trees kept inside their bare repository's own folder.
#[test]
fn a_work_tree_beside_a_bare_repository_is_no_git_data() {
    let root = workspace("beside");
    let tree = root.join("store.git/main");
    fs::create_dir_all(tree.join("notes")).unwrap();
    fs::write(tree.join(".git"), "gitdir: ../worktrees/main\n").unwrap();
    assert!(!keeps("mv notes records", &tree));
    assert!(keeps("mv notes ../refs/", &tree));
    let _ = fs::remove_dir_all(root.parent().unwrap());
}

/// A workspace whose hooks run from `tools/checks`.
fn hooked(name: &str) -> PathBuf {
    let root = workspace(name);
    for folder in ["tools/checks", "tools/other", "chart"] {
        fs::create_dir_all(root.join(folder)).unwrap();
    }
    fs::write(root.join("tools/checks/pre-commit"), "exit 1\n").unwrap();
    fs::write(
        root.join(".git/config"),
        "[core]\n\tbare = false\n\thooksPath = tools/checks\n",
    )
    .unwrap();
    symlink("tools", root.join("kit")).unwrap();
    root
}

#[test]
fn a_move_that_takes_the_hooks_away_keeps_its_review() {
    let root = hooked("taken");
    let from_root = root.join("tools/checks");
    let absolute = format!("mv {} spare", from_root.display());
    for command in [
        "mv tools/checks spare",
        "mv ./tools/checks/ spare",
        "mv tools spare",
        "mv -t notes tools",
        "mv notes tools chart",
        "mv kit/checks spare",
        "mv tools/checks/pre-commit spare",
        "mv tools/c* spare",
        "mv t?ols spare",
        "mv * ../elsewhere",
        "mv {tools,notes} chart",
        "cd tools && mv checks spare",
        "caffeinate mv tools/checks spare",
        "caffeinate -i mv tools spare",
        "nice -n 5 mv tools spare",
        "sh -c 'mv tools/checks spare'",
        "caffeinate sh -c 'cd tools && mv checks spare'",
        "find tools -name 'check*' -exec mv {} spare \\;",
        "F=tools/checks; mv $F spare",
        "git mv tools/checks spare",
        "git -C tools mv checks spare",
        "caffeinate git mv tools spare",
        "mv .git spare",
        &absolute,
    ] {
        assert!(keeps(command, &root), "{command}");
    }
    let _ = fs::remove_dir_all(root.parent().unwrap());
}

#[test]
fn a_move_beside_the_hooks_changes_nothing() {
    let root = hooked("beside-hooks");
    for command in [
        "mv tools/other spare",
        "mv chart spare",
        "mv ch* spare",
        "mv tools/o* spare",
        "mv absent spare",
        "caffeinate mv notes spare",
        "find notes -name part -exec mv {} records \\;",
        "F=notes; mv $F spare",
        "git mv notes spare",
        "git -C tools mv other spare",
        "cp -R tools/checks spare",
        "ls tools/checks",
    ] {
        assert!(!keeps(command, &root), "{command}");
    }
    let _ = fs::remove_dir_all(root.parent().unwrap());
}
