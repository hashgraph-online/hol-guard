use super::*;
use std::fs;

struct Tree(tempfile::TempDir);

impl Tree {
    /// A workspace with its own repository, a nested one, one a pointer file
    /// leads to, a bare one, and an ordinary folder.
    fn new() -> (Self, PathBuf) {
        let tree = Self(tempfile::tempdir().unwrap());
        let workspace = fs::canonicalize(tree.0.path()).unwrap().join("storefront");
        for folder in [".git", "parts/cart/.git", "mirror", "parts/data"] {
            fs::create_dir_all(workspace.join(folder).join("objects")).unwrap();
            fs::write(
                workspace.join(folder).join("HEAD"),
                "ref: refs/heads/main\n",
            )
            .unwrap();
            fs::write(workspace.join(folder).join("config"), "[core]\n").unwrap();
        }
        fs::create_dir_all(workspace.join("parts/linked")).unwrap();
        fs::write(workspace.join("parts/linked/.git"), "gitdir: ../data\n").unwrap();
        fs::create_dir_all(workspace.join("notes")).unwrap();
        (tree, workspace)
    }
}

fn plan(workspace: &Path, private: &Path, executables: &[&str]) -> Input {
    Input {
        profile_version: "pytest-restricted-v1".into(),
        workspace: workspace.to_path_buf(),
        cwd: workspace.to_path_buf(),
        private_root: private.to_path_buf(),
        allowed_executables: executables.iter().map(PathBuf::from).collect(),
        backend_executable: "/usr/bin/bwrap".into(),
        command: vec!["pytest".into()],
        ..Input::default()
    }
}

/// Whether a path-only write denial in `rules` covers `path`.
fn refused(rules: &[String], path: &Path) -> bool {
    let path = path.to_str().unwrap();
    rules
        .iter()
        .filter_map(|rule| rule.strip_prefix("(deny file-write* ("))
        .any(|rule| match rule.split_once(' ').unwrap() {
            ("literal", rest) => rest == format!("\"{path}\"))"),
            ("regex", rest) => {
                let pattern: String =
                    serde_json::from_str(rest.strip_suffix("))").unwrap()).unwrap();
                regex::Regex::new(&pattern).unwrap().is_match(path)
            }
            other => panic!("unexpected rule {other:?}"),
        })
}

#[test]
fn macos_refuses_what_host_git_runs_and_keeps_ordinary_writes() {
    let (_tree, workspace) = Tree::new();
    let rules = macos_rules(&workspace).unwrap();
    for name in [
        "",
        ".git",
        ".git/config",
        ".GIT/hooks/pre-commit",
        "parts",
        "parts/cart",
        "parts/cart/.git/hooks",
        "parts/linked",
        "parts/linked/.git",
        "parts/data",
        "parts/data/config",
        "mirror",
        "mirror/hooks/pre-commit",
        "new/.git",
    ] {
        let path = if name.is_empty() {
            workspace.clone()
        } else {
            workspace.join(name)
        };
        assert!(refused(&rules, &path), "{name}");
    }
    for name in [
        ".git/index.lock",
        ".git/objects/ab",
        ".gitignore",
        "notes",
        "notes/a.txt",
        "parts/cart/a.py",
        "new",
    ] {
        assert!(!refused(&rules, &workspace.join(name)), "{name}");
    }
}

#[test]
fn only_the_writable_run_gets_the_rules() {
    let (tree, workspace) = Tree::new();
    let private = tree.0.path().join("private");
    let mut input = plan(&workspace, &private, &["/usr/bin/true"]);
    let own = format!("(deny file-write* (literal \"{}\"))", workspace.display());
    assert!(macos_profile(&input).unwrap().contains(&own));
    input.profile_version = "pytest-readonly-v2".into();
    assert!(!macos_profile(&input).unwrap().contains(&own));
}

#[test]
fn linux_mounts_every_git_folder_read_only_over_the_workspace() {
    let (tree, workspace) = Tree::new();
    let private = fs::canonicalize(tree.0.path()).unwrap().join("private");
    std::os::unix::fs::symlink("data", workspace.join("parts/.git")).unwrap();
    let argv = bubblewrap_argv(&plan(&workspace, &private, &["/usr/bin/true"])).unwrap();
    let at = |words: &[&str]| {
        argv.windows(words.len())
            .position(|window| window == words)
            .unwrap_or_else(|| panic!("{words:?} in {argv:?}"))
    };
    let whole = workspace.to_str().unwrap();
    let private = private.to_str().unwrap();
    let (first, last) = (
        at(&["--bind", whole, whole]),
        at(&["--dir", private, "--bind", private, private]),
    );
    for name in [
        ".git",
        "mirror",
        "parts/cart/.git",
        "parts/data",
        "parts/linked/.git",
    ] {
        let path = workspace.join(name);
        let path = path.to_str().unwrap();
        let mount = at(&["--ro-bind", path, path]);
        assert!(first < mount && mount < last, "{name}");
    }
    // A mount cannot be made on a link; its folder is mounted itself.
    let link = workspace.join("parts/.git");
    assert!(!argv.contains(&link.to_str().unwrap().to_owned()));
}

#[test]
fn a_workspace_without_a_repository_gets_no_mounts() {
    let root = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(root.path()).unwrap();
    fs::write(workspace.join("a.py"), "").unwrap();
    assert!(linux_read_only(&workspace).unwrap().is_empty());
    assert!(linux_read_only(&workspace.join("absent"))
        .unwrap()
        .is_empty());
}

/// `count` repositories in folders of their own.
fn repositories(count: usize) -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(root.path()).unwrap();
    for index in 0..count {
        let git = workspace.join(format!("{index}/.git"));
        fs::create_dir_all(&git).unwrap();
        fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    }
    (root, workspace)
}

fn removes_no_folder(rules: &[String]) -> bool {
    rules
        .iter()
        .any(|rule| rule.starts_with("(deny file-write-unlink (require-all (vnode-type DIRECTORY)"))
}

#[test]
fn macos_lists_repositories_up_to_the_cap_and_none_above_it() {
    for (count, listed) in [(MAX_LISTED, true), (MAX_LISTED + 1, false)] {
        let (_root, workspace) = repositories(count);
        let rules = macos_rules(&workspace).unwrap();
        for name in ["0/.git/config", "0/.git", "7/.git/hooks/pre-commit"] {
            assert!(refused(&rules, &workspace.join(name)), "{count} {name}");
        }
        let last = workspace.join((count - 1).to_string());
        assert!(refused(&rules, &last.join(".git/config")), "{count}");
        // The folder above one keeps its place by name, or as any folder does.
        assert_eq!(refused(&rules, &last), listed, "{count}");
        assert_eq!(removes_no_folder(&rules), !listed, "{count}");
        // The broader rules refuse these names everywhere.
        for name in ["app/hooks/a.py", "app/config"] {
            assert_eq!(refused(&rules, &workspace.join(name)), !listed, "{name}");
        }
        assert!(!refused(&rules, &workspace.join("app/a.py")), "{count}");
        let size: usize = rules.iter().map(String::len).sum();
        assert!(size < 400 * 1024, "{count}: {size}");
    }
}

#[test]
fn a_search_that_cannot_finish_still_protects_what_it_did_not_reach() {
    let (_tree, workspace) = Tree::new();
    let rules = macos_rules_within(&workspace, (1, LIMITS.1)).unwrap();
    for name in ["", ".git/config", "parts/cart/.git", "mirror/config"] {
        let path = workspace.join(name);
        let path = if name.is_empty() { &workspace } else { &path };
        assert!(refused(&rules, path), "{name}");
    }
    assert!(removes_no_folder(&rules));
    assert!(!refused(&rules, &workspace.join("notes/a.txt")));
    assert_eq!(
        linux_read_only_within(&workspace, (1, LIMITS.1), MAX_MOUNTS).unwrap(),
        std::slice::from_ref(&workspace)
    );
}

#[test]
fn a_folder_that_cannot_be_read_is_protected_and_the_rest_stays_ordinary() {
    use std::os::unix::fs::PermissionsExt;
    let (_tree, workspace) = Tree::new();
    let closed = workspace.join("notes/closed");
    fs::create_dir(&closed).unwrap();
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
    // The superuser reads it all the same.
    let readable = fs::read_dir(&closed).is_ok();
    let rules = macos_rules(&workspace).unwrap();
    let mounts = linux_read_only(&workspace).unwrap();
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).unwrap();
    if readable {
        return;
    }
    assert!(mounts.contains(&closed) && mounts.contains(&workspace.join(".git")));
    for name in ["notes/closed", "notes", "notes/closed/mirror/config"] {
        assert!(refused(&rules, &workspace.join(name)), "{name}");
    }
    for name in ["notes/config", "app/hooks/a.py", "notes/closed/a.txt"] {
        assert!(!refused(&rules, &workspace.join(name)), "{name}");
    }
}

#[test]
fn linux_mounts_the_folder_above_when_there_are_too_many_to_mount() {
    let (_root, workspace) = repositories(5);
    let every = linux_read_only_within(&workspace, LIMITS, 5).unwrap();
    assert_eq!(every.len(), 5);
    assert!(every.iter().all(|path| path.ends_with(".git")));
    // One level up there are as many, and then only the workspace is left.
    assert_eq!(
        linux_read_only_within(&workspace, LIMITS, 4).unwrap(),
        std::slice::from_ref(&workspace)
    );
}

/// The rules hold in the real sandbox, where a test's own writes still work.
#[cfg(target_os = "macos")]
#[test]
fn a_boxed_run_cannot_change_what_host_git_runs() {
    let (tree, workspace) = Tree::new();
    let private = fs::canonicalize(tree.0.path()).unwrap().join("private");
    fs::create_dir(&private).unwrap();
    let input = plan(
        &workspace,
        &private,
        &["/bin/bash", "/bin/mv", "/bin/mkdir"],
    );
    let profile = macos_profile(&input).unwrap();
    let boxed = |script: &str| {
        let ran = std::process::Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&profile)
            .args(["/bin/bash", "-c", script])
            .current_dir(&workspace)
            .env_clear()
            .env("P", &private)
            .output()
            .unwrap();
        eprintln!("{script}: {}", String::from_utf8_lossy(&ran.stderr));
        ran.status.success()
    };
    for script in [
        "echo a > notes/a.txt",
        "echo a > .git/index.lock",
        "/bin/mkdir build && /bin/mv build dist",
        "/bin/mkdir -p \"$P/made/.git/hooks\" && echo a > \"$P/made/.git/hooks/pre-commit\"",
    ] {
        assert!(boxed(script), "{script}");
    }
    for script in [
        "echo a > .git/config",
        "/bin/mkdir .git/hooks",
        "echo a > .GIT/config",
        "echo a > parts/data/config",
        "/bin/mv .git moved",
        "/bin/mv parts moved",
        "/bin/mv parts/cart moved",
        "/bin/mv \"$PWD\" \"$P/moved\"",
        "/bin/mkdir new && /bin/mkdir new/.git",
    ] {
        assert!(!boxed(script), "{script}");
    }
    assert_eq!(
        fs::read_to_string(workspace.join(".git/config")).unwrap(),
        "[core]\n"
    );
}

/// The rules that list no repository hold in the real sandbox too.
#[cfg(target_os = "macos")]
#[test]
fn a_boxed_run_cannot_change_a_repository_nobody_listed() {
    let (tree, workspace) = Tree::new();
    let private = fs::canonicalize(tree.0.path()).unwrap().join("private");
    fs::create_dir(&private).unwrap();
    let mut profile = "(version 1)\n(allow default)\n".to_owned();
    profile.push_str(
        &macos_rules_within(&workspace, (1, LIMITS.1))
            .unwrap()
            .join("\n"),
    );
    let boxed = |script: &str| {
        std::process::Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &profile, "/bin/bash", "-c", script])
            .current_dir(&workspace)
            .env_clear()
            .env("P", &private)
            .status()
            .unwrap()
            .success()
    };
    for script in [
        "echo a > notes/a.txt && /bin/mv notes/a.txt notes/b.txt && /bin/rm notes/b.txt",
        "echo a > .git/index.lock",
        "/bin/mkdir pytest-cache-files-x && /bin/mv pytest-cache-files-x .pytest_cache",
    ] {
        assert!(boxed(script), "{script}");
    }
    for script in [
        "echo a > mirror/config",
        "/bin/mkdir parts/data/hooks",
        "/bin/mv mirror moved",
        "/bin/mv parts/cart \"$P/cart\"",
        "/bin/mv parts/linked pytest-cache-files-y",
        "/bin/mkdir new && /bin/mkdir new/.git",
    ] {
        assert!(!boxed(script), "{script}");
    }
}
