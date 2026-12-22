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

#[test]
fn too_many_repositories_refuse_the_run_and_say_why() {
    let root = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(root.path()).unwrap();
    for index in 0..=MAX_GIT_PATHS {
        let git = workspace.join(format!("{index}/.git"));
        fs::create_dir_all(&git).unwrap();
        fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    }
    let error = linux_read_only(&workspace).unwrap_err().to_string();
    assert!(error.contains("--read-only-workspace"), "{error}");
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
