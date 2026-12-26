use super::*;
use std::process::Command;

pub(super) fn root(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("guard-wl-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for directory in ["ws", "private", "overlay/upper", "overlay/work"] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    root.canonicalize().unwrap()
}

pub(super) fn input(root: &Path, command: &[&str]) -> Input {
    Input {
        // Any root-owned system executable stands in for bubblewrap here.
        backend_executable: PathBuf::from("/bin/sh"),
        workspace: root.join("ws"),
        private_root: root.join("private"),
        upper: root.join("overlay/upper"),
        work: root.join("overlay/work"),
        exec_roots: vec![root.join("ws/.venv"), PathBuf::from("/opt/tool")],
        read_files: Vec::new(),
        command: command.iter().map(|value| (*value).to_owned()).collect(),
        linked_git: None,
        shared_upper: None,
        shared_work: None,
        broker: None,
        _search_path: String::new(),
        home: None,
        guard_home: None,
        session_reads: Vec::new(),
        approved_reads: Vec::new(),
        session_tmp: None,
        scratch_root: None,
        derive_roots: false,
        pinned: Vec::new(),
        pin_check: None,
    }
}

fn after(argv: &[String], flag: &str, value: &str) -> bool {
    argv.windows(2)
        .any(|pair| pair[0] == flag && pair[1] == value)
}

#[test]
fn the_workspace_is_an_overlay_with_credentials_hidden() {
    let root = root("argv");
    let ws = root.join("ws");
    std::fs::write(ws.join(".env"), "SECRET=1").unwrap();
    std::fs::create_dir_all(ws.join("app/.ssh")).unwrap();
    std::fs::write(ws.join("app/.ssh/id_rsa"), "key").unwrap();
    std::fs::write(ws.join("app/main.py"), "").unwrap();
    let argv = workspace_argv(&input(&root, &["/bin/sh", "-c", "make"])).unwrap();
    let ws_text = ws.to_string_lossy().into_owned();
    for flag in ["--unshare-all", "--die-with-parent", "--new-session"] {
        assert!(argv.iter().any(|value| value == flag), "{flag}");
    }
    assert!(after(&argv, "--overlay-src", &ws_text));
    assert!(after(&argv, "--ro-bind", "/dev/null"));
    assert!(after(&argv, "/dev/null", &format!("{ws_text}/.env")));
    assert!(after(&argv, "--tmpfs", &format!("{ws_text}/app/.ssh")));
    assert!(after(&argv, "--remount-ro", &format!("{ws_text}/app/.ssh")));
    assert!(!argv.iter().any(|value| value.ends_with("id_rsa")));
    // An exec root inside the workspace would shadow the overlay.
    assert!(!argv.iter().any(|value| value.ends_with("/ws/.venv")));
    assert!(after(&argv, "--ro-bind-try", "/opt/tool"));
    assert_eq!(&argv[argv.len() - 4..], ["--", "/bin/sh", "-c", "make"]);
    let overlay = argv.iter().position(|value| value == "--overlay").unwrap();
    let mask = argv.iter().position(|value| value == "/dev/null").unwrap();
    assert!(overlay < mask, "masks mount over the overlay");
}

#[test]
fn a_credential_inside_a_granted_package_tree_is_hidden_too() {
    // A dependency tree is granted whole, so the rest of it comes with the
    // tool directory that earned the grant. What it holds is withheld the
    // way the workspace's own credentials are.
    let root = root("package-tree");
    let tree = root.join("node_modules");
    let package = tree.join("harness-cli");
    std::fs::create_dir_all(package.join(".ssh")).unwrap();
    std::fs::write(package.join(".npmrc"), "//registry/:_authToken=x").unwrap();
    std::fs::write(tree.join(".env"), "TOKEN=1").unwrap();
    std::fs::write(package.join("index.js"), "").unwrap();
    let mut request = input(&root, &["/bin/sh", "-c", "true"]);
    request.exec_roots = vec![tree.clone(), PathBuf::from("/opt/tool")];
    let argv = workspace_argv(&request).unwrap();
    let text = |path: PathBuf| path.to_string_lossy().into_owned();
    assert!(after(&argv, "--ro-bind-try", &text(tree.clone())));
    assert!(after(&argv, "/dev/null", &text(package.join(".npmrc"))));
    assert!(after(&argv, "/dev/null", &text(tree.join(".env"))));
    assert!(after(&argv, "--tmpfs", &text(package.join(".ssh"))));
    assert!(!argv.iter().any(|value| value.ends_with("index.js")));
    // The grant is still read-only, and the masks mount over it.
    let bound = argv
        .windows(2)
        .position(|pair| pair[0] == "--ro-bind-try" && pair[1] == text(tree.clone()))
        .unwrap();
    let masked = argv
        .windows(2)
        .position(|pair| pair[1] == text(package.join(".npmrc")))
        .unwrap();
    assert!(bound < masked, "{argv:?}");
    // A narrow tool directory grant names no tree and is not walked.
    let tools = root.join("tools/bin");
    std::fs::create_dir_all(&tools).unwrap();
    std::fs::write(tools.join(".npmrc"), "x").unwrap();
    request.exec_roots = vec![tools.clone()];
    let argv = workspace_argv(&request).unwrap();
    assert!(!argv.iter().any(|value| value.ends_with("tools/bin/.npmrc")));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_directory_of_a_granted_tree_that_cannot_be_listed_is_hidden_not_refused() {
    // An installed package may hold a directory this account cannot list.
    // Refusing the launch over it would hand back the review the grant
    // removes, so the directory is hidden whole and the run goes ahead.
    if nix::unistd::geteuid().is_root() {
        // Root lists a directory whatever its mode says.
        return;
    }
    let root = root("tree-unreadable");
    let tree = root.join("node_modules");
    let closed = tree.join("harness-cli/fixtures");
    std::fs::create_dir_all(&closed).unwrap();
    std::fs::write(closed.join("signing.key"), "x").unwrap();
    std::fs::write(tree.join(".npmrc"), "//registry/:_authToken=x").unwrap();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    let mut request = input(&root, &["/bin/sh", "-c", "true"]);
    request.exec_roots = vec![tree.clone()];
    let argv = workspace_argv(&request).unwrap();
    let text = |path: PathBuf| path.to_string_lossy().into_owned();
    assert!(after(&argv, "--tmpfs", &text(closed.clone())));
    // What the walk could read is still named file by file.
    assert!(after(&argv, "/dev/null", &text(tree.join(".npmrc"))));
    // Nothing is mounted under the hidden directory, which would fail bwrap.
    assert!(!argv.iter().any(|value| value.ends_with("signing.key")));
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn hidden_directories_count_against_the_mask_budget_too() {
    // Hiding a directory mounts over it, so a tree full of directories that
    // cannot be listed reaches the same cap a tree full of credentials does.
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let root = root("tree-hidden-budget");
    let tree = root.join("node_modules/harness-cli");
    std::fs::create_dir_all(&tree).unwrap();
    let closed: Vec<PathBuf> = (0..=MAX_MASKS)
        .map(|n| tree.join(format!("f{n}")))
        .collect();
    for directory in &closed {
        std::fs::create_dir(directory).unwrap();
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    let mut request = input(&root, &["/bin/sh", "-c", "true"]);
    request.exec_roots = vec![root.join("node_modules")];
    let error = workspace_argv(&request).unwrap_err();
    assert_eq!(error.reason_code, PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE);
    assert!(error.message.contains("package tree"), "{}", error.message);
    for directory in &closed {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_tree_holding_more_credentials_than_the_budget_refuses_the_launch() {
    // The masks are mount arguments, so their number is capped. A tree past
    // the cap is refused with a reason of its own rather than bound with the
    // credentials it holds left readable.
    let root = root("tree-budget");
    let tree = root.join("node_modules/harness-cli");
    std::fs::create_dir_all(&tree).unwrap();
    for index in 0..=MAX_MASKS {
        std::fs::write(tree.join(format!("package-{index}.key")), "x").unwrap();
    }
    let mut request = input(&root, &["/bin/sh", "-c", "true"]);
    request.exec_roots = vec![root.join("node_modules")];
    let error = workspace_argv(&request).unwrap_err();
    assert_eq!(error.reason_code, PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE);
    assert!(error.message.contains("package tree"), "{}", error.message);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_script_outside_the_workspace_is_bound_read_only_as_that_one_file() {
    let root = root("script");
    std::fs::create_dir_all(root.join("scratch")).unwrap();
    let script = root.join("scratch/check.py");
    std::fs::write(&script, "print(1)\n").unwrap();
    let script_text = script.to_string_lossy().into_owned();
    let mut request = input(&root, &["/bin/sh", "-c", "python3 check.py"]);
    request.read_files = vec![script.clone()];
    let argv = workspace_argv(&request).unwrap();
    assert!(after(&argv, "--ro-bind", &script_text));
    assert!(after(&argv, &script_text, &script_text));
    assert!(!argv
        .iter()
        .any(|value| value == root.join("scratch").to_str().unwrap()));
    let directory = root.join("scratch");
    let link = root.join("scratch/link.py");
    std::os::unix::fs::symlink(&script, &link).unwrap();
    for refused in [
        directory,
        link,
        root.join("ws/inside.py"),
        root.join("scratch/missing.py"),
        PathBuf::from("check.py"),
    ] {
        let mut request = input(&root, &["true"]);
        request.read_files = vec![refused.clone()];
        assert!(workspace_argv(&request).is_err(), "{}", refused.display());
    }
}

#[test]
fn layers_must_be_outside_the_workspace() {
    let root = root("layers");
    let mut request = input(&root, &["true"]);
    request.upper = root.join("ws/upper");
    assert!(workspace_argv(&request).is_err());
    let mut request = input(&root, &["true"]);
    request.work = root.join("private/work");
    assert!(workspace_argv(&request).is_err());
    let mut request = input(&root, &["true"]);
    request.command.clear();
    assert!(workspace_argv(&request).is_err());
    let mut request = input(&root, &["true"]);
    request.backend_executable = root.join("ws");
    assert!(workspace_argv(&request).is_err());
}

#[test]
fn the_sandbox_confines_a_real_run_when_available() {
    if !available() {
        return;
    }
    let root = root("live");
    let ws = root.join("ws");
    std::fs::write(ws.join(".env"), "SECRET=1").unwrap();
    std::fs::write(ws.join("keep.txt"), "kept").unwrap();
    let (_, bwrap) = select_backend("linux", None, "/usr/bin:/bin").unwrap();
    let mut request = input(
        &root,
        &[
            "/bin/sh",
            "-c",
            &format!(
                "echo built > out.txt; rm keep.txt; cat .env; echo x > {}",
                root.join("escape").display()
            ),
        ],
    );
    request.backend_executable = bwrap;
    let argv = workspace_argv(&request).unwrap();
    let output = Command::new(&argv[0]).args(&argv[1..]).output().unwrap();
    assert!(!String::from_utf8_lossy(&output.stdout).contains("SECRET"));
    assert_eq!(
        std::fs::read_to_string(ws.join("keep.txt")).unwrap(),
        "kept"
    );
    super::super::workspace_overlay::apply(&request.upper, &ws, &[]).unwrap();
    assert_eq!(
        std::fs::read_to_string(ws.join("out.txt")).unwrap(),
        "built\n"
    );
    assert!(!ws.join("keep.txt").exists());
    assert!(!root.join("escape").exists());
    super::remove_overlay_root(&root.join("overlay"));
}

#[test]
fn a_linked_worktree_reads_its_checkout_and_overlays_the_shared_git() {
    let root = root("linked");
    let main = root.join("main");
    std::fs::create_dir_all(main.join(".git/worktrees/ws")).unwrap();
    std::fs::create_dir_all(root.join("shared/upper")).unwrap();
    std::fs::create_dir_all(root.join("shared/work")).unwrap();
    std::fs::write(main.join(".env"), "SECRET=1").unwrap();
    let mut request = input(&root, &["/bin/sh", "-c", "git commit -m x"]);
    request.linked_git = Some(super::super::workspace_linked::LinkedGit {
        common: main.join(".git"),
        admin: main.join(".git/worktrees/ws"),
    });
    request.shared_upper = Some(root.join("shared/upper"));
    request.shared_work = Some(root.join("shared/work"));
    let argv = workspace_argv(&request).unwrap();
    let text = |path: PathBuf| path.to_string_lossy().into_owned();
    let position = |flag: &str, value: String| {
        argv.windows(2)
            .position(|pair| pair[0] == flag && pair[1] == value)
            .unwrap()
    };
    let checkout = position("--ro-bind", text(main.clone()));
    let shared = position("--overlay-src", text(main.join(".git")));
    let workspace = position("--overlay-src", text(root.join("ws")));
    assert!(checkout < shared && shared < workspace, "{argv:?}");
    assert!(
        after(&argv, "/dev/null", &text(main.join(".env"))),
        "{argv:?}"
    );
    // All three are required, and the layers stay apart from the run's own.
    request.shared_work = None;
    assert!(workspace_argv(&request).is_err());
    request.shared_work = Some(root.join("overlay/upper/work"));
    assert!(workspace_argv(&request).is_err());
    request.shared_work = Some(root.join("main/work"));
    assert!(workspace_argv(&request).is_err());
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn a_committed_key_named_page_is_bound_over_itself_read_only() {
    use crate::pretool::search_scope_tracked::sandbox_documents_tests::{populate, HIDDEN, PAGE};
    let root = root("documents");
    let ws = root.join("ws");
    populate(&ws);
    let argv = workspace_argv(&input(&root, &["/bin/sh", "-c", "rg TODO"])).unwrap();
    let page = ws.join(PAGE).to_string_lossy().into_owned();
    let bind = argv
        .windows(3)
        .position(|triple| triple == ["--ro-bind", page.as_str(), page.as_str()])
        .expect("the committed page is bound over itself");
    assert!(!after(&argv, "/dev/null", &page));
    let overlay = argv.iter().position(|value| value == "--overlay").unwrap();
    let last_mask = argv.iter().rposition(|value| value == "/dev/null").unwrap();
    assert!(
        overlay < bind && last_mask < bind,
        "the page mounts over the overlay"
    );
    // The walk masks files, not links; the committed link reaches only the
    // page itself.
    for name in HIDDEN.into_iter().filter(|name| *name != HIDDEN[2]) {
        let path = ws.join(name).to_string_lossy().into_owned();
        assert!(after(&argv, "/dev/null", &path), "{name} stays hidden");
    }
    assert_eq!(
        argv.iter().filter(|value| value.as_str() == page).count(),
        2,
        "only the page's own bind names it"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_declared_sibling_checkout_is_bound_read_only_with_its_credentials_hidden() {
    let root = root("derived");
    let lib = root.join("lib");
    std::fs::create_dir_all(lib.join("src")).unwrap();
    std::fs::write(lib.join(".env"), "TOKEN=1").unwrap();
    std::fs::write(lib.join("Cargo.toml"), "[package]\nname = \"lib\"\n").unwrap();
    std::fs::write(
        root.join("ws/Cargo.toml"),
        "[dependencies]\nlib = { path = \"../lib\" }\n",
    )
    .unwrap();
    let mut request = input(&root, &["/bin/sh", "-c", "cargo build"]);
    let lib_text = lib.to_string_lossy().into_owned();
    let off = workspace_argv(&request).unwrap();
    assert!(
        !off.contains(&lib_text),
        "without contained entry no root is derived"
    );
    request.derive_roots = true;
    let argv = workspace_argv(&request).unwrap();
    assert!(after(&argv, "--ro-bind", &lib_text));
    assert!(after(&argv, &lib_text, &lib_text));
    assert!(after(&argv, "/dev/null", &format!("{lib_text}/.env")));
    let bind = argv.iter().position(|value| *value == lib_text).unwrap();
    let mask = argv
        .iter()
        .position(|value| *value == format!("{lib_text}/.env"))
        .unwrap();
    assert!(bind < mask, "the mask mounts over the derived root");
}

#[test]
fn a_path_the_users_prompt_named_is_bound_read_only_and_a_hidden_one_is_not() {
    let root = root("prompted");
    let data = root.join("data");
    std::fs::create_dir_all(data.join("run-1")).unwrap();
    std::fs::create_dir_all(root.join(".settings")).unwrap();
    std::fs::write(data.join("report.csv"), "a,b\n").unwrap();
    std::fs::write(data.join("run-1/deploy.key"), "placeholder").unwrap();
    let mut request = input(&root, &["/bin/sh", "-c", "wc -l ../../data/report.csv"]);
    request.session_reads = vec![
        data.join("report.csv"),
        data.join("run-1"),
        root.join(".settings"),
        root.join("ws/src"),
    ];
    let argv = workspace_argv(&request).unwrap();
    for granted in [data.join("report.csv"), data.join("run-1")] {
        let text = granted.to_string_lossy().into_owned();
        assert!(after(&argv, "--ro-bind", &text), "{text}");
        assert!(!after(&argv, "--bind", &text), "{text}");
    }
    let key = format!("{}/deploy.key", data.join("run-1").display());
    assert!(after(&argv, "/dev/null", &key));
    let hidden = root.join(".settings").to_string_lossy().into_owned();
    assert!(!argv.contains(&hidden));
}

#[test]
fn an_allowed_folder_too_large_to_mount_fails_the_launch_and_a_prompted_one_is_left_out() {
    let root = root("allowed-large");
    let data = root.join("data");
    for index in 0..=MAX_MASKS {
        let run = data.join(format!("run-{index}"));
        std::fs::create_dir_all(&run).unwrap();
        std::fs::write(run.join("deploy.key"), "placeholder").unwrap();
    }
    let mut request = input(&root, &["/bin/sh", "-c", "ls ../../data"]);
    request.session_reads = vec![data.clone()];
    let argv = workspace_argv(&request).unwrap();
    assert!(!argv.contains(&data.to_string_lossy().into_owned()));
    request.approved_reads = vec![data];
    let refused = workspace_argv(&request).unwrap_err();
    assert_eq!(refused.reason_code, PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE);
}

#[test]
fn the_sessions_shared_temp_directory_is_bound_writable_and_a_foreign_one_refuses() {
    let root = root("session-tmp");
    let session = format!("linux-tmp-{}", std::process::id());
    let tmp = crate::contained_session_tmp::create("claude-code", &session).unwrap();
    let mut request = input(&root, &["/bin/sh", "-c", "echo ok > \"$TMPDIR/out\""]);
    request.session_tmp = Some(tmp.clone());
    let argv = workspace_argv(&request).unwrap();
    assert!(after(&argv, "--bind", &tmp.to_string_lossy()));
    request.session_tmp = Some(root.join("ws"));
    assert!(workspace_argv(&request).is_err());
    std::fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn a_guard_home_inside_the_workspace_is_hidden_whole() {
    let root = root("guard-home");
    let guard_home = root.join("ws/state/guard");
    std::fs::create_dir_all(&guard_home).unwrap();
    std::fs::write(guard_home.join(".env"), "TOKEN=1").unwrap();
    let mut request = input(&root, &["/bin/sh", "-c", "make"]);
    request.guard_home = Some(guard_home.clone());
    let argv = workspace_argv(&request).unwrap();
    let text = guard_home.to_string_lossy().into_owned();
    assert!(after(&argv, "--tmpfs", &text));
    assert!(after(&argv, "--remount-ro", &text));
    assert!(!argv.iter().any(|value| *value == format!("{text}/.env")));
}

#[test]
fn a_guard_home_that_is_the_workspace_refuses_the_launch() {
    let root = root("guard-home-is-ws");
    let mut request = input(&root, &["/bin/sh", "-c", "make"]);
    request.guard_home = Some(root.join("ws"));
    let refused = workspace_argv(&request).unwrap_err();
    assert_eq!(refused.reason_code, PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE);
}

#[cfg(unix)]
#[test]
fn many_credential_named_links_to_one_file_need_one_mask() {
    let root = root("cred-links-one");
    let ws = root.join("ws");
    std::fs::create_dir_all(ws.join("config")).unwrap();
    std::fs::write(ws.join("config/values.txt"), "").unwrap();
    for index in 0..=MAX_MASKS {
        std::fs::create_dir_all(ws.join(format!("app{index}"))).unwrap();
        std::os::unix::fs::symlink(
            ws.join("config/values.txt"),
            ws.join(format!("app{index}/.env")),
        )
        .unwrap();
    }
    let masks = credential_masks(&ws, Unreadable::Refuse).unwrap();
    assert_eq!(masks, vec![(ws.join("config/values.txt"), false)]);
}

#[cfg(unix)]
#[test]
fn a_credential_named_link_hides_the_file_it_reads_through_to() {
    let root = root("cred-link");
    let ws = root.join("ws");
    std::fs::create_dir_all(ws.join("config")).unwrap();
    std::fs::write(ws.join("config/values.txt"), "TOKEN=1").unwrap();
    std::fs::create_dir_all(ws.join("keys")).unwrap();
    std::os::unix::fs::symlink(ws.join("config/values.txt"), ws.join(".env")).unwrap();
    std::os::unix::fs::symlink("keys", ws.join(".aws")).unwrap();
    std::os::unix::fs::symlink(root.join("private"), ws.join(".npmrc")).unwrap();
    let argv = workspace_argv(&input(&root, &["/bin/sh", "-c", "make"])).unwrap();
    let values = ws.join("config/values.txt").to_string_lossy().into_owned();
    let keys = ws.join("keys").to_string_lossy().into_owned();
    assert!(after(&argv, "/dev/null", &values), "{argv:?}");
    assert!(after(&argv, "--tmpfs", &keys), "{argv:?}");
    assert!(after(&argv, "--remount-ro", &keys), "{argv:?}");
    // A target outside every bound root is not mounted over.
    let private = root.join("private").to_string_lossy().into_owned();
    assert!(!after(&argv, "--tmpfs", &private));
}

#[cfg(unix)]
#[test]
fn a_link_that_hides_the_directory_being_listed_ends_its_walk() {
    use std::os::unix::fs::PermissionsExt;
    // `store` holds a credential-named link to itself and many directories
    // Guard cannot read. Once the link hides `store` whole, nothing below it
    // is walked, so none of them refuses the launch, in whatever order the
    // listing returns them.
    let root = root("cred-self-link");
    let ws = root.join("ws");
    let store = ws.join("store");
    std::fs::create_dir_all(&store).unwrap();
    std::os::unix::fs::symlink(&store, store.join(".aws")).unwrap();
    let mut locked = Vec::new();
    for index in 0..32 {
        let directory = store.join(format!("part{index}"));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o000)).unwrap();
        locked.push(directory);
    }
    let readable = std::fs::read_dir(&locked[0]).is_ok();
    let masks = credential_masks(&ws, Unreadable::Refuse);
    for directory in &locked {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    if readable {
        // Permissions do not bind this user (root): nothing to prove here.
        return;
    }
    assert_eq!(masks, Some(vec![(store, true)]));
}

#[test]
fn the_argument_budget_holds_more_than_one_walk_of_masks() {
    // Many roots each within their mask budget can still pass the kernel's
    // argument limit together: the launch is refused, never trimmed.
    let mask = "/".to_owned() + &"d".repeat(600);
    let mut argv = vec!["bwrap".to_owned()];
    while masks::fits(&argv) {
        argv.extend(["--ro-bind".to_owned(), "/dev/null".to_owned(), mask.clone()]);
    }
    // Past one walk's mask budget: only many roots together reach this.
    assert!(argv.len() > 3 * MAX_MASKS);
    assert!(!masks::fits(&argv));
    argv.truncate(argv.len() - 3);
    assert!(masks::fits(&argv));
}

#[test]
fn a_directory_mask_replaces_the_file_masks_below_it_before_the_budget() {
    // A link that hides the full directory whole replaces its file masks.
    let root = root("cred-dir-budget");
    let ws = root.join("ws");
    let store = ws.join("store");
    std::fs::create_dir_all(&store).unwrap();
    for index in 0..MAX_MASKS {
        std::fs::write(store.join(format!("item-{index}.key")), "x").unwrap();
    }
    std::os::unix::fs::symlink(&store, store.join(".aws")).unwrap();
    std::fs::create_dir_all(ws.join("tools")).unwrap();
    std::os::unix::fs::symlink(&store, ws.join("tools/.aws")).unwrap();
    let masks = credential_masks(&ws, Unreadable::Refuse).unwrap();
    assert_eq!(masks, vec![(store, true)]);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_broker_session_runs_the_command_under_the_relay() {
    let root = root("broker");
    let forwarder = root.join("runtime");
    std::fs::write(&forwarder, b"").unwrap();
    let mut value = input(&root, &["/bin/sh", "-c", "npm ci"]);
    let socket = root.join("private").join("egress.sock");
    value.broker = Some(Broker {
        port: 48123,
        socket: socket.clone(),
        forwarder: forwarder.clone(),
    });
    let argv = workspace_argv(&value).unwrap();
    let forwarder_text = forwarder.to_string_lossy().into_owned();
    assert!(after(&argv, "--ro-bind", &forwarder_text));
    assert!(after(&argv, &forwarder_text, EGRESS_FORWARDER_IN_BOX));
    assert!(argv.iter().any(|value| value == "--unshare-all"));
    assert!(!argv.iter().any(|value| value == "--share-net"));
    let socket_text = socket.to_string_lossy().into_owned();
    assert_eq!(
        &argv[argv.len() - 9..],
        [
            "--",
            EGRESS_FORWARDER_IN_BOX,
            EGRESS_FORWARD_VERB,
            "48123",
            socket_text.as_str(),
            "--",
            "/bin/sh",
            "-c",
            "npm ci"
        ]
    );
    // A socket outside the private directory, a linked or missing relay,
    // and port zero are each refused.
    let link = root.join("runtime-link");
    std::os::unix::fs::symlink(&forwarder, &link).unwrap();
    for (port, socket, forwarder) in [
        (48123, root.join("ws/egress.sock"), forwarder.clone()),
        (48123, socket.clone(), link),
        (48123, socket.clone(), root.join("missing")),
        (0, socket.clone(), forwarder.clone()),
    ] {
        value.broker = Some(Broker {
            port,
            socket,
            forwarder,
        });
        assert!(workspace_argv(&value).is_err());
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_self_check_refuses_a_box_on_the_host_network() {
    let argv = |words: &[&str]| {
        words
            .iter()
            .map(|word| (*word).to_owned())
            .collect::<Vec<_>>()
    };
    assert!(holds_no_host_network(&argv(&[
        "bwrap",
        "--unshare-all",
        "--",
        "sh"
    ])));
    // A command may name the flag; only the box's own options count.
    assert!(holds_no_host_network(&argv(&[
        "bwrap",
        "--unshare-all",
        "--",
        "echo",
        "--share-net"
    ])));
    assert!(!holds_no_host_network(&argv(&[
        "bwrap",
        "--unshare-all",
        "--share-net",
        "--",
        "sh"
    ])));
    assert!(!holds_no_host_network(&argv(&["bwrap", "--", "sh"])));
}

/// A real box cannot signal a process it did not start.
#[test]
fn a_real_box_cannot_signal_a_process_outside_it() {
    if !available() {
        return;
    }
    let root = root("signal");
    let (_, bwrap) = select_backend("linux", None, "/usr/bin:/bin").unwrap();
    let mut outside = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let pid = outside.id();
    let mut request = input(
        &root,
        &[
            "/bin/sh",
            "-c",
            &format!("echo ran; kill -TERM {pid} && echo sent; kill -KILL {pid} && echo sent"),
        ],
    );
    request.backend_executable = bwrap;
    let argv = workspace_argv(&request).unwrap();
    let output = Command::new(&argv[0]).args(&argv[1..]).output().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(200));
    let alive = outside.try_wait().unwrap().is_none();
    let _ = outside.kill();
    let _ = outside.wait();
    super::remove_overlay_root(&root.join("overlay"));
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "ran");
    assert!(alive, "the box signalled a process outside it");
}

#[path = "workspace_linux_packages_tests.rs"]
mod packages;
