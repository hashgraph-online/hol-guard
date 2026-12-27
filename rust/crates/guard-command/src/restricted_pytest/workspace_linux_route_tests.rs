use super::super::tests::{input, root};
use super::*;

fn runtime_route() -> Route {
    Route::Runtime(PathBuf::from("/opt/guard/hol-guard-runtime"))
}

/// `backend`, an argv whose backend mounts the overlays, as the runtime's
/// route has to spell it.
fn through_the_runtime(backend: &[String]) -> Vec<String> {
    let mut mounts = Vec::new();
    let mut rest = Vec::new();
    let mut words = backend.iter();
    while let Some(word) = words.next() {
        if word != "--overlay-src" {
            rest.push(word.clone());
            continue;
        }
        let mut next = || words.next().unwrap().clone();
        let (lower, flag, upper, work, target) = (next(), next(), next(), next(), next());
        assert_eq!((flag.as_str(), &target), ("--overlay", &lower));
        let merged = upper.replace("/upper", "/merged");
        rest.extend(["--bind".to_owned(), merged.clone(), target]);
        mounts.extend([lower, upper, work, merged]);
    }
    let mut argv = vec![
        "/opt/guard/hol-guard-runtime".to_owned(),
        "overlay-box".to_owned(),
    ];
    argv.extend(mounts);
    argv.push("--".to_owned());
    argv.extend(rest);
    argv
}

#[test]
fn the_runtimes_route_changes_who_mounts_the_overlay_and_nothing_else() {
    let root = root("route");
    std::fs::write(root.join("ws/.env"), "SECRET=1").unwrap();
    let request = input(&root, &["/bin/sh", "-c", "make all"]);
    let backend = workspace_argv_by(&request, Some(&Route::Backend)).unwrap();
    assert_eq!(backend, workspace_argv_by(&request, None).unwrap());
    let runtime = workspace_argv_by(&request, Some(&runtime_route())).unwrap();
    assert_eq!(runtime, through_the_runtime(&backend));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_launch_that_mounts_no_overlay_starts_the_backend_itself() {
    let argv = vec!["/usr/bin/bwrap".to_owned(), "--".to_owned()];
    let overlays = Overlays::new(Some(&runtime_route()));
    assert_eq!(overlays.launched(argv.clone()), argv);
}

#[test]
fn only_the_runtime_itself_is_asked_to_mount_an_overlay() {
    // This test program links the same code and has no such mode.
    assert_eq!(runtime(), None);
}

#[test]
fn no_program_but_a_system_bubblewrap_is_a_backend_to_mount_for() {
    // The shell is a system program too, and is still not a backend.
    for program in ["/bin/sh", "/usr/bin/env", "bwrap", "/usr/local/bin/bwrap"] {
        assert!(!is_overlay_backend(program), "{program}");
        assert_eq!(trusted_overlay_backend(program), None, "{program}");
    }
    for program in OVERLAY_BACKENDS {
        assert!(is_overlay_backend(program));
        assert_eq!(
            trusted_overlay_backend(program),
            trusted_backend_executable(Path::new(program))
        );
    }
}

#[test]
fn a_backend_behind_a_link_keeps_the_spelling_the_runtime_takes() {
    let linked = |spelling: &str| {
        (spelling == "/usr/bin/bwrap").then(|| PathBuf::from("/usr/local/bin/bwrap"))
    };
    assert_eq!(
        overlay_spelling("/usr/local/bin/bwrap", linked),
        Some("/usr/bin/bwrap")
    );
    assert_eq!(overlay_spelling("/usr/bin/other", linked), None);
    assert_eq!(overlay_spelling("/usr/local/bin/bwrap", |_| None), None);
}

#[test]
fn the_runtime_takes_the_backend_the_probe_used() {
    let Some(backend) = backend() else {
        return;
    };
    let mut overlays = Overlays::new(Some(&runtime_route()));
    overlays.mount("/ws", Path::new("/tmp/o/upper"), Path::new("/tmp/o/work"));
    let argv = overlays.launched(vec![backend.to_string_lossy().into_owned()]);
    let named = argv.last().unwrap();
    assert!(is_overlay_backend(named), "{named}");
    assert_eq!(trusted_overlay_backend(named), Some(backend));
}

#[test]
fn a_plan_names_the_backend_the_probe_used_or_none() {
    use crate::restricted_pytest::workspace::plan_backend;
    let search = "/usr/local/bin:/usr/bin:/bin";
    assert_eq!(
        plan_backend("linux", None, search)
            .ok()
            .map(|found| found.1),
        backend()
    );
    // A trusted system program, and not the one the probe used.
    let other = Path::new("/bin/sh");
    assert!(plan_backend("linux", Some(other), search).is_err());
}

#[test]
fn a_host_that_has_a_route_has_no_outage_and_another_names_one() {
    assert_eq!(box_outage().is_none(), route().is_some());
}

#[test]
fn a_linked_worktrees_shared_git_is_mounted_by_the_runtime_as_well() {
    let root = root("route-linked");
    let main = root.join("main");
    for folder in ["main/.git/worktrees/ws", "shared/upper", "shared/work"] {
        std::fs::create_dir_all(root.join(folder)).unwrap();
    }
    let mut request = input(&root, &["/bin/sh", "-c", "make all"]);
    request.linked_git = Some(crate::restricted_pytest::workspace_linked::LinkedGit {
        common: main.join(".git"),
        admin: main.join(".git/worktrees/ws"),
    });
    request.shared_upper = Some(root.join("shared/upper"));
    request.shared_work = Some(root.join("shared/work"));
    let backend = workspace_argv_by(&request, Some(&Route::Backend)).unwrap();
    let runtime = workspace_argv_by(&request, Some(&runtime_route())).unwrap();
    assert_eq!(runtime, through_the_runtime(&backend));
    assert_eq!(runtime.iter().position(|word| word == "--"), Some(10));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn each_cause_is_told_apart() {
    const APPARMOR: &str = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";
    const CLONE: &str = "/proc/sys/kernel/unprivileged_userns_clone";
    const LIMIT: &str = "/proc/sys/user/max_user_namespaces";
    let with = |starts: bool, knows_overlay: bool, set: &[(&str, u64)]| {
        cause(starts, knows_overlay, |path| {
            set.iter()
                .find(|(name, _)| *name == path)
                .map(|(_, value)| *value)
        })
    };
    let told = |starts: bool, set: &[(&str, u64)]| with(starts, false, set);
    let usual = [(APPARMOR, 0), (CLONE, 1), (LIMIT, 60_000)];
    assert_eq!(told(false, &usual), BoxOutage::BackendFailed);
    assert_eq!(told(true, &usual), BoxOutage::NoOverlay);
    let restricted = [(APPARMOR, 1), (CLONE, 1)];
    assert_eq!(told(false, &restricted), BoxOutage::AppArmor);
    assert_eq!(told(true, &restricted), BoxOutage::OverlayNeedsBackend);
    // It has the option already, so a newer one is no help.
    assert_eq!(with(true, true, &restricted), BoxOutage::NoOverlay);
    assert_eq!(with(false, true, &restricted), BoxOutage::AppArmor);
    assert_eq!(told(false, &[(LIMIT, 0)]), BoxOutage::NamespacesOff);
    assert_eq!(
        told(false, &[(CLONE, 0), (APPARMOR, 1)]),
        BoxOutage::NamespacesOff
    );
    assert_eq!(told(false, &[]), BoxOutage::BackendFailed);
}
