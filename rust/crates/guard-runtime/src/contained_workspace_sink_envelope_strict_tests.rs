use super::*;
use std::os::unix::fs::PermissionsExt;

fn temp(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("guard-strict-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for directory in ["home/.guard", "home/ws", "runtime"] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    let runtime = root.join("runtime").join(RUNTIME_NAME);
    std::fs::write(&runtime, "").unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
    root.canonicalize().unwrap()
}

fn options(root: &Path) -> Options {
    Options {
        guard_home: root.join("home/.guard"),
        harness: "codex".to_owned(),
        strict: true,
        linux_runtime: Some(root.join("runtime")),
        command: vec!["agent".to_owned()],
        ..Options::default()
    }
}

fn planned(root: &Path, options: &Options, workspace: &Path) -> Outcome<Plan> {
    plan(
        options,
        workspace,
        &root.join("home"),
        &root.join("home/.guard"),
    )
}

#[test]
fn the_vm_shares_the_workspace_sessions_and_runtime_and_forwards_only_the_broker() {
    let root = temp("config");
    let plan = planned(&root, &options(&root), &root.join("home/ws")).unwrap();
    assert!(plan.name.starts_with("guard-") && plan.name.len() == 18);
    assert!(plan.sessions.starts_with(root.join("home/.guard")));
    let yaml = config(&plan).unwrap();
    let ws = quoted(&root.join("home/ws")).unwrap();
    assert!(yaml.contains(&format!(
        "- location: {ws}\n  mountPoint: {ws}\n  writable: true\n"
    )));
    assert!(yaml.contains(&format!(
        "mountPoint: \"{VM_RUNTIME}\"\n  writable: false\n"
    )));
    assert_eq!(
        yaml.matches("- location: ").count(),
        2 + 3,
        "two images, three mounts"
    );
    assert!(yaml.contains("vmType: vz\n"));
    assert!(yaml.contains("loadDotSSHPubKeys: false"));
    assert!(yaml.contains("forwardAgent: false"));
    assert!(yaml.contains("propagateProxyEnv: false"));
    assert_eq!(yaml.matches("ignore: true").count(), 2);
    assert!(yaml.contains(&format!("guestSocket: \"{VM_BROKER_SOCKET}\"")));
    assert!(yaml.contains("install -m 0644 /dev/null /etc/hol-guard/strict-vm"));
    // The home directory is never a mount.
    let home = quoted(&root.join("home")).unwrap();
    assert!(!yaml.contains(&format!("location: {home}\n")));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_workspace_holding_the_home_or_guard_home_is_refused() {
    let root = temp("refuse");
    let options = options(&root);
    for workspace in [
        root.join("home"),
        root.clone(),
        root.join("home/.guard/inner"),
    ] {
        assert!(
            planned(&root, &options, &workspace).is_err(),
            "{workspace:?}"
        );
    }
    let mut widened = options;
    widened.exec_roots.push(root.join("runtime"));
    assert!(planned(&root, &widened, &root.join("home/ws")).is_err());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_runtime_others_can_change_is_refused() {
    let root = temp("runtime");
    let runtime = root.join("runtime").join(RUNTIME_NAME);
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(planned(&root, &options(&root), &root.join("home/ws")).is_err());
    std::fs::remove_file(&runtime).unwrap();
    assert!(planned(&root, &options(&root), &root.join("home/ws")).is_err());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_runtime_directory_holding_the_home_or_inside_the_guard_home_is_refused() {
    let root = temp("runtime-share");
    for (directory, runtime) in [("home", "home"), ("guard", "home/.guard/runtime")] {
        let at = root.join(runtime);
        std::fs::create_dir_all(&at).unwrap();
        let file = at.join(RUNTIME_NAME);
        std::fs::write(&file, "").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut shared = options(&root);
        shared.linux_runtime = Some(at);
        assert!(
            planned(&root, &shared, &root.join("home/ws")).is_err(),
            "{directory}"
        );
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_runtime_in_a_directory_others_can_change_is_refused() {
    let root = temp("runtime-directory");
    assert!(planned(&root, &options(&root), &root.join("home/ws")).is_ok());
    // Another account could swap the runtime out of the directory.
    let directory = root.join("runtime");
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(planned(&root, &options(&root), &root.join("home/ws")).is_err());
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
    // And so could one above it.
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(planned(&root, &options(&root), &root.join("home/ws")).is_err());
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_instance_changed_outside_guard_is_refused() {
    let root = temp("instance");
    let plan = planned(&root, &options(&root), &root.join("home/ws")).unwrap();
    let yaml = config(&plan).unwrap();
    assert_eq!(instance_state(&plan, &yaml), Some(false));
    std::fs::create_dir_all(plan.lima_home.join(&plan.name)).unwrap();
    // An instance with no record of Guard's configuration.
    assert_eq!(instance_state(&plan, &yaml), None);
    std::fs::write(record_path(&plan), &yaml).unwrap();
    // The record matches, but the instance's own configuration is missing.
    assert_eq!(instance_state(&plan, &yaml), None);
    let live = plan.lima_home.join(&plan.name).join("lima.yaml");
    std::fs::write(&live, &yaml).unwrap();
    assert_eq!(instance_state(&plan, &yaml), Some(true));
    // An edit to the configuration the VM manager starts it from.
    std::fs::write(&live, format!("{yaml}mounts: []\n")).unwrap();
    assert_eq!(instance_state(&plan, &yaml), None);
    std::fs::write(&live, &yaml).unwrap();
    std::fs::write(record_path(&plan), format!("{yaml}# changed\n")).unwrap();
    assert_eq!(instance_state(&plan, &yaml), None);
    let _ = std::fs::remove_dir_all(&root);
}
