use super::super::*;
use super::*;

/// A real box cannot signal a process it did not start.
#[test]
fn a_box_cannot_signal_a_process_outside_it() {
    let root = std::env::temp_dir().join(format!("guard-signal-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    for directory in ["ws", "private/tmp"] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    let root = root.canonicalize().unwrap();
    let workspace = root.join("ws");
    let input = Input {
        profile_version: WORKSPACE_CONTAINED_PROFILE.into(),
        workspace: workspace.clone(),
        cwd: workspace.clone(),
        private_root: root.join("private"),
        command: vec!["/bin/sh".into(), "-c".into(), "true".into()],
        ..Input::default()
    };
    let profile =
        workspace_profile::compose(&input, &existing(MAC_ROOTS), &existing(MAC_FILES)).unwrap();
    let mut outside = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let pid = outside.id();
    let output = std::process::Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg(&profile)
        .args(["/bin/sh", "-c"])
        .arg(format!(
            "echo ran; kill -TERM {pid} && echo sent; /bin/kill -KILL {pid} && echo sent"
        ))
        .current_dir(&workspace)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(200));
    let alive = outside.try_wait().unwrap().is_none();
    let _ = outside.kill();
    let _ = outside.wait();
    let _ = fs::remove_dir_all(&root);
    let printed = String::from_utf8_lossy(&output.stdout);
    assert_eq!(printed.trim(), "ran", "{profile}");
    assert!(alive, "the box signalled a process outside it");
}
