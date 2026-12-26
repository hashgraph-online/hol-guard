#![cfg(windows)]

use guard_runtime_windows_process::{
    process_creation_time, process_is_gone_or_replaced, process_liveness,
};

#[test]
fn process_liveness_matches_windows_process_liveness() {
    let own = std::process::id();
    let own_creation_time = process_creation_time(own).unwrap();
    assert_eq!(process_liveness(own), Some(true));
    assert!(!process_is_gone_or_replaced(own, own_creation_time).unwrap());
    assert!(process_is_gone_or_replaced(own, own_creation_time ^ 1).unwrap());
    let mut child = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "exit 0"])
        .spawn()
        .unwrap();
    let pid = child.id();
    assert!(child.wait().unwrap().success());
    // The child's handle is still open, so the pid names its signaled
    // process object rather than a reused one.
    assert_eq!(process_liveness(pid), Some(false));
    let exited_creation_time = process_creation_time(pid).unwrap();
    assert!(process_is_gone_or_replaced(pid, exited_creation_time).unwrap());
    drop(child);
    // PID 0 is the System Idle Process, which Python reads as not running.
    assert_eq!(process_liveness(0), Some(false));
}
