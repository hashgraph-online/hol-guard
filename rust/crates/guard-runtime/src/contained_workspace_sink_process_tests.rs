use super::*;

#[test]
fn a_tracked_command_reports_its_exit_and_releases_tracking() {
    let signals = Signals::idle();
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "exit 23"]).process_group(0);
    let (status, timed_out) = run_tracked(&mut command, &signals, 5, true).unwrap();
    assert!(!timed_out);
    assert_eq!(exit_code(status.unwrap()), 23);
    assert!(signals.running.lock().unwrap().child.is_none());
}

#[test]
fn a_failed_launch_leaves_no_tracked_child() {
    let scratch = tempfile::tempdir().unwrap();
    let signals = Signals::idle();
    let mut command = Command::new(scratch.path().join("absent-program"));
    let error = run_tracked(&mut command, &signals, 5, true).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert!(signals.running.lock().unwrap().child.is_none());
}

#[test]
fn a_deadline_reaps_a_child_that_has_not_created_its_session() {
    let mut command = Command::new("/bin/sleep");
    command.arg("10");
    let (status, timed_out) = run_tracked(&mut command, &Signals::idle(), 1, true).unwrap();
    assert!(timed_out);
    assert_eq!(exit_code(status.unwrap()), 137);
}

#[test]
fn a_captured_command_reports_its_output_and_exit() {
    let scratch = tempfile::tempdir().unwrap();
    let command = [
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        "echo out; echo err >&2; exit 3".to_owned(),
    ];
    let environment = BTreeMap::from([("PATH".to_owned(), "/usr/bin:/bin".to_owned())]);
    let captured = run_captured(
        &command,
        &environment,
        scratch.path(),
        scratch.path(),
        Duration::from_secs(10),
    )
    .unwrap();
    assert_eq!(captured.code, 3);
    assert_eq!(captured.stdout, b"out\n");
    assert_eq!(captured.stderr, b"err\n");
    let slow = ["/bin/sh".to_owned(), "-c".to_owned(), "sleep 5".to_owned()];
    assert!(run_captured(
        &slow,
        &environment,
        scratch.path(),
        scratch.path(),
        Duration::from_millis(100),
    )
    .is_none());
}
