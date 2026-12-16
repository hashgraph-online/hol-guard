use super::*;

fn temp(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("guard-envs-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root.canonicalize().unwrap()
}

#[test]
fn only_events_that_end_a_call_or_session_start_a_sync() {
    assert!(sync_event(
        br#"{"hook_event_name":"PostToolUse","tool_name":"Bash"}"#
    ));
    assert!(sync_event(b"{\"hook_event_name\":\"Stop\"}\n"));
    assert!(!sync_event(br#"{"hook_event_name":"PreToolUse"}"#));
    assert!(!sync_event(br#"{"event":"PostToolUse"}"#));
    assert!(!sync_event(b"PostToolUse"));
}

#[test]
fn the_hook_socket_answers_every_event_without_a_decision() {
    use std::os::unix::net::UnixStream;
    let root = temp("hook");
    let socket = root.join("h");
    let (sender, events) = mpsc::channel();
    serve_hooks(&socket, sender).unwrap();
    for (line, synced) in [
        (&b"{\"hook_event_name\":\"PreToolUse\"}\n"[..], false),
        (b"{\"hook_event_name\":\"PostToolUse\"}\n", true),
    ] {
        let mut stream = UnixStream::connect(&socket).unwrap();
        stream.write_all(line).unwrap();
        let mut reply = String::new();
        BufReader::new(&stream).read_line(&mut reply).unwrap();
        assert_eq!(reply, "{}\n");
        assert_eq!(
            events.recv_timeout(Duration::from_millis(500)).is_ok(),
            synced
        );
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_harness_environment_names_the_hook_socket_and_little_else() {
    let root = temp("env");
    let environment: std::collections::BTreeMap<_, _> = environment(&PASSED, None, &root)
        .unwrap()
        .into_iter()
        .collect();
    assert_eq!(
        environment
            .get("HOL_GUARD_ENVELOPE_HOOK_SOCKET")
            .map(String::as_str),
        Some(ENVELOPE_HOOK_SOCKET)
    );
    assert!(environment
        .keys()
        .all(|name| PASSED.contains(&name.as_str()) || name == "HOL_GUARD_ENVELOPE_HOOK_SOCKET"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_session_directory_goes_unless_a_change_waits_in_it() {
    let guard_home = temp("dir");
    let session = SessionDir::create(&guard_home).unwrap();
    let path = session.path.clone();
    assert!(path.starts_with(&guard_home));
    assert!(path.join("upper").is_dir() && path.join("trust").is_dir());
    drop(session);
    assert!(!path.exists());
    let mut kept = SessionDir::create(&guard_home).unwrap();
    kept.keep = true;
    let path = kept.path.clone();
    drop(kept);
    assert!(path.exists());
    let _ = std::fs::remove_dir_all(&guard_home);
}

#[test]
fn a_sync_applies_a_new_file_and_holds_a_git_hook() {
    let root = temp("sync");
    let (workspace, guard_home) = (root.join("ws"), root.join("guard"));
    std::fs::create_dir_all(workspace.join(".git/hooks")).unwrap();
    std::fs::create_dir_all(&guard_home).unwrap();
    let session = SessionDir::create(&guard_home).unwrap();
    let upper = session.path.join("upper");
    std::fs::write(upper.join("notes.txt"), "kept").unwrap();
    std::fs::create_dir_all(upper.join(".git/hooks")).unwrap();
    std::fs::write(upper.join(".git/hooks/pre-commit"), "#!/bin/sh\n").unwrap();
    let base = json!({
        "workspace": workspace.to_str().unwrap(),
        "upper": upper.to_str().unwrap(),
        "write_denials": [],
        "record": session.path.join("record.json").to_str().unwrap(),
    });
    let keeper = journal::Keeper::open(&guard_home, &session.id).unwrap();
    let totals = sync(&base, &workspace, &keeper).unwrap();
    assert_eq!(
        std::fs::read_to_string(workspace.join("notes.txt")).unwrap(),
        "kept"
    );
    assert!(!workspace.join(".git/hooks/pre-commit").exists());
    assert_eq!((totals.held, totals.conflicts, totals.failed), (1, 0, 0));
    drop(session);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_stop_signal_the_launcher_receives_reaches_the_harness() {
    use std::os::unix::process::ExitStatusExt;
    let mut child = Command::new("/bin/sh")
        .args(["-c", "sleep 30"])
        .spawn()
        .unwrap();
    let received = AtomicI32::new(0);
    // Nothing received: nothing is sent.
    forward_stop(&received, child.id());
    assert!(child.try_wait().unwrap().is_none());
    received.store(nix::sys::signal::Signal::SIGTERM as i32, Ordering::SeqCst);
    forward_stop(&received, child.id());
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(15));
    assert_eq!(received.load(Ordering::SeqCst), 0);
}

#[test]
fn a_stop_signal_reaches_a_running_harness_without_waiting_for_the_loop() {
    use std::os::unix::process::ExitStatusExt;
    let stop = StopSignals::default();
    // No harness yet: the signal is kept for it.
    deliver(&stop, nix::sys::signal::Signal::SIGINT as i32);
    assert_eq!(
        stop.received.load(Ordering::SeqCst),
        nix::sys::signal::Signal::SIGINT as i32
    );
    stop.received.store(0, Ordering::SeqCst);
    let mut child = Command::new("/bin/sh")
        .args(["-c", "sleep 30"])
        .spawn()
        .unwrap();
    stop.child
        .store(i32::try_from(child.id()).unwrap(), Ordering::SeqCst);
    deliver(&stop, nix::sys::signal::Signal::SIGTERM as i32);
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(15));
    assert_eq!(stop.received.load(Ordering::SeqCst), 0);
}
