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
    let mut progress = SyncProgress::default();
    let totals = sync(&base, &workspace, &keeper, &mut progress).unwrap();
    assert!(progress.leftover.is_empty());
    assert!(progress.can_sync());
    assert_eq!(
        std::fs::read_to_string(workspace.join("notes.txt")).unwrap(),
        "kept"
    );
    assert!(!workspace.join(".git/hooks/pre-commit").exists());
    assert_eq!((totals.held, totals.conflicts, totals.failed), (1, 0, 0));
    // Replaying a confirmed sync still holds the protected hook, with no
    // uncertainty latch or duplicate mutation of the applied file.
    let replay = sync(&base, &workspace, &keeper, &mut progress).unwrap();
    assert_eq!((replay.held, replay.conflicts, replay.failed), (1, 0, 0));
    assert!(progress.can_sync());
    assert!(!workspace.join(".git/hooks/pre-commit").exists());
    drop(session);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_check_cut_short_applies_nothing_and_the_next_sync_retries() {
    if nix::unistd::geteuid().is_root() {
        // Root reads a file whatever its mode says, so no check is cut short.
        return;
    }
    let root = temp("retry");
    let (workspace, guard_home) = (root.join("ws"), root.join("guard"));
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&guard_home).unwrap();
    let session = SessionDir::create(&guard_home).unwrap();
    let upper = session.path.join("upper");
    std::fs::write(upper.join("a.txt"), "first").unwrap();
    // The check accepts a.txt, then cannot read z.txt.
    let unreadable = upper.join("z.txt");
    std::fs::write(&unreadable, "second").unwrap();
    std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
    let base = json!({
        "workspace": workspace.to_str().unwrap(),
        "upper": upper.to_str().unwrap(),
        "write_denials": [],
        "record": session.path.join("record.json").to_str().unwrap(),
    });
    let checked = native("sync_session_overlay", base.clone()).unwrap();
    assert_eq!(checked["applied"], json!(["a.txt"]));
    assert_eq!(checked["incomplete"], json!(true));
    let keeper = journal::Keeper::open(&guard_home, &session.id).unwrap();
    let mut progress = SyncProgress::default();
    assert!(sync(&base, &workspace, &keeper, &mut progress).is_err());
    assert!(!workspace.join("a.txt").exists());
    assert!(progress.can_sync());

    std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o644)).unwrap();
    let totals = sync(&base, &workspace, &keeper, &mut progress).unwrap();
    assert_eq!(progress.final_waiting(totals.waiting()), Some(0));
    assert_eq!(std::fs::read(workspace.join("a.txt")).unwrap(), b"first");
    assert_eq!(std::fs::read(workspace.join("z.txt")).unwrap(), b"second");
    drop(session);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_stop_signal_the_launcher_receives_reaches_the_harness() {
    use std::os::unix::process::ExitStatusExt;
    let received = AtomicI32::new(0);
    // A backend with no harness below its init yet keeps the signal.
    let mut alone = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    received.store(nix::sys::signal::Signal::SIGTERM as i32, Ordering::SeqCst);
    forward_stop(&received, alone.id());
    assert!(alone.try_wait().unwrap().is_none());
    assert_eq!(
        received.swap(0, Ordering::SeqCst),
        nix::sys::signal::Signal::SIGTERM as i32
    );
    let _ = alone.kill();
    let _ = alone.wait();
    let mut child = sandbox_like();
    // Nothing received: nothing is sent.
    forward_stop(&received, child.id());
    assert!(child.try_wait().unwrap().is_none());
    received.store(nix::sys::signal::Signal::SIGTERM as i32, Ordering::SeqCst);
    wait_for_harness(&received, child.id());
    let status = child.wait().unwrap();
    // The harness took the signal; the backend and the init did not.
    assert_eq!(status.signal(), None);
    assert_eq!(status.code(), Some(128 + 15));
    assert_eq!(received.load(Ordering::SeqCst), 0);
}

/// A backend whose child, standing for the sandbox's init, runs the
/// harness and exits with its status.
fn sandbox_like() -> std::process::Child {
    Command::new("/bin/sh")
        .args(["-c", "/bin/sh -c '/bin/sleep 30; exit $?'; exit $?"])
        .spawn()
        .unwrap()
}

/// Forward until the harness below the backend has started and taken it.
fn wait_for_harness(received: &AtomicI32, backend: u32) {
    for _ in 0..200 {
        forward_stop(received, backend);
        if received.load(Ordering::SeqCst) == 0 {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("the harness never started");
}

#[test]
fn a_stop_signal_reaches_a_running_harness_without_waiting_for_the_loop() {
    let stop = StopSignals::default();
    // No harness yet: the signal is kept for it.
    deliver(&stop, nix::sys::signal::Signal::SIGINT as i32);
    assert_eq!(
        stop.received.load(Ordering::SeqCst),
        nix::sys::signal::Signal::SIGINT as i32
    );
    stop.received.store(0, Ordering::SeqCst);
    // The harness says when it runs, so the signal is delivered to a
    // running harness and nothing in the test forwards it again. The
    // second-generation process marks itself ready, so it already exists
    // to take the signal when the marker appears.
    let ready = temp("ready").join("ready");
    let mut child = Command::new("/bin/sh")
        .env("READY", &ready)
        .args([
            "-c",
            r#"/bin/sh -c '/bin/sh -c ": > \"$READY\"; exec /bin/sleep 30"; exit $?'; exit $?"#,
        ])
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !ready.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "the harness never ran"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    stop.child
        .store(i32::try_from(child.id()).unwrap(), Ordering::SeqCst);
    deliver(&stop, nix::sys::signal::Signal::SIGTERM as i32);
    assert_eq!(stop.received.load(Ordering::SeqCst), 0);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the stop never arrived"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(status.code(), Some(128 + 15));
}
