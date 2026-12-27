use super::*;

#[test]
fn expired_live_process_leases_drain_and_a_fresh_lease_remains() {
    let root = test_directory("expired-live-owner");
    let directory = lease_directory(&root).expect("lease directory should be available");
    let process_id = std::process::id();
    let start_marker = crate::resident_state::process_start_marker(process_id)
        .expect("current process should have a start marker");
    let digest = "ab".repeat(32);
    let body = format!("{process_id}\n{start_marker}\n{digest}\n");
    let stale_at = SystemTime::now()
        .checked_sub(LEASE_EXPIRY + Duration::from_secs(60))
        .expect("test clock should support stale timestamp");
    let fresh = directory.join(format!("client-{process_id}-fresh.lease"));
    for index in 0..LEASE_MAX_DIRECTORY_ENTRIES {
        let path = directory.join(format!("client-{process_id}-stale-{index:04}.lease"));
        let mut file = fixture_file_handle(&path);
        file.write_all(body.as_bytes())
            .expect("fixture should be written");
        file.set_modified(stale_at)
            .expect("fixture should become stale");
    }
    fixture_file(&fresh, body.as_bytes());

    let observed_at = fs::metadata(&fresh).unwrap().modified().unwrap();
    let mut retained = false;
    for _ in 0..4 {
        assert!(fresh.is_file(), "the prior sweep removed a fresh lease");
        retained = any_live_with_clock(&root, None, || observed_at);
    }

    assert!(retained);
    assert!(fresh.is_file());
    let remaining = fs::read_dir(&directory)
        .expect("lease directory should remain readable")
        .filter_map(Result::ok)
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with("client-") && name.ends_with(".lease")
        })
        .count();
    assert_eq!(remaining, 1);
    // Advancing the same clock still expires and removes the unrenewed lease.
    let expired_at = observed_at + LEASE_EXPIRY + Duration::from_secs(1);
    assert!(!any_live_with_clock(&root, None, || expired_at));
    assert!(!fresh.exists());
    fs::remove_dir_all(root).expect("test directory should be removable");
}

#[test]
fn update_retirement_preserves_an_expired_live_same_runtime_lease() {
    let root = test_directory("retire-expired-live");
    let directory = lease_directory(&root).expect("lease directory should be available");
    let process_id = std::process::id();
    let start_marker = crate::resident_state::process_start_marker(process_id)
        .expect("current process should have a start marker");
    let digest =
        crate::resident_state::runtime_digest().expect("runtime digest should be available");
    let path = directory.join(format!("client-{process_id}-expired.lease"));
    let mut file = fixture_file_handle(&path);
    file.write_all(format!("{process_id}\n{start_marker}\n{digest}\n").as_bytes())
        .expect("fixture should be written");
    file.set_modified(
        SystemTime::now()
            .checked_sub(LEASE_EXPIRY + Duration::from_secs(1))
            .expect("test clock should support stale timestamp"),
    )
    .expect("fixture should become stale");
    drop(file);

    let result = retire_clients_for_update(&root, &digest, Instant::now() + Duration::from_secs(2));
    assert_eq!(
        result,
        Err("native_resident_client_retirement_failed".to_owned())
    );
    assert!(
        path.exists(),
        "an expired live lease must remain fail-closed"
    );
    fs::remove_dir_all(root).expect("test directory should be removable");
}

#[cfg(any(unix, windows))]
#[test]
fn update_retirement_removes_an_expired_dead_same_runtime_lease() {
    let root = test_directory("retire-expired-dead");
    let directory = lease_directory(&root).expect("lease directory should be available");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--help")
        .spawn()
        .expect("short-lived child should start");
    let process_id = child.id();
    let status = child.wait().expect("short-lived child should be reaped");
    assert!(
        status.success(),
        "short-lived child should exit successfully"
    );
    let digest =
        crate::resident_state::runtime_digest().expect("runtime digest should be available");
    let path = directory.join(format!("client-{process_id}-expired.lease"));
    let mut file = fixture_file_handle(&path);
    file.write_all(format!("{process_id}\nstale\n{digest}\n").as_bytes())
        .expect("fixture should be written");
    file.set_modified(
        SystemTime::now()
            .checked_sub(LEASE_EXPIRY + Duration::from_secs(1))
            .expect("test clock should support stale timestamp"),
    )
    .expect("test fixture should become stale");
    drop(file);

    let result = retire_clients_for_update(&root, &digest, Instant::now() + Duration::from_secs(2));
    assert_eq!(result, Ok(()));
    assert!(
        !path.exists(),
        "a definitively dead lease should be drained"
    );
    fs::remove_dir_all(root).expect("test directory should be removable");
}

#[cfg(windows)]
#[test]
fn update_retirement_removes_a_recent_lease_of_an_exited_held_process() {
    let root = test_directory("retire-exited-held");
    let directory = lease_directory(&root).expect("lease directory should be available");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--help")
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("short-lived child should start");
    let process_id = child.id();
    assert!(child.wait().expect("child should exit").success());
    // `child` still holds its process handle, so the exited process keeps its
    // start marker but no longer reports an image path.
    let start_marker = crate::resident_state::process_start_marker(process_id)
        .expect("a held exited process should keep its start marker");
    let digest =
        crate::resident_state::runtime_digest().expect("runtime digest should be available");
    let path = directory.join(format!("client-{process_id}-recent.lease"));
    fixture_file(
        &path,
        format!("{process_id}\n{start_marker}\n{digest}\n").as_bytes(),
    );

    let result = retire_clients_for_update(&root, &digest, Instant::now() + Duration::from_secs(2));
    drop(child);
    assert_eq!(result, Ok(()));
    assert!(!path.exists(), "an exited owner's lease should be drained");
    fs::remove_dir_all(root).expect("test directory should be removable");
}

#[cfg(unix)]
#[test]
fn update_retirement_removes_a_recent_lease_of_a_reaped_client() {
    let root = test_directory("retire-reaped-recent");
    let directory = lease_directory(&root).expect("lease directory should be available");
    let digest =
        crate::resident_state::runtime_digest().expect("runtime digest should be available");
    // This owned inert child stays alive until explicitly ended; unlike
    // --help it cannot exit before the test reads its identity marker.
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("inert child should start");
    let process_id = child.id();
    let marker = crate::resident_state::process_start_marker(process_id);
    child.kill().expect("owned child should stop");
    assert!(!child
        .wait()
        .expect("owned child should be reaped")
        .success());
    let marker = marker.expect("the spawned child must have a start marker");
    assert_eq!(
        crate::resident_state::process_is_definitively_gone(process_id),
        Ok(true)
    );
    assert!(crate::resident_state::process_start_marker(process_id).is_err());
    let path = directory.join(format!("client-{process_id}-recent.lease"));
    fixture_file(
        &path,
        format!("{process_id}\n{marker}\n{digest}\n").as_bytes(),
    );
    assert!(lease_file_is_recent(
        fs::metadata(&path).unwrap().modified().unwrap(),
        SystemTime::now()
    ));
    assert_eq!(
        retire_clients_for_update(&root, &digest, Instant::now() + Duration::from_secs(2)),
        Ok(())
    );
    assert!(
        !path.exists(),
        "a reaped client's fresh lease should be drained"
    );
    fs::remove_dir_all(root).expect("test directory should be removable");
}

/// An ended client stays listed, with its start time but without its image,
/// until its parent collects it.
#[cfg(target_os = "linux")]
#[test]
fn update_retirement_removes_the_lease_of_an_exited_uncollected_client() {
    let root = test_directory("retire-uncollected");
    let directory = lease_directory(&root).expect("lease directory should be available");
    let digest =
        crate::resident_state::runtime_digest().expect("runtime digest should be available");
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("inert child should start");
    let process_id = child.id();
    let marker = crate::resident_state::process_start_marker(process_id)
        .expect("the spawned child must have a start marker");
    let path = directory.join(format!("client-{process_id}-recent.lease"));
    let body = format!("{process_id}\n{marker}\n{digest}\n");
    fixture_file(&path, body.as_bytes());

    // While it runs another program, its lease is refused and it is left alone.
    assert_eq!(
        retire_clients_for_update(&root, &digest, Instant::now() + Duration::from_secs(2)),
        Err("native_resident_client_retirement_failed".to_owned())
    );
    assert!(path.exists());
    assert!(child
        .try_wait()
        .expect("child should be readable")
        .is_none());

    child.kill().expect("owned child should stop");
    let limit = Instant::now() + Duration::from_secs(5);
    while !crate::resident_process_identity::process_awaits_collection(process_id) {
        assert!(Instant::now() < limit, "the child did not end");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        crate::resident_state::process_start_marker(process_id),
        Ok(marker)
    );
    let result = retire_clients_for_update(&root, &digest, Instant::now() + Duration::from_secs(2));
    let _ = child.wait();
    assert_eq!(result, Ok(()));
    assert!(!path.exists(), "an exited client's lease should be drained");
    fs::remove_dir_all(root).expect("test directory should be removable");
}

/// A client whose image is already unreadable gets a moment to finish ending.
#[cfg(unix)]
#[test]
fn update_retirement_waits_for_a_client_that_is_ending() {
    let root = test_directory("retire-ending");
    let directory = lease_directory(&root).expect("lease directory should be available");
    let digest =
        crate::resident_state::runtime_digest().expect("runtime digest should be available");
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("0.1")
        .spawn()
        .expect("inert child should start");
    let process_id = child.id();
    let marker = crate::resident_state::process_start_marker(process_id)
        .expect("the spawned child must have a start marker");
    let path = directory.join(format!("client-{process_id}-recent.lease"));
    fixture_file(
        &path,
        format!("{process_id}\n{marker}\n{digest}\n").as_bytes(),
    );
    let reaper = std::thread::spawn(move || child.wait());
    let result = retire_clients_for_update(&root, &digest, Instant::now() + Duration::from_secs(2));
    assert!(reaper.join().unwrap().expect("child should end").success());
    assert_eq!(result, Ok(()));
    assert!(!path.exists());
    fs::remove_dir_all(root).expect("test directory should be removable");
}

#[test]
fn update_retirement_refuses_a_recent_live_or_malformed_lease() {
    let root = test_directory("retire-recent-unproved");
    let directory = lease_directory(&root).expect("lease directory should be available");
    let digest =
        crate::resident_state::runtime_digest().expect("runtime digest should be available");
    let process_id = std::process::id();
    let marker = crate::resident_state::process_start_marker(process_id)
        .expect("current process should have a start marker");
    let live = directory.join(format!("client-{process_id}-live.lease"));
    fixture_file(
        &live,
        format!("{process_id}\n{marker}\n{digest}\n").as_bytes(),
    );
    assert_eq!(
        retire_clients_for_update(&root, &digest, Instant::now() + Duration::from_secs(2)),
        Err("native_resident_client_retirement_failed".to_owned())
    );
    assert!(live.exists());
    fs::remove_file(live).unwrap();
    let malformed = directory.join("client-malformed.lease");
    fixture_file(&malformed, b"malformed");
    assert_eq!(
        retire_clients_for_update(&root, &digest, Instant::now() + Duration::from_secs(2)),
        Err("native_resident_client_retirement_failed".to_owned())
    );
    assert!(malformed.exists());
    fs::remove_dir_all(root).expect("test directory should be removable");
}

#[cfg(unix)]
#[test]
fn update_retirement_refuses_linked_lease_records() {
    let root = test_directory("retire-linked-record");
    let directory = lease_directory(&root).expect("lease directory should be available");
    let digest =
        crate::resident_state::runtime_digest().expect("runtime digest should be available");
    let outside = root.join("unrelated-file");
    fixture_file(&outside, b"unrelated synthetic bytes");
    let symlink = directory.join("client-symlink.lease");
    std::os::unix::fs::symlink(&outside, &symlink).unwrap();
    assert_eq!(
        retire_clients_for_update(&root, &digest, Instant::now() + Duration::from_secs(2)),
        Err("native_resident_client_retirement_failed".to_owned())
    );
    assert!(fs::symlink_metadata(&symlink)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(fs::read(&outside).unwrap(), b"unrelated synthetic bytes");
    fs::remove_file(symlink).unwrap();
    let hardlink = directory.join("client-hardlink.lease");
    fs::hard_link(&outside, &hardlink).unwrap();
    assert_eq!(
        retire_clients_for_update(&root, &digest, Instant::now() + Duration::from_secs(2)),
        Err("native_resident_client_retirement_failed".to_owned())
    );
    assert!(hardlink.exists());
    assert_eq!(fs::read(&outside).unwrap(), b"unrelated synthetic bytes");
    fs::remove_dir_all(root).expect("test directory should be removable");
}

#[cfg(unix)]
#[test]
fn recent_dead_removal_refuses_a_replaced_file_and_accepts_only_confirmed_absence() {
    let root = test_directory("retire-fresh-replaced");
    let directory = lease_directory(&root).expect("lease directory should be available");
    let digest =
        crate::resident_state::runtime_digest().expect("runtime digest should be available");
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("inert child should start");
    let process_id = child.id();
    let marker = crate::resident_state::process_start_marker(process_id);
    child.kill().expect("owned child should stop");
    assert!(!child
        .wait()
        .expect("owned child should be reaped")
        .success());
    let marker = marker.expect("the spawned child must have a start marker");
    assert_eq!(process_is_definitively_gone(process_id), Ok(true));
    let body = format!("{process_id}\n{marker}\n{digest}\n");
    let path = directory.join(format!("client-{process_id}-recent.lease"));
    fixture_file(&path, body.as_bytes());
    let lock =
        acquire_directory_lock_until(&directory, &root, Instant::now() + Duration::from_secs(2))
            .expect("lease lock should be acquired");
    let original = read_lease(&path, &root).ok().unwrap();
    let old = directory.join("old-record");
    fs::rename(&path, &old).unwrap();
    fixture_file(&path, body.as_bytes());
    assert_eq!(
        super::super::retirement::remove_recent_dead_lease(&path, &root, &original),
        Err("native_resident_client_retirement_failed".to_owned())
    );
    assert_eq!(fs::read(&path).unwrap(), body.as_bytes());
    assert_eq!(fs::read(&old).unwrap(), body.as_bytes());
    fs::remove_file(&path).unwrap();
    assert_eq!(
        super::super::retirement::remove_recent_dead_lease(&path, &root, &original),
        Ok(())
    );
    assert!(!path.exists());
    assert!(old.exists());
    drop(lock);
    fs::remove_dir_all(root).expect("test directory should be removable");
}

#[cfg(unix)]
#[test]
fn update_retirement_reclaims_a_stale_marker_without_terminating_reused_pid() {
    let root = test_directory("retire-reused-pid");
    let directory = lease_directory(&root).expect("lease directory should be available");
    let digest =
        crate::resident_state::runtime_digest().expect("runtime digest should be available");
    let process_id = std::process::id();
    let actual = crate::resident_state::process_start_marker(process_id).unwrap();
    let stale = format!("stale-{actual}");
    let path = directory.join(format!("client-{process_id}-stale.lease"));
    fixture_file(
        &path,
        format!("{process_id}\n{stale}\n{digest}\n").as_bytes(),
    );
    assert_eq!(
        retire_clients_for_update(&root, &digest, Instant::now() + Duration::from_secs(2)),
        Ok(())
    );
    assert!(!path.exists());
    assert_eq!(
        crate::resident_state::process_start_marker(process_id).unwrap(),
        actual
    );
    fs::remove_dir_all(root).expect("test directory should be removable");
}

#[cfg(unix)]
#[test]
fn update_retirement_refuses_a_redirected_lease_directory() {
    let root = test_directory("retire-redirected-directory");
    let unrelated = test_directory("retire-unrelated-directory");
    let marker = unrelated.join("client-unrelated.lease");
    fixture_file(&marker, b"unrelated synthetic bytes");
    let directory = root.join(LEASE_DIRECTORY);
    std::os::unix::fs::symlink(&unrelated, &directory).unwrap();
    let digest =
        crate::resident_state::runtime_digest().expect("runtime digest should be available");
    assert!(
        retire_clients_for_update(&root, &digest, Instant::now() + Duration::from_secs(2)).is_err()
    );
    assert!(fs::symlink_metadata(directory)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(fs::read(marker).unwrap(), b"unrelated synthetic bytes");
    fs::remove_dir_all(root).expect("test directory should be removable");
    fs::remove_dir_all(unrelated).expect("test directory should be removable");
}

/// A main thread that ended alone leaves its process listed as ended while the
/// other threads still run, so that process keeps its lease.
#[test]
fn a_process_counts_as_ended_only_when_no_other_thread_runs() {
    use crate::resident_process_identity::stat_shows_ended_process;
    let line = |state: &str, threads: &str| {
        format!("41 (a) Z b) {state} 1 41 41 0 -1 4 0 0 0 0 0 0 0 0 20 0 {threads} 0 900 0 0")
    };
    assert!(stat_shows_ended_process(&line("Z", "1")));
    assert!(!stat_shows_ended_process(&line("Z", "2")));
    assert!(!stat_shows_ended_process(&line("S", "1")));
    assert!(!stat_shows_ended_process(&line("Z", "?")));
    assert!(!stat_shows_ended_process("41 (a) Z 1 41"));
}
