use super::*;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[test]
fn generation_parser_rejects_zero_and_non_numeric() {
    assert!(parse_generation("0").is_err());
    assert!(parse_generation("not-a-number").is_err());
    assert_eq!(parse_generation("7").unwrap(), 7);
}

#[cfg(unix)]
#[test]
fn startup_wait_honors_remaining_caller_budget() {
    let root = std::env::temp_dir().join(format!(
        "hol-guard-startup-budget-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let lock = crate::resident_state::acquire_startup_lock(&root)
        .unwrap()
        .unwrap();
    let caller_budget = Duration::from_secs(2);
    let scheduling_allowance = Duration::from_millis(500);
    let started = Instant::now();
    let result = client_request(&root, b"{}", caller_budget);
    let elapsed = started.elapsed();
    drop(lock);
    fs::remove_dir_all(&root).unwrap();

    assert!(matches!(
        result.unwrap_err().as_str(),
        "native_resident_start_in_progress" | "native_client_deadline_exceeded"
    ));
    assert!(
        elapsed >= Duration::from_millis(1_500),
        "premature startup failure: {elapsed:?}"
    );
    assert!(
        elapsed < caller_budget + scheduling_allowance,
        "startup exceeded the caller deadline: {elapsed:?}"
    );
}

/// Concurrent cold callers share the start already in flight. While one
/// caller holds the home-wide startup lock, every other caller waits within
/// its own budget for that resident and never starts one of its own.
#[cfg(unix)]
#[test]
fn concurrent_callers_share_the_start_in_flight() {
    let root = std::env::temp_dir().join(format!(
        "hol-guard-startup-single-flight-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let lock = crate::resident_state::acquire_startup_lock(&root)
        .unwrap()
        .unwrap();
    let caller_budget = Duration::from_millis(1_500);
    let scheduling_allowance = Duration::from_millis(750);
    let started = Instant::now();
    let results: Vec<Result<Vec<u8>, String>> = std::thread::scope(|scope| {
        let callers: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| client_request(&root, b"{}", caller_budget)))
            .collect();
        callers
            .into_iter()
            .map(|caller| caller.join().expect("caller thread"))
            .collect()
    });
    let elapsed = started.elapsed();
    drop(lock);
    let spawn_marks: Vec<String> = walk_names(&root)
        .into_iter()
        .filter(|name| name == "restart-budget.lock" || name == "lifecycle-journal.json")
        .collect();
    fs::remove_dir_all(&root).unwrap();

    for result in &results {
        assert!(
            matches!(
                result.as_ref().map_err(String::as_str),
                Err("native_resident_start_in_progress" | "native_client_deadline_exceeded")
            ),
            "a waiter must not answer or start: {result:?}"
        );
    }
    assert!(
        spawn_marks.is_empty(),
        "a waiter reached the spawn step: {spawn_marks:?}"
    );
    assert!(
        elapsed < caller_budget + scheduling_allowance,
        "waiters outlived their budget: {elapsed:?}"
    );
}

#[cfg(unix)]
fn walk_names(root: &std::path::Path) -> Vec<String> {
    // An unreadable directory fails the test: skipping it could hide a
    // start attempt's marks.
    let mut names = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let entries = fs::read_dir(&directory)
            .unwrap_or_else(|error| panic!("read {}: {error}", directory.display()));
        for entry in entries {
            let entry = entry.expect("directory entry");
            if entry.file_type().expect("entry type").is_dir() {
                pending.push(entry.path());
            }
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names
}

#[test]
fn zero_client_timeout_rejects_before_state_mutation() {
    let root = std::env::temp_dir().join(format!(
        "hol-guard-managed-zero-timeout-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));

    assert_eq!(
        client_request(&root, br"{}", Duration::ZERO),
        Err("native_client_deadline_exceeded".to_owned())
    );
    assert!(!root.exists());
}

#[test]
fn expired_client_deadline_rejects_before_request_setup() {
    let root = std::env::temp_dir().join(format!(
        "hol-guard-managed-expired-deadline-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    fs::create_dir(&root).expect("test state directory should be created");
    let client_lease = lease::acquire(&root).expect("test lease should be acquired");

    let result = client_request_with_deadline(
        &root,
        br"{}",
        Instant::now() - Duration::from_millis(1),
        &client_lease,
    );
    assert_eq!(result, Err("native_client_deadline_exceeded".to_owned()));

    drop(client_lease);
    fs::remove_dir_all(root).expect("test state directory should be removable");
}

#[cfg(unix)]
#[test]
fn client_request_cannot_spawn_while_update_barrier_is_held() {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let root = std::env::temp_dir().join(format!(
        "hol-guard-managed-update-barrier-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    fs::create_dir(&root).expect("test state directory should be created");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let lock_path = root.join(crate::resident_update_lock::RESIDENT_UPDATE_LOCK_FILE_NAME);
    let digest = runtime_digest().unwrap();
    let mut update_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    update_file
        .write_all(format!("{digest}\n").as_bytes())
        .unwrap();
    update_file.sync_all().unwrap();
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs2::FileExt::try_lock_exclusive(&update_file).unwrap();
    let client_lease = lease::acquire(&root).expect("test lease should be acquired");

    let result = client_request_with_deadline(
        &root,
        br"{}",
        Instant::now() + Duration::from_secs(1),
        &client_lease,
    );
    assert_eq!(result, Err("native_resident_update_in_progress".to_owned()));
    let spawned_scope = fs::read_dir(&root)
        .unwrap()
        .filter_map(Result::ok)
        .any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("resident-v3-")
        });
    assert!(
        !spawned_scope,
        "blocked request must not create resident state"
    );

    drop(client_lease);
    fs2::FileExt::unlock(&update_file).unwrap();
    drop(update_file);
    fs::remove_dir_all(root).expect("test state directory should be removable");
}

#[test]
fn client_stream_eof_is_clean_and_partial_headers_fail_closed() {
    use std::io::Cursor;

    assert_eq!(
        read_client_stream_frame(&mut Cursor::new(Vec::<u8>::new())).unwrap(),
        None
    );
    let error = read_client_stream_frame(&mut Cursor::new(vec![0, 0])).unwrap_err();
    assert_eq!(error, "native_client_stream_frame_truncated");
}

#[test]
fn client_stream_frames_are_bounded_and_big_endian() {
    use std::io::Cursor;

    let mut encoded = Vec::new();
    write_client_stream_frame(&mut encoded, b"{}").unwrap();
    assert_eq!(&encoded[..4], &[0, 0, 0, 2]);
    assert_eq!(
        read_client_stream_frame(&mut Cursor::new(encoded)).unwrap(),
        Some(b"{}".to_vec())
    );
    let oversized = vec![0xff; crate::MAX_NATIVE_RESPONSE_BYTES + 1];
    assert_eq!(
        write_client_stream_frame(&mut Vec::new(), &oversized).unwrap_err(),
        "native_client_stream_response_too_large"
    );
}

#[test]
fn client_leases_keep_shared_resident_alive_until_last_client_closes() {
    let root = std::env::temp_dir().join(format!(
        "hol-guard-managed-client-lease-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let digest = runtime_digest().unwrap();
    let first = lease::acquire(&root).unwrap();
    let second = lease::acquire(&root).unwrap();
    assert!(lease::any_live(&root, &digest));
    let foreign = root
        .join("resident-client-leases.v1")
        .join("client-foreign.lease");
    fs::write(
        &foreign,
        format!(
            "{}\n{}\n{}\n",
            std::process::id(),
            process_start_marker(std::process::id()).unwrap(),
            "f".repeat(64)
        ),
    )
    .unwrap();
    #[cfg(windows)]
    crate::resident_state::protect_windows_private_path(&foreign, false, &root).unwrap();
    assert!(lease::any_live_for_home(&root));
    drop(first);
    assert!(lease::any_live(&root, &digest));
    drop(second);
    assert!(!lease::any_live(&root, &digest));
    fs::remove_file(foreign).unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn retire_clients_for_update_terminates_exact_process() {
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    if let Some(root) = std::env::var_os("HOL_GUARD_LEASE_RETIRE_CHILD") {
        let root = PathBuf::from(root);
        let _lease = lease::acquire(&root).expect("child lease should be acquired");
        fs::write(root.join("child-ready"), []).expect("child readiness marker should be written");
        // Outlive the parent's retirement budget; a normal fixture exit is not proof of retirement.
        std::thread::sleep(Duration::from_secs(120));
        return;
    }
    let root = std::env::temp_dir().join(format!(
        "hol-guard-managed-lease-retire-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let test_name = "managed_resident::tests::retire_clients_for_update_terminates_exact_process";
    let mut child = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .env("HOL_GUARD_LEASE_RETIRE_CHILD", &root)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    for _ in 0..6_000 {
        if root.join("child-ready").is_file() || child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if !root.join("child-ready").is_file() {
        let _ = child.kill();
        let _ = child.wait();
        let _ = fs::remove_dir_all(&root);
        panic!("child did not acquire a lease");
    }
    let digest = runtime_digest().unwrap();
    // This correctness test authenticates the entire test executable. LLVM
    // coverage makes that unoptimized binary much larger than the shipped
    // runtime, so fingerprinting must not consume the fixture's stop budget.
    // Production stop deadlines remain unchanged in stop_managed.
    let retirement =
        lease::retire_clients_for_update(&root, &digest, Instant::now() + Duration::from_secs(60));
    if let Err(error) = retirement {
        let _ = child.kill();
        let _ = child.wait();
        let _ = fs::remove_dir_all(&root);
        panic!("authenticated client retirement should succeed: {error}");
    }
    let status = child.wait().unwrap();
    assert!(!status.success(), "retired client should not exit normally");
    let remaining_leases = fs::read_dir(root.join("resident-client-leases.v1"))
        .unwrap()
        .filter_map(Result::ok)
        .any(|entry| entry.file_name().to_string_lossy().ends_with(".lease"));
    assert!(
        !remaining_leases,
        "retired lease should be removed by identity"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn stale_lease_cleanup_requires_a_dead_process_identity() {
    let root = std::env::temp_dir().join(format!(
        "hol-guard-managed-stale-lease-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let directory = root.join("resident-client-leases.v1");
    fs::create_dir(&directory).unwrap();
    let current_process_lease = directory.join("client-current.lease");
    fs::write(
        &current_process_lease,
        format!(
            "{}\n{}\n{}\n",
            std::process::id(),
            process_start_marker(std::process::id()).unwrap(),
            "f".repeat(64)
        ),
    )
    .unwrap();
    let dead_process_lease = directory.join("client-dead.lease");
    fs::write(
        &dead_process_lease,
        "4294967295\nstale\n".to_owned() + &"e".repeat(64) + "\n",
    )
    .unwrap();
    #[cfg(windows)]
    {
        crate::resident_state::protect_windows_private_path(&directory, true, &root).unwrap();
        crate::resident_state::protect_windows_private_path(&current_process_lease, false, &root)
            .unwrap();
        crate::resident_state::protect_windows_private_path(&dead_process_lease, false, &root)
            .unwrap();
    }
    std::thread::sleep(lease::LEASE_EXPIRY + Duration::from_millis(100));
    assert!(!lease::any_live_for_home(&root));
    // Expired leases are drained even when the owning process is still running.
    assert!(!current_process_lease.exists());
    assert!(!dead_process_lease.exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn lease_directory_overflow_fails_closed_without_unbounded_collection() {
    let root = std::env::temp_dir().join(format!(
        "hol-guard-managed-lease-overflow-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    fs::create_dir_all(root.join("resident-client-leases.v1")).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(
            root.join("resident-client-leases.v1"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    #[cfg(windows)]
    {
        crate::resident_state::protect_windows_private_path(&root, true, &root).unwrap();
        crate::resident_state::protect_windows_private_path(
            &root.join("resident-client-leases.v1"),
            true,
            &root,
        )
        .unwrap();
    }
    for index in 0..=64 {
        let path = root
            .join("resident-client-leases.v1")
            .join(format!("client-{index:03}.lease"));
        fs::write(&path, format!("4294967295\nstale\n{}\n", "e".repeat(64))).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        #[cfg(windows)]
        crate::resident_state::protect_windows_private_path(&path, false, &root).unwrap();
    }
    assert!(lease::any_live_for_home(&root));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn owner_liveness_expires_after_launcher_and_all_clients_disappear() {
    use std::fs;
    use std::time::Duration;

    let root = std::env::temp_dir().join(format!(
        "hol-guard-managed-owner-liveness-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let lease = lease::acquire(&root).unwrap();
    let digest = runtime_digest().unwrap();
    let alive = managed_owner_liveness(&root, 1, "never-matches".to_owned(), &digest);
    std::thread::sleep(Duration::from_millis(150));
    assert!(alive.load(Ordering::Acquire));
    drop(lease);
    for _ in 0..40 {
        if !alive.load(Ordering::Acquire) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!alive.load(Ordering::Acquire));
    fs::remove_dir_all(root).unwrap();
}

#[path = "managed_resident_supervised_exit_tests.rs"]
mod supervised_exit_tests;

#[path = "managed_resident_owner_lock_tests.rs"]
mod owner_lock_tests; // includes managed_owner_lock_rejects_second_process contention proof

#[path = "managed_resident_retry_tests.rs"]
mod retry_tests;

#[test]
fn a_generation_bound_stop_names_only_the_resident_it_checked() {
    // Recovery checks one resident and then stops it. A replacement started
    // in between has a new start marker and must be left alone.
    let state = crate::resident_state::ResidentState {
        schema: String::new(),
        generation: 1,
        process_id: 4242,
        process_start_marker: "checked-start".to_owned(),
        owner_process_id: 1,
        owner_process_start_marker: String::new(),
        runtime_sha256: String::new(),
        transport: String::new(),
        endpoint: String::new(),
        unix_endpoint_identity: None,
        token_hex: String::new(),
        created_ms: 1,
        state_mac: String::new(),
    };
    assert!(names_resident(None, &state));
    assert!(names_resident(Some((4242, "checked-start")), &state));
    assert!(!names_resident(Some((4242, "replacement-start")), &state));
    assert!(!names_resident(Some((4243, "checked-start")), &state));
}
