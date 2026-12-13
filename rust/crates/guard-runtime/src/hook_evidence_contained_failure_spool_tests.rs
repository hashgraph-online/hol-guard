use super::*;

fn failure(reason_code: &str) -> SpooledFailure {
    SpooledFailure {
        occurred_at: "2026-01-02T03:04:05.000000+00:00".to_owned(),
        harness: "omp".to_owned(),
        kind: "unauthorized".to_owned(),
        reason_code: reason_code.to_owned(),
        exit_code: 126,
        diagnosis: Diagnosis {
            cause: Some("resident_ack_timeout".to_owned()),
            direct_defer: None,
            authority_elapsed_ms: Some(31_000),
        },
    }
}

fn names(home: &Path) -> Vec<String> {
    spooled_names(&spool_directory(home))
}

#[test]
fn saved_failures_drain_oldest_first_and_once() {
    let home = tempfile::tempdir().unwrap();
    assert!(spool(home.path(), &failure("first")));
    std::thread::sleep(Duration::from_millis(2));
    assert!(spool(home.path(), &failure("second")));
    let mut seen = Vec::new();
    let taken = drain(home.path(), |saved| {
        seen.push(saved.reason_code.clone());
        true
    });
    assert_eq!(taken, 2);
    assert_eq!(seen, ["first", "second"]);
    assert!(names(home.path()).is_empty());
    assert_eq!(drain(home.path(), |_| panic!("already drained")), 0);
}

#[test]
fn a_refused_failure_stays_saved_for_the_next_drain() {
    let home = tempfile::tempdir().unwrap();
    assert!(spool(home.path(), &failure("kept")));
    assert_eq!(drain(home.path(), |_| false), 0);
    let mut seen = Vec::new();
    drain(home.path(), |saved| {
        seen.push(saved.clone());
        true
    });
    assert_eq!(seen, [failure("kept")]);
}

#[test]
fn the_saved_file_holds_codes_only() {
    let home = tempfile::tempdir().unwrap();
    assert!(spool(home.path(), &failure("fixture_denial")));
    let [name] = names(home.path()).try_into().unwrap();
    let text = std::fs::read_to_string(spool_directory(home.path()).join(name)).unwrap();
    let saved: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mut keys: Vec<_> = saved.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "diagnosis",
            "exit_code",
            "harness",
            "kind",
            "occurred_at",
            "reason_code"
        ]
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let directory = std::fs::metadata(spool_directory(home.path())).unwrap();
        assert_eq!(directory.permissions().mode() & 0o077, 0);
    }
}

#[test]
fn invalid_failures_are_never_saved_or_recorded() {
    let home = tempfile::tempdir().unwrap();
    assert!(!spool(home.path(), &failure("has space")));
    assert!(!spool(
        Path::new("relative-home"),
        &failure("fixture_denial")
    ));
    assert!(names(home.path()).is_empty());
    // A file that is not a saved failure is dropped, not recorded.
    assert!(spool(home.path(), &failure("fixture_denial")));
    let [name] = names(home.path()).try_into().unwrap();
    let path = spool_directory(home.path()).join(name);
    crate::managed_resident::private_file::write_private(&path, b"{\"harness\":1}", home.path())
        .unwrap();
    assert_eq!(drain(home.path(), |_| panic!("not a failure")), 0);
    assert!(names(home.path()).is_empty());
}

#[test]
fn the_directory_is_bounded() {
    let home = tempfile::tempdir().unwrap();
    for _ in 0..MAX_SPOOLED {
        assert!(spool(home.path(), &failure("fixture_denial")));
    }
    assert!(!spool(home.path(), &failure("fixture_denial")));
    assert_eq!(names(home.path()).len(), MAX_SPOOLED);
    let mut taken = 0;
    drain(home.path(), |_| {
        taken += 1;
        true
    });
    assert_eq!(taken, DRAIN_PAGE);
}

#[cfg(unix)]
#[test]
fn a_planted_symlink_is_never_followed_or_removed() {
    let home = tempfile::tempdir().unwrap();
    assert!(spool(home.path(), &failure("fixture_denial")));
    let target = home.path().join("elsewhere.json");
    std::fs::write(&target, serde_json::to_vec(&failure("planted")).unwrap()).unwrap();
    let link = spool_directory(home.path()).join("0000000000000000-planted.json");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let mut seen = Vec::new();
    drain(home.path(), |saved| {
        seen.push(saved.reason_code.clone());
        true
    });
    assert_eq!(seen, ["fixture_denial"]);
    assert!(std::fs::symlink_metadata(&link).is_ok());
    assert!(target.exists());
}
