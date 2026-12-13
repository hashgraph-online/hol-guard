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
        failure_id: None,
    }
}

fn claimed(home: &Path) -> Vec<String> {
    names_ending(&spool_directory(home), CLAIM_SUFFIX)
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
    let mut saved = failure("fixture_denial");
    saved.failure_id = super::super::new_failure_id();
    assert!(spool(home.path(), &saved));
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
            "failure_id",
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

#[test]
fn a_claim_is_kept_until_settled_and_saved_again_when_lost() {
    let home = tempfile::tempdir().unwrap();
    assert!(spool(home.path(), &failure("claimed")));
    let taken = claim(home.path(), |_| true);
    assert_eq!(taken.len(), 1);
    // Handed over but not stored: not saved for another drain, not gone.
    assert!(names(home.path()).is_empty());
    assert_eq!(claimed(home.path()).len(), 1);
    assert!(claim(home.path(), |_| panic!("claimed once")).is_empty());
    // Lost on the way: saved again for the next drain.
    settle(home.path(), &taken, false);
    assert_eq!(names(home.path()).len(), 1);
    assert!(claimed(home.path()).is_empty());
    let taken = claim(home.path(), |_| true);
    settle(home.path(), &taken, true);
    assert!(names(home.path()).is_empty());
    assert!(claimed(home.path()).is_empty());
}

#[test]
fn a_stopped_residents_claims_are_saved_again() {
    let home = tempfile::tempdir().unwrap();
    assert!(spool(home.path(), &failure("orphan")));
    assert_eq!(claim(home.path(), |_| true).len(), 1);
    restore_claims(home.path());
    let mut seen = Vec::new();
    drain(home.path(), |saved| {
        seen.push(saved.reason_code.clone());
        true
    });
    assert_eq!(seen, ["orphan"]);
}

#[test]
fn a_claim_still_holds_its_slot() {
    let home = tempfile::tempdir().unwrap();
    for _ in 0..MAX_SPOOLED {
        assert!(spool(home.path(), &failure("fixture_denial")));
    }
    assert_eq!(claim(home.path(), |_| true).len(), DRAIN_PAGE);
    assert!(!spool(home.path(), &failure("fixture_denial")));
}

#[test]
fn a_failure_the_live_writer_took_is_not_handed_over_again() {
    let home = tempfile::tempdir().unwrap();
    let mut taken = failure("taken_live");
    taken.failure_id = super::super::new_failure_id();
    assert!(spool(home.path(), &taken));
    remember_taken(taken.failure_id.as_deref().unwrap());
    assert!(claim(home.path(), |_| panic!("already recorded")).is_empty());
    assert!(names(home.path()).is_empty());
    assert!(claimed(home.path()).is_empty());
}
