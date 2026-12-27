use super::*;
use crate::audit::refusal_event;
use crate::policy::Refusal;

fn lines(path: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn each_event_is_one_line_with_its_time() {
    let home = tempfile::tempdir().unwrap();
    let audit = FileAudit::open(home.path()).unwrap();
    audit.record(&refusal_event("s1", Refusal::RawAddress, None));
    let recorded = lines(audit.path());
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0]["session"], "s1");
    assert_eq!(recorded[0]["refusal"], "broker_raw_address");
    assert!(recorded[0]["at_ms"].as_u64().unwrap() > 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(audit.path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn the_log_rotates_at_its_cap_and_on_restart() {
    let home = tempfile::tempdir().unwrap();
    let audit = FileAudit::with_cap(home.path(), 700).unwrap();
    for _ in 0..6 {
        audit.record(&refusal_event("s1", Refusal::RawAddress, None));
    }
    let previous = audit.path().with_file_name(PREVIOUS_FILE);
    assert!(!lines(&previous).is_empty());
    assert!(std::fs::metadata(audit.path()).unwrap().len() <= 700);
    drop(audit);
    let restarted = FileAudit::open(home.path()).unwrap();
    assert!(lines(restarted.path()).is_empty());
}

#[test]
fn every_record_is_chained_to_the_one_before_across_rotation_and_restart() {
    let home = tempfile::tempdir().unwrap();
    let audit = FileAudit::with_cap(home.path(), 600).unwrap();
    for _ in 0..4 {
        audit.record(&refusal_event("s1", Refusal::RawAddress, None));
    }
    drop(audit);
    let restarted = FileAudit::with_cap(home.path(), 600).unwrap();
    restarted.record(&refusal_event("s1", Refusal::RawAddress, None));
    let recorded = lines(restarted.path());
    assert_eq!(recorded.len(), 1);
    // The restart moved the earlier records aside and carried the chain on.
    let previous = lines(&restarted.path().with_file_name(PREVIOUS_FILE));
    let last = previous.last().unwrap();
    assert_eq!(recorded[0]["prev"], last["mac"]);
    assert_eq!(
        recorded[0]["seq"].as_u64().unwrap(),
        last["seq"].as_u64().unwrap() + 1
    );
    let verified = crate::audit_chain::verify(home.path(), MAX_AUDIT_BYTES).unwrap();
    assert_eq!(verified.broken, None);
    assert!(verified.records >= 2);
    assert_eq!(verified.last_seq, Some(5));
}

#[test]
fn an_opening_record_is_kept_before_the_broker_is_told_to_go_ahead() {
    let home = tempfile::tempdir().unwrap();
    let audit = FileAudit::open(home.path()).unwrap();
    let mut opening = refusal_event("s1", Refusal::RawAddress, None);
    opening.phase = Some(crate::audit::OPEN);
    assert!(audit.admit(&opening));
    let recorded = lines(audit.path());
    assert_eq!(recorded[0]["phase"], "open");
}

#[cfg(unix)]
#[test]
fn a_log_that_cannot_move_aside_refuses_to_admit() {
    use std::os::unix::fs::PermissionsExt;
    if nix::unistd::geteuid().is_root() {
        // Root writes through a locked directory, so the lock proves nothing.
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let audit = FileAudit::with_cap(home.path(), 700).unwrap();
    let directory = audit.path().parent().unwrap().to_path_buf();
    let event = refusal_event("s1", Refusal::RawAddress, None);
    // Fill the log to its cap, then lock the store so the next rotation fails.
    while std::fs::metadata(audit.path()).unwrap().len() < 420 {
        assert!(audit.admit(&event));
    }
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o500)).unwrap();
    let admitted = audit.admit(&event);
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!admitted);
    // Once the store opens again, records continue on the same chain.
    assert!(audit.admit(&event));
    let verified = crate::audit_chain::verify(home.path(), MAX_AUDIT_BYTES).unwrap();
    assert_eq!(verified.broken, None);
}

/// Three records in a log with one before it, so a loss has a previous log to
/// leave alone.
fn log_with_a_previous_one(home: &Path) -> FileAudit {
    let event = refusal_event("s1", Refusal::RawAddress, None);
    let first = FileAudit::open(home).unwrap();
    assert!(first.admit(&event));
    drop(first);
    let audit = FileAudit::open(home).unwrap();
    assert!(audit.admit(&event));
    assert!(audit.admit(&event));
    audit
}

fn set_aside(audit: &FileAudit) -> Vec<PathBuf> {
    std::fs::read_dir(audit.path().parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            let name = path.file_name().unwrap().to_string_lossy();
            name.starts_with(ASIDE_PREFIX)
        })
        .collect()
}

#[test]
fn a_log_removed_while_open_is_started_again_and_says_so() {
    let home = tempfile::tempdir().unwrap();
    let audit = log_with_a_previous_one(home.path());
    let previous = audit.path().with_file_name(PREVIOUS_FILE);
    let earlier = lines(&previous);
    std::fs::remove_file(audit.path()).unwrap();
    assert!(audit.admit(&refusal_event("s2", Refusal::RawAddress, None)));
    let recorded = lines(audit.path());
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0]["phase"], LOG_MISSING);
    assert_eq!(recorded[0]["seq"], 4);
    assert_eq!(recorded[1]["session"], "s2");
    assert_eq!(lines(&previous), earlier);
    // The two records that went with the old log break the chain.
    let verified = crate::audit_chain::verify(home.path(), MAX_AUDIT_BYTES).unwrap();
    assert_eq!(verified.broken.unwrap().reason, "link");
}

#[test]
fn a_file_put_in_the_logs_place_is_kept_aside_and_never_over_the_previous_log() {
    let home = tempfile::tempdir().unwrap();
    let audit = log_with_a_previous_one(home.path());
    let previous = audit.path().with_file_name(PREVIOUS_FILE);
    let earlier = lines(&previous);
    std::fs::rename(audit.path(), home.path().join("moved.jsonl")).unwrap();
    std::fs::write(audit.path(), b"not a record\n").unwrap();
    assert!(audit.admit(&refusal_event("s2", Refusal::RawAddress, None)));
    let recorded = lines(audit.path());
    assert_eq!(recorded[0]["phase"], LOG_REPLACED);
    assert_eq!(recorded[1]["session"], "s2");
    assert_eq!(lines(&previous), earlier);
    let aside = set_aside(&audit);
    assert_eq!(aside.len(), 1);
    assert_eq!(std::fs::read(&aside[0]).unwrap(), b"not a record\n");
}

#[test]
fn a_log_cut_in_place_is_kept_aside_and_a_new_one_says_so() {
    let home = tempfile::tempdir().unwrap();
    let audit = log_with_a_previous_one(home.path());
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(audit.path())
        .unwrap();
    file.set_len(0).unwrap();
    assert!(audit.admit(&refusal_event("s2", Refusal::RawAddress, None)));
    let recorded = lines(audit.path());
    assert_eq!(recorded[0]["phase"], LOG_CHANGED);
    assert_eq!(recorded[1]["session"], "s2");
    assert_eq!(set_aside(&audit).len(), 1);
}

#[cfg(unix)]
#[test]
fn a_link_in_the_logs_place_is_not_followed() {
    let home = tempfile::tempdir().unwrap();
    let audit = log_with_a_previous_one(home.path());
    let previous = audit.path().with_file_name(PREVIOUS_FILE);
    let earlier = lines(&previous);
    // The link names the very file the broker holds open.
    let moved = home.path().join("moved.jsonl");
    std::fs::rename(audit.path(), &moved).unwrap();
    std::os::unix::fs::symlink(&moved, audit.path()).unwrap();
    let before = std::fs::read(&moved).unwrap();
    assert!(audit.admit(&refusal_event("s2", Refusal::RawAddress, None)));
    assert_eq!(std::fs::read(&moved).unwrap(), before);
    assert!(std::fs::symlink_metadata(audit.path()).unwrap().is_file());
    assert_eq!(lines(audit.path())[0]["phase"], LOG_REPLACED);
    drop(audit);

    // The same link met at start does not take the previous log's place.
    let path = custody_directory(home.path()).join(AUDIT_FILE);
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&moved, &path).unwrap();
    let restarted = FileAudit::open(home.path()).unwrap();
    assert!(restarted.admit(&refusal_event("s3", Refusal::RawAddress, None)));
    assert_eq!(lines(restarted.path())[0]["phase"], LOG_REPLACED);
    assert_eq!(lines(&previous), earlier);
}

#[cfg(unix)]
#[test]
fn a_lost_log_that_cannot_be_started_again_refuses_to_admit() {
    use std::os::unix::fs::PermissionsExt;
    if nix::unistd::geteuid().is_root() {
        // Root writes through a locked directory, so the lock proves nothing.
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let audit = log_with_a_previous_one(home.path());
    let directory = audit.path().parent().unwrap().to_path_buf();
    let event = refusal_event("s2", Refusal::RawAddress, None);
    std::fs::remove_file(audit.path()).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o500)).unwrap();
    let admitted = [audit.admit(&event), audit.admit(&event)];
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(admitted, [false, false]);
    // The gap is still named once a new log can be made.
    assert!(audit.admit(&event));
    assert_eq!(lines(audit.path())[0]["phase"], LOG_MISSING);
}

/// The session and phase of every record readers see, oldest log first.
fn seen(home: &Path) -> Vec<(String, String)> {
    let text = |record: &serde_json::Map<String, serde_json::Value>, name: &str| {
        let value = record.get(name).and_then(serde_json::Value::as_str);
        value.unwrap_or("").to_owned()
    };
    crate::audit_chain::records(home, MAX_AUDIT_BYTES)
        .iter()
        .map(|record| (text(record, "session"), text(record, "phase")))
        .collect()
}

#[test]
fn two_brokers_on_one_home_never_read_each_other_as_a_loss() {
    let home = tempfile::tempdir().unwrap();
    let old = FileAudit::open(home.path()).unwrap();
    assert!(old.admit(&refusal_event("old", Refusal::RawAddress, None)));
    let new = FileAudit::open(home.path()).unwrap();
    for _ in 0..3 {
        assert!(new.admit(&refusal_event("new", Refusal::RawAddress, None)));
        assert!(old.admit(&refusal_event("old", Refusal::RawAddress, None)));
    }
    assert!(set_aside(&new).is_empty());
    let seen = seen(home.path());
    assert!(seen.iter().all(|(_, phase)| phase.is_empty()));
    assert_eq!(seen.iter().filter(|(name, _)| name == "old").count(), 4);
    assert_eq!(seen.iter().filter(|(name, _)| name == "new").count(), 3);
}

#[test]
fn a_rotation_at_the_cap_and_a_restart_are_not_a_loss() {
    let home = tempfile::tempdir().unwrap();
    let event = refusal_event("s1", Refusal::RawAddress, None);
    for _ in 0..3 {
        let audit = FileAudit::with_cap(home.path(), 700).unwrap();
        for _ in 0..7 {
            assert!(audit.admit(&event));
            assert!(seen(home.path()).iter().all(|(_, phase)| phase.is_empty()));
        }
        assert!(set_aside(&audit).is_empty());
    }
    let verified = crate::audit_chain::verify(home.path(), MAX_AUDIT_BYTES).unwrap();
    assert_eq!((verified.broken, verified.last_seq), (None, Some(21)));
}

#[test]
fn a_few_replaced_logs_are_kept_and_then_the_broker_refuses() {
    let home = tempfile::tempdir().unwrap();
    let audit = log_with_a_previous_one(home.path());
    let event = refusal_event("s2", Refusal::RawAddress, None);
    for round in 0..=MAX_ASIDE {
        std::fs::remove_file(audit.path()).unwrap();
        std::fs::write(audit.path(), format!("foreign {round}\n")).unwrap();
        assert_eq!(audit.admit(&event), round < MAX_ASIDE);
    }
    let aside = set_aside(&audit);
    assert_eq!(aside.len(), MAX_ASIDE);
    // The file that could not be moved is untouched, and moving one of the
    // kept files away lets the broker record again.
    let left = std::fs::read(audit.path()).unwrap();
    assert_eq!(left, format!("foreign {MAX_ASIDE}\n").into_bytes());
    assert!(!audit.admit(&event));
    std::fs::remove_file(&aside[0]).unwrap();
    assert!(audit.admit(&event));
    assert_eq!(lines(audit.path())[0]["phase"], LOG_REPLACED);
}

#[test]
fn a_foreign_log_met_at_start_does_not_take_the_previous_logs_place() {
    let home = tempfile::tempdir().unwrap();
    let audit = log_with_a_previous_one(home.path());
    let path = audit.path().to_path_buf();
    let previous = path.with_file_name(PREVIOUS_FILE);
    let earlier = lines(&previous);
    drop(audit);
    let forged = [
        "not a record\n".to_owned(),
        "{\"session\":\"s9\"}\n".to_owned(),
        format!(
            "{{\"seq\":900,\"prev\":\"{0}\",\"mac\":\"{0}\"}}\n",
            crate::audit_chain::GENESIS
        ),
    ];
    for text in forged {
        std::fs::remove_file(&path).unwrap();
        crate::custody::create_private(&path)
            .and_then(|mut file| std::io::Write::write_all(&mut file, text.as_bytes()))
            .unwrap();
        let restarted = FileAudit::open(home.path()).unwrap();
        assert!(restarted.admit(&refusal_event("s2", Refusal::RawAddress, None)));
        let recorded = lines(&path);
        assert_eq!(recorded[0]["phase"], LOG_REPLACED);
        // The chain goes on from the log that is this home's.
        assert_eq!(recorded[0]["prev"], earlier.last().unwrap()["mac"]);
        assert_eq!(lines(&previous), earlier);
    }
    assert_eq!(set_aside(&FileAudit::open(home.path()).unwrap()).len(), 3);
}
