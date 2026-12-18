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
