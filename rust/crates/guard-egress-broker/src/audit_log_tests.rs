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
    let audit = FileAudit::with_cap(home.path(), 300).unwrap();
    for _ in 0..6 {
        audit.record(&refusal_event("s1", Refusal::RawAddress, None));
    }
    let previous = audit.path().with_file_name(PREVIOUS_FILE);
    assert!(!lines(&previous).is_empty());
    assert!(std::fs::metadata(audit.path()).unwrap().len() <= 300);
    drop(audit);
    let restarted = FileAudit::open(home.path()).unwrap();
    assert!(lines(restarted.path()).is_empty());
}
