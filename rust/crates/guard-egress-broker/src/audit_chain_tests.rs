use super::*;
use crate::audit::refusal_event;
use crate::audit_log::{FileAudit, AUDIT_FILE, MAX_AUDIT_BYTES};
use crate::policy::Refusal;
use crate::Audit;

fn written(count: usize) -> (tempfile::TempDir, std::path::PathBuf) {
    let home = tempfile::tempdir().unwrap();
    let audit = FileAudit::open(home.path()).unwrap();
    for session in 0..count {
        audit.record(&refusal_event(
            &format!("s{session}"),
            Refusal::RawAddress,
            None,
        ));
    }
    let path = audit.path().to_path_buf();
    (home, path)
}

fn rewrite(path: &Path, change: impl FnOnce(&mut Vec<String>)) {
    let mut lines: Vec<String> = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    change(&mut lines);
    std::fs::write(path, lines.join("\n") + "\n").unwrap();
}

#[test]
fn an_untouched_log_verifies_from_the_first_record() {
    let (home, _) = written(3);
    let verified = verify(home.path(), MAX_AUDIT_BYTES).unwrap();
    assert_eq!(verified.records, 3);
    assert_eq!((verified.first_seq, verified.last_seq), (Some(1), Some(3)));
    assert_eq!(verified.broken, None);
}

#[test]
fn an_edited_record_fails_its_mac() {
    let (home, path) = written(3);
    rewrite(&path, |lines| {
        lines[1] = lines[1].replace("\"s1\"", "\"s9\"")
    });
    let broken = verify(home.path(), MAX_AUDIT_BYTES)
        .unwrap()
        .broken
        .unwrap();
    assert_eq!(
        (broken.file, broken.line, broken.reason),
        (AUDIT_FILE, 2, "mac")
    );
}

#[test]
fn a_removed_record_breaks_the_link_after_it() {
    let (home, path) = written(3);
    rewrite(&path, |lines| {
        lines.remove(1);
    });
    let broken = verify(home.path(), MAX_AUDIT_BYTES)
        .unwrap()
        .broken
        .unwrap();
    assert_eq!((broken.line, broken.reason), (2, "link"));
}

#[test]
fn reordered_records_break_the_link() {
    let (home, path) = written(3);
    rewrite(&path, |lines| lines.swap(1, 2));
    let broken = verify(home.path(), MAX_AUDIT_BYTES)
        .unwrap()
        .broken
        .unwrap();
    assert_eq!(broken.reason, "link");
}

#[test]
fn records_from_before_the_chain_are_counted_and_skipped() {
    let home = tempfile::tempdir().unwrap();
    let directory = custody_directory(home.path());
    crate::custody::private_directory(&directory).unwrap();
    let older = directory.join(AUDIT_FILE);
    std::fs::write(&older, "{\"session\":\"s0\",\"route\":\"deny\"}\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&older, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let audit = FileAudit::open(home.path()).unwrap();
    audit.record(&refusal_event("s1", Refusal::RawAddress, None));
    let verified = verify(home.path(), MAX_AUDIT_BYTES).unwrap();
    assert_eq!((verified.unchained, verified.records), (1, 1));
    assert_eq!(verified.broken, None);
}

#[test]
fn a_present_key_that_cannot_be_read_is_never_replaced() {
    let home = tempfile::tempdir().unwrap();
    let directory = custody_directory(home.path());
    crate::custody::private_directory(&directory).unwrap();
    std::fs::write(directory.join(KEY_FILE), b"short").unwrap();
    assert!(load_or_create_key(&directory).is_err());
    assert_eq!(std::fs::read(directory.join(KEY_FILE)).unwrap(), b"short");
    assert!(FileAudit::open(home.path()).is_err());
}

#[test]
fn there_is_nothing_to_verify_without_a_key() {
    let home = tempfile::tempdir().unwrap();
    assert_eq!(verify(home.path(), MAX_AUDIT_BYTES), None);
}

#[test]
fn chained_records_whose_key_is_gone_break_the_chain() {
    let (home, _) = written(2);
    let directory = custody_directory(home.path());
    std::fs::remove_file(directory.join(KEY_FILE)).unwrap();
    let verified = verify(home.path(), MAX_AUDIT_BYTES).unwrap();
    assert_eq!(verified.broken.map(|at| at.reason), Some("key"));
    assert_eq!(verified.records, 0);
}

#[test]
fn a_keyless_log_with_a_line_that_is_not_a_record_breaks_the_chain() {
    let (home, path) = written(1);
    std::fs::remove_file(custody_directory(home.path()).join(KEY_FILE)).unwrap();
    // Only unchained records, then one torn line: the torn line breaks it.
    std::fs::write(&path, "{\"phase\":\"open\"}\n{\"phase\":\n").unwrap();
    let verified = verify(home.path(), MAX_AUDIT_BYTES).unwrap();
    assert_eq!(verified.broken.map(|at| at.reason), Some("unreadable"));
    std::fs::write(&path, "{\"phase\":\"open\"}\n").unwrap();
    assert_eq!(verify(home.path(), MAX_AUDIT_BYTES), None);
}

#[cfg(unix)]
#[test]
fn a_keyless_log_that_cannot_be_inspected_breaks_the_chain() {
    use std::os::unix::fs::PermissionsExt;
    let (home, _) = written(1);
    let directory = custody_directory(home.path());
    std::fs::remove_file(directory.join(KEY_FILE)).unwrap();
    // A directory nobody may search hides whether the log is there; that is
    // not "absent", so the log is never skipped as if it were.
    let mode = std::fs::metadata(&directory).unwrap().permissions().mode();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o000)).unwrap();
    let verified = verify(home.path(), MAX_AUDIT_BYTES);
    let searchable = std::fs::symlink_metadata(directory.join(AUDIT_FILE)).is_ok();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(mode)).unwrap();
    if searchable {
        // A privileged user searches any directory; nothing to show here.
        return;
    }
    assert_eq!(
        verified.and_then(|v| v.broken).map(|at| at.reason),
        Some("unreadable")
    );
}

/// Drop `mac` from a written record, keeping its other chain fields.
fn strip_mac(line: &str) -> String {
    let mut record: Map<String, Value> = serde_json::from_str(line).unwrap();
    record.remove("mac");
    serde_json::to_string(&record).unwrap()
}

#[test]
fn a_record_that_lost_only_its_mac_breaks_the_chain() {
    let (home, path) = written(2);
    rewrite(&path, |lines| lines[0] = strip_mac(&lines[0]));
    let broken = verify(home.path(), MAX_AUDIT_BYTES)
        .unwrap()
        .broken
        .unwrap();
    assert_eq!((broken.line, broken.reason), (1, "unreadable"));
    // Every mac gone still leaves the sequence behind.
    rewrite(&path, |lines| {
        for line in lines.iter_mut() {
            *line = strip_mac(line);
        }
    });
    let verified = verify(home.path(), MAX_AUDIT_BYTES).unwrap();
    assert_eq!(verified.broken.map(|at| at.reason), Some("unreadable"));
}

#[test]
fn a_keyless_record_that_lost_only_its_mac_breaks_the_chain() {
    let (home, path) = written(1);
    std::fs::remove_file(custody_directory(home.path()).join(KEY_FILE)).unwrap();
    rewrite(&path, |lines| lines[0] = strip_mac(&lines[0]));
    let verified = verify(home.path(), MAX_AUDIT_BYTES).unwrap();
    assert_eq!(verified.broken.map(|at| at.reason), Some("key"));
}
