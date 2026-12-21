use chrono::{TimeZone, Utc};

use super::{append_at, path, read};

#[test]
fn lines_are_kept_in_time_order_and_bad_lines_are_skipped() {
    let home = tempfile::tempdir().expect("home");
    let early = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
    let late = Utc.with_ymd_and_hms(2026, 1, 3, 3, 4, 5).unwrap();
    assert!(append_at(home.path(), "harness-a", 0, late));
    assert!(append_at(home.path(), "harness-a", 1, early));
    std::fs::OpenOptions::new()
        .append(true)
        .open(path(home.path()))
        .and_then(|mut file| {
            use std::io::Write;
            writeln!(file, "not json")?;
            writeln!(
                file,
                "{{\"at\":\"2026-01-04T00:00:00+00:00\",\"harness\":\"h\",\"rung\":9}}"
            )
        })
        .expect("extra lines");
    let entries = read(home.path());
    assert_eq!(entries.len(), 2);
    assert_eq!((entries[0].rung, entries[1].rung), (1, 0));
    assert!(entries[0].at.starts_with("2026-01-02T03:04:05"));
    assert!(entries[0].at.ends_with("+00:00"));
}

#[test]
fn a_missing_file_reads_as_no_entries() {
    let home = tempfile::tempdir().expect("home");
    assert!(read(home.path()).is_empty());
    assert!(read(&home.path().join("absent")).is_empty());
}

#[cfg(unix)]
#[test]
fn a_directory_in_the_way_is_not_written_through() {
    let home = tempfile::tempdir().expect("home");
    std::fs::create_dir(path(home.path())).expect("dir");
    assert!(!append_at(home.path(), "harness-a", 1, Utc::now()));
}
