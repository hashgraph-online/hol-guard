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

fn entry(at: u32, harness: &str, rung: u8) -> super::Entry {
    super::Entry {
        at: format!("2026-01-01T00:00:00.{at:06}+00:00"),
        harness: harness.to_owned(),
        rung,
    }
}

#[test]
fn compaction_drops_repeated_rungs_and_keeps_every_transition() {
    let kept = super::condensed(vec![
        entry(1, "harness-a", 0),
        entry(2, "harness-a", 1),
        entry(3, "harness-b", 1),
        entry(4, "harness-a", 1),
        entry(5, "harness-a", 0),
    ]);
    let seen: Vec<(String, u8)> = kept.into_iter().map(|e| (e.harness, e.rung)).collect();
    assert_eq!(
        seen,
        vec![
            ("harness-a".to_owned(), 1),
            ("harness-b".to_owned(), 1),
            ("harness-a".to_owned(), 0)
        ]
    );
}

#[test]
fn a_long_history_keeps_each_harness_carry_in_rung() {
    let mut entries = vec![entry(0, "quiet", 1)];
    for index in 1..=(super::KEEP_ENTRIES as u32 + 10) {
        entries.push(entry(index, "busy", u8::try_from(index % 2).unwrap()));
    }
    let kept = super::condensed(entries);
    assert!(kept.len() <= super::KEEP_ENTRIES + 2);
    // The quiet harness's only line was cut, and its rung is carried forward.
    assert!(kept.iter().any(|e| e.harness == "quiet" && e.rung == 1));
    let at_carry = kept
        .iter()
        .find(|e| e.harness == "quiet")
        .map(|e| e.at.clone());
    assert_eq!(
        at_carry,
        Some(
            kept.iter()
                .find(|e| e.harness == "busy")
                .unwrap()
                .at
                .clone()
        )
    );
}

#[test]
fn an_append_past_the_size_bound_compacts_the_file_in_place() {
    let home = tempfile::tempdir().expect("home");
    let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    for index in 0..8_000_i64 {
        let at = start + chrono::Duration::seconds(index);
        assert!(append_at(home.path(), "harness-a", 1, at));
    }
    let length = std::fs::metadata(path(home.path())).expect("file").len();
    assert!(length < super::COMPACT_BYTES, "file stayed {length} bytes");
    let entries = read(home.path());
    // Compaction ran at least once: the repeats before it are gone.
    assert!(entries.len() < 2_500, "{} lines kept", entries.len());
    assert!(entries.iter().all(|entry| entry.rung == 1));
}

#[test]
fn a_file_past_the_read_cap_still_shows_its_newest_lines() {
    let home = tempfile::tempdir().expect("home");
    let mut text = String::from("x\n");
    text.push_str(&"filler line that is not json\n".repeat(160_000));
    text.push_str("{\"at\":\"2026-01-04T00:00:00+00:00\",\"harness\":\"h\",\"rung\":2}\n");
    assert!(text.len() as u64 > super::MAX_BYTES);
    std::fs::write(path(home.path()), text).expect("write");
    let entries = read(home.path());
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].rung, 2);
}

#[cfg(unix)]
#[test]
fn an_unreadable_timeline_is_not_rewritten_by_compaction() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().expect("home");
    let file = path(home.path());
    let line =
        "{\"at\":\"2026-01-01T00:00:00.000000+00:00\",\"harness\":\"harness-a\",\"rung\":1}\n";
    std::fs::write(&file, line.repeat(8_000)).expect("write");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o200)).expect("mode");
    // A process that may read it anyway (root) cannot show the case.
    if std::fs::File::open(&file).is_ok() {
        return;
    }
    let before = std::fs::metadata(&file).expect("file").len();
    assert!(append_at(home.path(), "harness-a", 0, Utc::now()));
    let after = std::fs::metadata(&file).expect("file").len();
    assert!(after > before, "history was replaced: {before} -> {after}");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("mode");
    assert!(read(home.path()).len() >= 8_000);
}
