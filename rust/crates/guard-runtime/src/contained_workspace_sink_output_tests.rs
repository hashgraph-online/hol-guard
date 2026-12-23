use super::*;

fn stream(bytes: &[u8]) -> File {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(bytes).unwrap();
    file
}

#[test]
fn replayed_output_is_display_safe() {
    assert_eq!(display_text(b"a\r\nb\x1b[0m\tc\n"), "a\nb\u{fffd}[0m\tc\n");
    assert_eq!(display_text(b"\xff"), "\u{fffd}");
}

#[test]
fn a_stream_is_read_up_to_its_limit() {
    assert_eq!(read(stream(b"abcdef"), 4), (b"abcd".to_vec(), true));
    assert_eq!(read(stream(b"abcd"), 4), (b"abcd".to_vec(), false));
}

#[test]
fn a_filter_chain_reads_the_whole_raw_stream() {
    let mut written = b"x\n".repeat(OUTPUT_LIMIT);
    written.extend_from_slice(b"\x1b[0mend\r\n");
    let shaping = Shaping::default();
    assert!(shaping.enter(false, true));
    let checked = shaping.replay_out(stream(&written), &Streamed::default());
    let (captured, cut) = shaping.leave();
    assert!(!cut);
    // The denial check still reads the first `OUTPUT_LIMIT` bytes.
    assert_eq!(checked.len(), OUTPUT_LIMIT);
    assert_eq!(captured, written);
    let last = super::super::filters::lines(&captured);
    assert_eq!(
        super::super::filters::keep(&last, "tail", 1),
        [&b"\x1b[0mend\r\n"[..]]
    );
}

#[test]
fn a_chain_result_is_limited_and_made_display_text() {
    let shaping = Shaping::default();
    assert!(shaping.enter(false, true));
    shaping.show(b"\x1b[0mend\r\n", false);
    assert_eq!(shaping.leave().0, "\u{fffd}[0mend\n".as_bytes());
    assert!(shaping.enter(false, true));
    shaping.show(&b"y".repeat(OUTPUT_LIMIT + 1), false);
    let (shown, _) = shaping.leave();
    assert_eq!(shown.len(), OUTPUT_LIMIT + TRUNCATED.len());
    assert!(shown.ends_with(TRUNCATED.as_bytes()));
}

#[test]
fn a_cut_capture_is_noted_after_the_chain_not_in_its_input() {
    let shaping = Shaping::default();
    assert!(shaping.enter(true, true));
    shaping.replay_out(
        stream(&b"x".repeat(CAPTURE_LIMIT + 1)),
        &Streamed::default(),
    );
    shaping.replay_err(stream(b"FAILED\n"), &Streamed::default());
    let (captured, cut) = shaping.leave();
    assert!(cut);
    assert_eq!(captured.len(), CAPTURE_LIMIT + b"FAILED\n".len());
    assert!(captured.ends_with(b"xFAILED\n"));
    // A filter that keeps nothing still shows the notice.
    assert!(shaping.enter(false, true));
    shaping.show(b"", cut);
    assert_eq!(shaping.leave().0, TRUNCATED.as_bytes());
}

#[test]
fn output_a_log_could_not_hold_reaches_the_terminal_as_display_text() {
    let shaping = Shaping::default();
    // A merged frame takes standard error, so the test can read what it got.
    assert!(shaping.enter(true, true));
    shaping.show_err(b"\x1b[0mend\r\n", false);
    assert_eq!(shaping.leave().0, "\u{fffd}[0mend\n".as_bytes());
    assert!(shaping.enter(true, true));
    shaping.show_err(&b"y".repeat(OUTPUT_LIMIT + 1), false);
    let (shown, _) = shaping.leave();
    assert_eq!(shown.len(), OUTPUT_LIMIT + TRUNCATED.len());
    assert!(shown.ends_with(TRUNCATED.as_bytes()));
    // A capture already cut keeps its notice.
    assert!(shaping.enter(true, true));
    shaping.show_err(b"part\n", true);
    assert!(shaping.leave().0.ends_with(TRUNCATED.as_bytes()));
}

#[cfg(unix)]
#[test]
fn a_scratch_log_is_written_only_to_a_plain_file_of_this_user() {
    let directory = tempfile::tempdir().unwrap();
    let log = directory.path().join("check.log");
    // A missing log is created, and a held one is emptied before the run.
    write_log(open_log(&log).unwrap(), b"first\n", false).unwrap();
    assert_eq!(std::fs::read(&log).unwrap(), b"first\n");
    write_log(open_log(&log).unwrap(), b"second\n", true).unwrap();
    let written = std::fs::read_to_string(&log).unwrap();
    assert!(
        written.starts_with("second\n") && written.ends_with(TRUNCATED),
        "{written}"
    );
    // A link planted at the name never carries the write to its target.
    let target = directory.path().join("target.txt");
    std::fs::write(&target, b"kept\n").unwrap();
    let symbolic = directory.path().join("linked.log");
    std::os::unix::fs::symlink(&target, &symbolic).unwrap();
    assert!(open_log(&symbolic).is_none());
    let hard = directory.path().join("hard.log");
    std::fs::hard_link(&target, &hard).unwrap();
    assert!(open_log(&hard).is_none());
    assert_eq!(std::fs::read(&target).unwrap(), b"kept\n");
}

#[cfg(target_os = "linux")]
#[test]
fn a_scratch_log_that_cannot_be_written_reports_the_failure() {
    // `/dev/full` fails every write with ENOSPC, as a full disk does.
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    assert!(write_log(full, b"report\n", false).is_err());
}

#[test]
fn a_running_stream_shows_only_its_settled_lines() {
    assert_eq!(
        settled(b"one\ntwo\npar", b"", 0),
        Some(b"one\ntwo\n".to_vec())
    );
    assert_eq!(
        settled(b"one\ntwo\npar", b"one\n", 0),
        Some(b"two\n".to_vec())
    );
    assert_eq!(settled(b"one\ntwo\npar", b"one\ntwo\n", 0), None);
    assert_eq!(settled(b"no line yet", b"", 0), None);
    // Display text, as the replay writes it.
    assert_eq!(
        settled(b"a\r\n\x1b[0m\n", b"", 0),
        Some("a\n\u{fffd}[0m\n".as_bytes().to_vec())
    );
}

#[test]
fn a_running_stream_holds_back_what_a_value_could_still_cover() {
    // Lines within the longest value's reach of the end wait for more.
    let raw = b"early\nlate\n";
    assert_eq!(settled(raw, b"", 5), Some(b"early\n".to_vec()));
    assert_eq!(settled(raw, b"", raw.len()), None);
}

#[test]
fn a_redacted_shorter_value_never_shortens_the_holdback() {
    // A complete shorter value becomes a longer marker; the longer value it
    // begins, still being written, must not show its first line.
    for (name, value) in [("HOLD_LONG", "zq\nzwzw"), ("HOLD_SHORT", "zwz")] {
        let payload = serde_json::json!({
            "environment": [{"name": name, "value": value, "delivery": "lease"}]
        });
        secrets::Secrets::from_reply(&payload).apply(&mut std::collections::BTreeMap::new());
    }
    let longest = "zq\r\nzwzw".len();
    assert_eq!(settled(b"zq\nzwz", b"", longest), None);
    assert_eq!(settled(b"ok\nzq\nzwz", b"", longest), None);
    let mut raw = b"ok\nzq\nzwz".to_vec();
    raw.extend_from_slice(&b"\n".repeat(longest));
    // Once the longer value can no longer be what follows, its lines show.
    assert_eq!(settled(&raw, b"", longest), Some(b"ok\nzq\n".to_vec()));
}

#[test]
fn a_value_with_mixed_line_endings_is_never_shown_in_part() {
    let value = "mx-01\nmx-02\nmx-03";
    let payload = serde_json::json!({
        "environment": [{"name": "MIXED_LEASE", "value": value, "delivery": "lease"}]
    });
    secrets::Secrets::from_reply(&payload).apply(&mut std::collections::BTreeMap::new());
    // The run writes the value with one CRLF and one LF: no registered raw
    // form matches, only the display form does.
    let longest = value.len() + 2;
    let mut raw = b"mx-01\r\nmx-02\nmx-03".to_vec();
    raw.extend_from_slice(&b"x".repeat(8));
    assert_eq!(settled(&raw, b"", longest), None);
    raw.extend_from_slice(&b"\ny".repeat(longest * 3));
    let shown = String::from_utf8(settled(&raw, b"", longest).unwrap()).unwrap();
    assert!(!shown.contains("mx-01"), "{shown}");
    assert!(shown.starts_with(secrets::REDACTED), "{shown}");
}

#[test]
fn a_running_stream_stops_at_the_output_limit() {
    let raw = b"x\n".repeat(OUTPUT_LIMIT);
    let shown = settled(&raw, b"", 0).unwrap();
    assert_eq!(shown.len(), OUTPUT_LIMIT);
}

fn replayed(written: &[u8], shown: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let streamed = Streamed {
        shown: shown.to_vec(),
        length: 0,
    };
    let sunk = std::cell::RefCell::new(Vec::new());
    let checked = Shaping::default().replay(stream(written), false, &streamed, |bytes| {
        sunk.borrow_mut().extend_from_slice(bytes);
    });
    (checked, sunk.into_inner())
}

#[test]
fn the_replay_writes_only_what_the_stream_has_not() {
    let (checked, sunk) = replayed(b"one\ntwo\n", b"one\n");
    assert_eq!(checked, b"one\ntwo\n");
    assert_eq!(sunk, b"two\n");
}

#[test]
fn a_rewritten_stream_is_replayed_whole() {
    // A run that seeks back over what was streamed shows its final text.
    let (checked, sunk) = replayed(b"two\n", b"one\n");
    assert_eq!(checked, b"two\n");
    assert_eq!(sunk, b"two\n");
}

#[test]
fn a_held_stream_is_left_to_the_replay() {
    let shaping = Shaping::default();
    assert!(shaping.enter(false, true));
    let mut streamed = Streamed::default();
    shaping.follow(&stream(b"one\n"), false, &mut streamed);
    assert!(streamed.shown.is_empty());
    shaping.replay_out(stream(b"one\n"), &streamed);
    assert_eq!(shaping.leave().0, b"one\n");
}
