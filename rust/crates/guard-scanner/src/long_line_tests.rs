//! A single long line full of matches the sample checks set aside, such as
//! minified Markdown or a JSON document on one line, must scan in time
//! linear in its length. Each check once reread the line around every match.

use std::time::{Duration, Instant};

use guard_rules::MAX_SCAN_BYTES;

use crate::scan_text;

const LINE_BYTES: usize = 256 * 1024;

fn repeated(unit: &str) -> String {
    unit.repeat(LINE_BYTES / unit.len() + 1)
}

fn timed_scan(line: &str) -> (crate::ScanResult, Duration) {
    let started = Instant::now();
    let result = scan_text(line, false, true, MAX_SCAN_BYTES, None);
    (result, started.elapsed())
}

fn scan_within_budget(line: &str) -> crate::ScanResult {
    let (result, elapsed) = timed_scan(line);
    if elapsed >= Duration::from_secs(5) {
        // A slow machine takes long over a linear scan too. A quarter of the
        // line then takes a quarter of the time, where rereading the line
        // around every match would take a sixteenth.
        let (_, quarter) = timed_scan(&line[..line.len() / 4]);
        assert!(
            elapsed < quarter * 8,
            "{} byte line took {elapsed:?}, a quarter of it {quarter:?}",
            line.len()
        );
    }
    result
}

#[test]
fn long_line_of_suppressed_matches_scans_in_linear_time() {
    // Markdown code spans that name a parameter reference.
    let result = scan_within_budget(&repeated("`TOKEN=${X}` "));
    assert!(result.matches.is_empty(), "{:?}", result.reason_code);
}

#[test]
fn long_lines_of_other_set_aside_shapes_scan_in_linear_time() {
    for unit in [
        // A code span closed right after the separator.
        "`API_TOKEN=` then ",
        // Field copies, with a trailing comment or a following field.
        "password = cfg.password # from the config ",
        "token: session.token, ",
        // An ellipsis stand-in.
        "password = \"...\" ",
    ] {
        // A shape that is not set aside ends the scan at its first match,
        // which would leave the rest of the line untested.
        let result = scan_within_budget(&repeated(unit));
        assert!(
            result.matches.is_empty(),
            "{unit:?} {:?}",
            result.reason_code
        );
    }
}

#[test]
fn a_match_that_runs_onto_the_next_line_reads_that_line_again() {
    // The second match's code span closes on the next line, after the value,
    // so facts kept for the first line must not answer for it.
    let text = "Set `TOKEN=` then `PASSWORD:\n` to `Zq8wV3nB7kL2pT6r` first.\n";
    let result = scan_text(text, false, true, MAX_SCAN_BYTES, None);
    assert!(!result.matches.is_empty());
}
