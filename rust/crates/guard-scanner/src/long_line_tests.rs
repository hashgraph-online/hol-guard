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

fn scan_within_budget(line: &str) -> crate::ScanResult {
    let started = Instant::now();
    let result = scan_text(line, false, true, MAX_SCAN_BYTES, None);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "{} byte line took {elapsed:?}",
        line.len()
    );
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
        // A format placeholder and an ellipsis stand-in.
        "f\"token={value}\" ",
        "password = \"...\" ",
    ] {
        scan_within_budget(&repeated(unit));
    }
}
