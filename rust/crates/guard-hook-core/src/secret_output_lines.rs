//! Which lines of a withheld tool output hold the credential.
//!
//! Guard withholds the whole output of a tool call when its scan finds a
//! credential in it. The reason shown in place of the output used to say only
//! that, so an agent reading a test file full of sample URLs ran the same read
//! again in other shapes and hit the same wall each time. The reason now
//! names the output lines the matches sit on, which tells the agent what to
//! leave out on its next run. Those lines stay withheld: only their numbers
//! are shown.

use guard_scanner::scan_match_spans;
use std::ops::Range;
use std::time::Instant;

/// The reason when the matches cannot be placed on lines.
pub(crate) const WITHHELD: &str =
    "HOL Guard blocked this output because it contains sensitive content.";

/// More separate places than this and a list stops being a useful hint.
const MAX_RANGES: usize = 6;

/// The reason for withholding `text`, naming the lines its matches cover
/// when the same scan places them. `scanned` is the text the verdict's scan
/// read and `local_content` the value it used. Lines are named only when
/// `scanned` is `text` itself: when the output came in parts, the verdict
/// read them with a newline between each, so a match there may have no
/// place in `text`, and naming only the others would send the agent into
/// the same block again. `deadline` is the verdict's own, so the hint never
/// adds to the hook's time budget.
pub(crate) fn withheld_reason(
    text: &str,
    scanned: &str,
    local_content: bool,
    deadline: Option<Instant>,
) -> String {
    if text != scanned {
        return WITHHELD.to_owned();
    }
    scan_match_spans(text, local_content, true, deadline)
        .and_then(|spans| named_lines(text, &spans))
        .map_or_else(
            || WITHHELD.to_owned(),
            |(lines, many)| {
                let (noun, verb) = if many {
                    ("Lines", "look")
                } else {
                    ("Line", "looks")
                };
                format!(
                    "HOL Guard blocked this output because it contains sensitive content. \
                     {noun} {lines} of the output {verb} like a credential. Run the command \
                     again with those lines left out to read the rest."
                )
            },
        )
}

/// The 1-based output lines `spans` cover, merged into ranges (`106-107,
/// 109`), and whether that names more than one line. `None` when there is
/// nothing to name or too many places to list.
fn named_lines(text: &str, spans: &[Range<usize>]) -> Option<(String, bool)> {
    // Newline offsets are found once, so placing each match is a binary
    // search rather than a count from the start of the output.
    let breaks: Vec<usize> = text
        .bytes()
        .enumerate()
        .filter_map(|(index, byte)| (byte == b'\n').then_some(index))
        .collect();
    let line_of = |offset: usize| breaks.partition_point(|&at| at < offset) + 1;
    let mut lines: Vec<(usize, usize)> = spans
        .iter()
        .map(|span| {
            let last = span.end.saturating_sub(1).max(span.start);
            (line_of(span.start), line_of(last))
        })
        .collect();
    lines.sort_unstable();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (first, last) in lines {
        match ranges.last_mut() {
            Some(previous) if first <= previous.1 + 1 => previous.1 = previous.1.max(last),
            _ => ranges.push((first, last)),
        }
    }
    if ranges.is_empty() || ranges.len() > MAX_RANGES {
        return None;
    }
    let many = ranges.len() > 1 || ranges[0].0 != ranges[0].1;
    let named = ranges
        .iter()
        .map(|&(first, last)| {
            if first == last {
                first.to_string()
            } else {
                format!("{first}-{last}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    Some((named, many))
}

#[cfg(test)]
mod tests {
    use super::{named_lines, withheld_reason, WITHHELD};

    #[test]
    fn adjacent_and_repeated_lines_merge_into_ranges() {
        let text = "a\nb\nc\nd\ne\nf\n";
        // Each line is one letter and its newline.
        let at = |line: usize| (line - 1) * 2..(line - 1) * 2 + 1;
        assert_eq!(
            named_lines(text, &[at(5), at(1), at(2), at(2), at(4)]),
            Some(("1-2, 4-5".to_owned(), true))
        );
        assert_eq!(named_lines(text, &[at(3)]), Some(("3".to_owned(), false)));
        assert_eq!(named_lines(text, &[]), None);
        let scattered: Vec<_> = (0..7).map(|n| n * 4..n * 4 + 1).collect();
        assert_eq!(named_lines("a\n".repeat(14).as_str(), &scattered), None);
    }

    #[test]
    fn the_reason_names_the_lines_of_a_url_password() {
        // Synthetic URL password, split so this file holds no match itself.
        let secret = [
            "https://deploy:",
            "Zq8vN2mL",
            "x4Rt7wPk@build.internal/repo",
        ]
        .concat();
        let text = format!("one\ntwo\nremote {secret}\nfour\n");
        let reason = withheld_reason(&text, &text, false, None);
        assert!(
            reason.contains("Line 3 of the output looks like a credential"),
            "{reason}"
        );
        assert!(!reason.contains("Zq8v"), "{reason}");
        assert_eq!(
            withheld_reason("nothing here\n", "nothing here\n", false, None),
            WITHHELD
        );
        // Output that came in parts was scanned with separators the text
        // lacks, so its lines are not named.
        let parts = format!("one\ntwo\n\nremote {secret}\nfour\n");
        assert_eq!(withheld_reason(&text, &parts, false, None), WITHHELD);
    }
}
