//! A setting quoted in an inline code span, as in
//! `` `TOKEN: ${{ secrets.TOKEN }}` in a publish workflow `` or
//! `` `Answer: No.` ``, ends where the span closes. Prose after the closing
//! backticks is not part of its value, so the setting is judged on the span
//! alone.

use std::ops::Range;

/// The longest line a code span cut is tried on. Every match on a cut line
/// reads the line again, so a longer one keeps its plain judgment.
pub(crate) const MAX_CUT_LINE: usize = 4096;

/// The escaped line breaks a JSON string or a string literal spells.
const ESCAPED_BREAKS: [&str; 2] = ["\\n", "\\r"];

/// The line of a document written as one JSON string that holds the match at
/// `matched`, as a byte range into `text`, when `line` is too long to cut.
///
/// A tool result that echoes a Markdown file, such as the content an agent
/// just wrote, arrives as one JSON string with `\n` between the file's lines,
/// so a plan longer than [`MAX_CUT_LINE`] was one line and none of its code
/// spans was cut. The escaped breaks around the match bound its line instead.
/// Each side is searched at most [`MAX_CUT_LINE`] bytes from the match, and a
/// line that is still longer keeps its plain judgment, so the cost per match
/// stays the same as on a real short line.
pub(crate) fn escaped_line(
    text: &str,
    line: Range<usize>,
    matched: Range<usize>,
) -> Option<Range<usize>> {
    let back = floor_boundary(
        text,
        matched.start.saturating_sub(MAX_CUT_LINE).max(line.start),
    );
    let before = &text[back..matched.start];
    let start = match ESCAPED_BREAKS
        .iter()
        .filter_map(|escape| before.rfind(escape).map(|at| at + escape.len()))
        .max()
    {
        Some(at) => back + at,
        None if back == line.start => line.start,
        None => return None,
    };
    let ahead = ceil_boundary(text, (matched.end + MAX_CUT_LINE).min(line.end));
    let after = &text[matched.end..ahead];
    let end = match ESCAPED_BREAKS
        .iter()
        .filter_map(|escape| after.find(escape))
        .min()
    {
        Some(at) => matched.end + at,
        None if ahead == line.end => line.end,
        None => return None,
    };
    (end - start <= MAX_CUT_LINE).then_some(start..end)
}

/// Whether the value whose code span closes at `close`, a byte offset into
/// `text`, goes on past the line it was cut on.
///
/// The cut line ends at a line break, escaped or real, so an operator that
/// opens the next line, as in `` `KEY=mock-` `` followed by `+ 'value'`, is
/// outside it. At most [`MAX_CUT_LINE`] bytes after the span are read.
pub(crate) fn continues_past(text: &str, close: usize) -> bool {
    let end = floor_boundary(text, (close + MAX_CUT_LINE).min(text.len()));
    let after = text[close..end].trim_start_matches('`');
    // Blanks before an escaped break end the cut line as they would a real
    // one, so the break is read from where it starts.
    let spaced = after.trim_start_matches([' ', '\t']);
    let at_break = spaced.is_empty()
        || spaced.starts_with(['\n', '\r'])
        || ESCAPED_BREAKS
            .iter()
            .any(|escape| spaced.starts_with(escape));
    // Text later on the cut line (a table pipe, a quoted word in prose) is
    // not part of the value; only an operator that opens the next line is.
    at_break && crate::continuation::continues_as_expression(spaced)
}

fn floor_boundary(text: &str, mut at: usize) -> usize {
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

fn ceil_boundary(text: &str, mut at: usize) -> usize {
    while !text.is_char_boundary(at) {
        at += 1;
    }
    at
}

/// Where the inline code span holding the match at `start` closes, as a byte
/// offset into `line`.
///
/// `value_from` is where the value starts, just after the separator. The cut
/// applies only when the span opened before the match, the span closes after
/// a non-empty value, and the closing backticks end a word: a value glued to
/// the closing backticks (`` `KEY=`abc `` or `` `KEY=x`abc ``) is still read
/// whole.
pub(crate) fn span_close(line: &str, start: usize, value_from: usize) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut open: Option<usize> = None;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'`' {
            index += 1;
            continue;
        }
        let run_start = index;
        while index < bytes.len() && bytes[index] == b'`' {
            index += 1;
        }
        let run = index - run_start;
        if run_start < start {
            open = match open {
                Some(length) if length == run => None,
                Some(length) => Some(length),
                None => Some(run),
            };
            continue;
        }
        if run != open? {
            continue;
        }
        if run_start <= value_from || line[value_from..run_start].trim().is_empty() {
            return None;
        }
        // An operator after the span, as in `` `KEY=mock-` + "value" ``, joins
        // more onto the value, so the line is read whole.
        if continues_on_line(&line[index..]) {
            return None;
        }
        return match line[index..].chars().next() {
            None => Some(run_start),
            Some(next) if next.is_whitespace() || ".,;:)]!?".contains(next) => Some(run_start),
            Some(_) => None,
        };
    }
    None
}

/// Whether the text after a closed span on the same line carries the value
/// on. A spaced table pipe, quote or `$` starts the next cell or a word of
/// prose, never more of the value; an operator such as `+` or `.` still does.
fn continues_on_line(rest: &str) -> bool {
    let spaced = rest.trim_start_matches([' ', '\t']);
    if spaced.len() < rest.len() && spaced.starts_with(['|', '"', '\'', '$']) {
        return false;
    }
    crate::continuation::continues_as_expression(rest)
}
