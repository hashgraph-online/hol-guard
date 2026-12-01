//! A command whose only line break opens a heredoc body:
//!
//! ```text
//! TZ=UTC python3 - <<'PY'
//! import json
//! PY
//! ```
//!
//! The body is the program's standard input, not shell syntax, so the
//! settings in front of the program are read on the first line alone, the
//! same way the one-line `TZ=UTC python3 -c ...` is read. Without this the
//! line break kept every setting in place, so a setting the one-line spelling
//! drops as inert stopped the script outright. A setting the one-line form
//! keeps for review, such as `PYTHONPATH`, is still kept for review.

use crate::shell_structure::{extract_heredocs, heredoc_operators};

/// The first line and the rest (body and closing line, starting at the line
/// break) when the command is one simple line that opens exactly one heredoc,
/// the body is closed by its delimiter and nothing follows the closing line.
/// `None` for any other multi-line text, which stays unprojected.
pub(super) fn split(command: &str) -> Option<(&str, &str)> {
    let newline = command.find('\n')?;
    let (head, rest) = command.split_at(newline);
    // A second heredoc on the first line is not read here.
    if heredoc_operators(head) != 1 {
        return None;
    }
    let heredocs = extract_heredocs(command);
    let [heredoc] = heredocs.as_slice() else {
        return None;
    };
    let chars: Vec<char> = command.chars().collect();
    // The body is the program's input, not shell, so its quotes (`# don't`,
    // a triple-quoted string over several lines) are not read as shell
    // quotes. Any `<<` text in it (`x << 2`) still keeps it unsplit.
    let body: String = chars
        [heredoc.body_start.min(chars.len())..heredoc.body_end.min(chars.len())]
        .iter()
        .collect();
    if body.contains("<<") {
        return None;
    }
    let head_chars = head.chars().count();
    let closed = heredoc.body_end < chars.len();
    let declared_on_first_line =
        heredoc.declaration_end <= head_chars && heredoc.body_start == head_chars + 1;
    let nothing_after = chars[heredoc.end..].iter().all(|c| c.is_whitespace());
    (closed && declared_on_first_line && nothing_after).then_some((head, rest))
}

#[cfg(test)]
#[path = "env_prefix_heredoc_tests.rs"]
mod tests;
