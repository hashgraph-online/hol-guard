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
//!
//! Multi-line text without a heredoc is read with each line break that ends
//! a command taken as `;` (see [`line_breaks_as_separators`]).

use crate::shell_structure::{extract_heredocs, heredoc_operators};

/// The first line and the rest (body and closing line, starting at the line
/// break) when the command is one simple line that opens exactly one heredoc,
/// the body is closed by its delimiter and nothing follows the closing line.
/// `None` for any other multi-line text, which [`line_breaks_as_separators`]
/// reads instead.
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

/// `chars` with each line break that ends a command read as the `;` it
/// means, so the commands on later lines are read the way the same commands
/// joined by `;` are; `None` for text whose line breaks this cannot place.
///
/// `echo start` on one line and `NODE_OPTIONS=--max-old-space-size=4096 npx
/// tsc` on the next run exactly as `echo start; NODE_OPTIONS=… npx tsc`. The
/// `;` spelling had its settings judged and reached review, while the line
/// break kept every setting in place, so the same command blocked outright
/// with no approval left to give. Only the reading changes: the projected
/// text keeps the original line breaks. A line break inside quotes stays
/// part of its word. A backslash before a line break joins the two lines into
/// one word, and a comment can hide a quote from the shell, so text with
/// either keeps its settings.
///
/// A heredoc body and its closing line are a program's input, not shell, so
/// they read as blank space: the line after the closing line starts a command
/// of its own, as it does in the shell. Text whose heredocs cannot all be
/// placed, one left open or a body holding `<<`, keeps its settings.
pub(super) fn line_breaks_as_separators(chars: &[char]) -> Option<Vec<char>> {
    if !chars.contains(&'\n') {
        return Some(chars.to_vec());
    }
    let chars = &without_heredoc_bodies(chars)?;
    let mut scan = chars.to_vec();
    let mut quote: Option<char> = None;
    let mut word_start = true;
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        if let Some(open) = quote {
            if open == '"' && character == '\\' {
                index += 2;
                continue;
            }
            if character == open {
                quote = None;
            }
            index += 1;
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            '\\' if chars.get(index + 1) == Some(&'\n') => return None,
            '\\' => index += 1,
            '#' if word_start => return None,
            '\n' => scan[index] = ';',
            _ => {}
        }
        word_start = character.is_whitespace() || ";&|()".contains(character);
        index += 1;
    }
    quote.is_none().then_some(scan)
}

/// `chars` with each heredoc body and closing line read as blank space;
/// `None` when a heredoc is left open, a body holds `<<`, or a `<<` opens
/// nothing this can place.
fn without_heredoc_bodies(chars: &[char]) -> Option<Vec<char>> {
    let text: String = chars.iter().collect();
    if !text.contains("<<") {
        return Some(chars.to_vec());
    }
    let heredocs = extract_heredocs(&text);
    let mut masked = chars.to_vec();
    for heredoc in &heredocs {
        let body = chars.get(heredoc.body_start..heredoc.body_end)?;
        let closed = heredoc.body_end < chars.len();
        if !closed || body.windows(2).any(|pair| pair == ['<', '<']) {
            return None;
        }
        for character in masked.get_mut(heredoc.body_start..heredoc.end)? {
            *character = ' ';
        }
    }
    let shell: String = masked.iter().collect();
    (!heredocs.is_empty() && heredoc_operators(&shell) == heredocs.len()).then_some(masked)
}

#[cfg(test)]
#[path = "env_prefix_heredoc_tests.rs"]
mod tests;
