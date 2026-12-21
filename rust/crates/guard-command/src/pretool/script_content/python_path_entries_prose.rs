//! The words a Python program's code says, apart from the prose it carries.
//!
//! A docstring that says "score the eval set", a value such as
//! `label = "eval"` and a comment that mentions `compile` name nothing the
//! program calls. Running such text takes a name that stays in the code
//! (`eval`, `exec`, `getattr`), so the import path screen reads names from
//! the code with that prose blanked out.

/// `code` with the text inside each plain string literal and after each
/// comment's `#` replaced by spaces. Quotes, prefixes, the `#` and every line
/// break stay where they were, so byte offsets, lines, statements and
/// comment starts line up with `code`. A formatted string keeps its text,
/// since its replacement fields are code.
///
/// `None` when this reading may differ from Python's: text that is not
/// ASCII, a literal the scan may close or open where Python does not, a
/// quote that opens a literal inside a comment, or a formatted string that
/// holds a `#` or `;`, which a statement split would misread.
pub(super) fn code_words(code: &str) -> Option<String> {
    if !code.is_ascii() {
        return None;
    }
    let spans = super::super::host_reach::literal_spans(code);
    if spans
        .iter()
        .any(|&(start, end)| super::super::docstrings::out_of_step(&code[start..end]))
        || opens_in_comment(code, &spans)
    {
        return None;
    }
    let mut bytes = code.as_bytes().to_vec();
    for &(start, end) in &spans {
        let literal = &code[start..end];
        let body_start = literal.find(['"', '\''])?;
        if literal[..body_start].contains(['f', 'F']) {
            if literal.contains(['#', ';']) {
                return None;
            }
            continue;
        }
        let quotes = if literal[body_start..].starts_with("\"\"\"")
            || literal[body_start..].starts_with("'''")
        {
            3
        } else {
            1
        };
        let (open, close) = (start + body_start + quotes, end.checked_sub(quotes)?);
        if open > close {
            return None;
        }
        blank(&mut bytes[open..close]);
    }
    let mut at = 0;
    while let Some(found) = code[at..].find('#') {
        let hash = at + found;
        let line_end = code[hash..].find('\n').map_or(code.len(), |end| hash + end);
        if spans_hold(&spans, hash) {
            at = hash + 1;
        } else {
            blank(&mut bytes[hash + 1..line_end]);
            at = line_end;
        }
    }
    String::from_utf8(bytes).ok()
}

fn blank(bytes: &mut [u8]) {
    for byte in bytes.iter_mut().filter(|byte| **byte != b'\n') {
        *byte = b' ';
    }
}

fn spans_hold(spans: &[(usize, usize)], at: usize) -> bool {
    spans.iter().any(|&(open, close)| open < at && at < close)
}

/// Whether a literal the scan found starts after a `#` on its line that no
/// earlier literal holds. Python reads that quote as comment text, so a
/// `"""` there would open a string the scan carries across real code.
fn opens_in_comment(code: &str, spans: &[(usize, usize)]) -> bool {
    spans.iter().enumerate().any(|(index, &(start, _))| {
        let line_start = code[..start].rfind('\n').map_or(0, |at| at + 1);
        code[line_start..start]
            .match_indices('#')
            .any(|(at, _)| !spans_hold(&spans[..index], line_start + at))
    })
}

#[cfg(test)]
#[path = "python_path_entries_prose_tests.rs"]
mod tests;
