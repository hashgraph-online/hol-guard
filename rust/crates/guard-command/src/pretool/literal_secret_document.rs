//! The write-time secret-literal rule over outbound document text (GSB-T097).

use std::borrow::Cow;

/// Whether outbound document text holds a credential that looks real, by
/// the same rule a file write is screened with. The git outbox applies it to
/// each text blob a push adds (GSB-T097). A long document is read in windows
/// no longer than the write screen reads at once, so a literal past the
/// first window is still seen. Each window after the first reads the last
/// `OVERLAP` characters of the one before it again, line breaks included,
/// so a name and value on either side of a cut are read together. A long
/// run of whitespace is shortened first (see [`squeeze`]): the screen reads
/// any amount of whitespace between a name and its value, and the overlap
/// must still hold both.
pub fn document_holds_literal_secret(text: &str) -> bool {
    let text = squeeze(text);
    let mut start = 0;
    while start < text.len() {
        let rest = &text[start..];
        let Some((end, _)) = rest.char_indices().nth(super::literal_secrets::SCAN_LIMIT) else {
            return super::literal_secrets::holds_literal_secret(rest);
        };
        if super::literal_secrets::holds_literal_secret(&rest[..end]) {
            return true;
        }
        start += rest[..end]
            .char_indices()
            .rev()
            .nth(OVERLAP - 1)
            .map_or(end, |(at, _)| at);
    }
    false
}

/// `text` with each whitespace run longer than `2 * KEPT` characters cut to
/// its first and last `KEPT` characters, and one line break when the part
/// cut out held one. Whatever the screen reads at either edge of the run,
/// and whether the run crosses a line, is kept.
fn squeeze(text: &str) -> Cow<'_, str> {
    let mut out = String::new();
    let mut copied = 0;
    let mut run: Option<usize> = None;
    let ends = text
        .char_indices()
        .map(|(at, character)| (at, character.is_whitespace()))
        .chain(std::iter::once((text.len(), false)));
    for (at, blank) in ends {
        match (blank, run) {
            (true, None) => run = Some(at),
            (false, Some(from)) => {
                run = None;
                let whitespace = &text[from..at];
                let mut boundaries = whitespace.char_indices().map(|(at, _)| from + at);
                let Some(head_end) = boundaries.nth(KEPT) else {
                    continue;
                };
                let Some(tail_start) = whitespace
                    .char_indices()
                    .rev()
                    .nth(KEPT - 1)
                    .map(|(at, _)| from + at)
                    .filter(|tail| *tail > head_end)
                else {
                    continue;
                };
                out.push_str(&text[copied..head_end]);
                if text[head_end..tail_start].contains('\n') {
                    out.push('\n');
                }
                copied = tail_start;
            }
            _ => {}
        }
    }
    if copied == 0 {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[copied..]);
    Cow::Owned(out)
}

/// How much of the window before the next one reads again: far longer than
/// any single credential literal with its name, and far shorter than a
/// window, so every window still moves the scan forward.
const OVERLAP: usize = 4096;
/// How much of each end of a long whitespace run is kept.
const KEPT: usize = 32;

#[cfg(test)]
#[path = "literal_secret_document_tests.rs"]
mod tests;
