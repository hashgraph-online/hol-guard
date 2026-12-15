//! The write-time secret-literal rule over outbound document text (GSB-T097).

/// Whether outbound document text holds a credential that looks real, by
/// the same rule a file write is screened with. The git outbox applies it to
/// each text blob a push adds (GSB-T097). A long document is read in windows
/// of whole lines, each no longer than the write screen reads at once, so a
/// literal past the first window is still seen. A line longer than a window
/// is cut, and the next window repeats the last `OVERLAP` characters before
/// the cut, so a literal that straddles it is read whole.
pub fn document_holds_literal_secret(text: &str) -> bool {
    let mut start = 0;
    while start < text.len() {
        let rest = &text[start..];
        let mut end = match rest.char_indices().nth(super::literal_secrets::SCAN_LIMIT) {
            Some((end, _)) => end,
            None => rest.len(),
        };
        let mut next = end;
        if end < rest.len() {
            match rest[..end].rfind('\n') {
                Some(line_end) => {
                    end = line_end + 1;
                    next = end;
                }
                None => {
                    next = rest[..end]
                        .char_indices()
                        .rev()
                        .nth(OVERLAP - 1)
                        .map_or(end, |(at, _)| at);
                }
            }
        }
        if super::literal_secrets::holds_literal_secret(&rest[..end]) {
            return true;
        }
        start += next;
    }
    false
}

/// How much of a cut line the next window reads again: far longer than any
/// single credential literal, and far shorter than a window, so every
/// window still moves the scan forward.
const OVERLAP: usize = 4096;

#[cfg(test)]
#[path = "literal_secret_document_tests.rs"]
mod tests;
