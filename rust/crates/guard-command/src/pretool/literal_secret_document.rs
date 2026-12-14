//! The write-time secret-literal rule over outbound document text (GSB-T097).

/// Whether outbound document text holds a credential that looks real, by
/// the same rule a file write is screened with. The git outbox applies it to
/// each text blob a push adds (GSB-T097). A long document is read in windows
/// of whole lines, each no longer than the write screen reads at once, so a
/// literal past the first window is still seen.
pub fn document_holds_literal_secret(text: &str) -> bool {
    let mut start = 0;
    while start < text.len() {
        let rest = &text[start..];
        let mut end = match rest.char_indices().nth(super::literal_secrets::SCAN_LIMIT) {
            Some((end, _)) => end,
            None => rest.len(),
        };
        if end < rest.len() {
            if let Some(line_end) = rest[..end].rfind('\n') {
                end = line_end + 1;
            }
        }
        if super::literal_secrets::holds_literal_secret(&rest[..end]) {
            return true;
        }
        start += end;
    }
    false
}
