use super::*;
use crate::pretool::literal_secrets::SCAN_LIMIT;

/// A synthetic literal the write screen holds, built at run time so the
/// source never carries it whole.
fn literal() -> String {
    format!("secret_code = \"{}\"", ["Fdyg", "nrahkfd"].concat())
}

#[test]
fn a_literal_across_the_cut_of_a_long_line_is_seen() {
    let literal = literal();
    // One line with no newline, padded so the literal starts just before
    // the first window ends and finishes after it.
    for before in [1, 10, literal.len() - 1] {
        let filler = "w".repeat(SCAN_LIMIT - before - 1);
        let text = format!("{filler} {literal} tail");
        assert!(document_holds_literal_secret(&text), "{before}");
    }
    let plain = "w".repeat(SCAN_LIMIT * 2 + 7);
    assert!(!document_holds_literal_secret(&plain));
}

#[test]
fn a_cut_line_of_wide_characters_still_moves_forward() {
    let text = "é".repeat(SCAN_LIMIT * 2 + 3);
    assert!(!document_holds_literal_secret(&text));
    let literal = literal();
    let text = format!("{} {literal}", "é".repeat(SCAN_LIMIT - 3));
    assert!(document_holds_literal_secret(&text));
}
