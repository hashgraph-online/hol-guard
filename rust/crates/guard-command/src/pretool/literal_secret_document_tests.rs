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

#[test]
fn a_name_and_value_split_by_a_cut_line_break_are_read_together() {
    let value = ["Fdyg", "nrahkfd"].concat();
    // A JSON document whose line break falls just before the first window
    // ends, with the name before it and the value after it.
    for before in [2, 40, 300] {
        let pad = "w".repeat(SCAN_LIMIT - before - 20);
        let text = format!(
            "{{\"pad\":\"{pad}\",\"secret_code\":\n\"{value}\",\"tail\":\"{}\"}}",
            "w".repeat(200)
        );
        assert!(document_holds_literal_secret(&text), "{before}");
    }
}

#[test]
fn whitespace_between_a_name_and_its_value_cannot_outrun_the_overlap() {
    let value = ["Fdyg", "nrahkfd"].concat();
    for blank in [" ", "\n", "\t \n"] {
        let filler = "w".repeat(SCAN_LIMIT - 4200);
        let gap = blank.repeat(9000);
        let text = format!("{filler} secret_code ={gap}\"{value}\" tail");
        assert!(document_holds_literal_secret(&text), "{blank:?}");
    }
}

#[test]
fn a_long_whitespace_run_keeps_both_of_its_ends() {
    let text = format!("a{}\n{}b", " ".repeat(100), "\t".repeat(100));
    let squeezed = squeeze(&text);
    assert_eq!(squeezed.len(), 3 + 2 * KEPT);
    assert_eq!(squeezed.matches('\n').count(), 1);
    assert_eq!(squeeze(&" ".repeat(3 * KEPT)), " ".repeat(2 * KEPT));
    assert!(squeezed.starts_with(&format!("a{}", " ".repeat(KEPT))));
    assert!(squeezed.ends_with(&format!("{}b", "\t".repeat(KEPT))));
    assert!(matches!(squeeze("short  run"), Cow::Borrowed(_)));
    assert!(matches!(squeeze(&" ".repeat(2 * KEPT)), Cow::Borrowed(_)));
    assert_eq!(squeeze(&"é ".repeat(10)), "é ".repeat(10));
}
