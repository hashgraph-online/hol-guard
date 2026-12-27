//! A Python heredoc whose only non-ASCII text cannot fold to ASCII names is
//! read as spelled; one that can is still held.

use super::data_heredocs;

#[test]
fn a_printed_check_mark_or_accent_leaves_the_program_readable() {
    for body in [
        "print('\u{2713} PASSED')",
        "print('caf\u{e9}')",
        "# step one \u{2014} validate\nprint(1)",
        "print('=' * 70, '\u{2705}')",
    ] {
        let command = format!("python3 << 'VALIDATE'\n{body}\nVALIDATE");
        assert_eq!(
            data_heredocs(&command),
            Some(("true".to_owned(), true)),
            "{command}"
        );
    }
}

#[test]
fn a_character_that_folds_to_an_ascii_name_keeps_the_hold() {
    for body in [
        "\u{ff45}\u{ff58}\u{ff45}\u{ff43}('print(1)')",
        "print('\u{fb01}le')",
        "\u{17f}ubprocess = 1",
        "x = '\u{212a}'",
        "print('\u{ff4b}ubectl')",
    ] {
        let command = format!("python3 << 'VALIDATE'\n{body}\nVALIDATE");
        assert_eq!(data_heredocs(&command), None, "{command}");
    }
}

#[test]
fn a_coding_declaration_still_keeps_the_hold() {
    let command = "python3 << 'VALIDATE'\n# -*- coding: utf-8 -*-\nprint('\u{2713}')\nVALIDATE";
    assert_eq!(data_heredocs(command), None);
}

#[test]
fn a_byte_order_mark_keeps_the_hold() {
    for body in [
        "\u{feff}# coding: utf-8\nprint('\u{2713}')",
        "\u{feff}import os\nprint('caf\u{e9}')",
        "print('\u{feff}')",
    ] {
        let command = format!("python3 << 'VALIDATE'\n{body}\nVALIDATE");
        assert_eq!(data_heredocs(&command), None, "{body}");
    }
}
