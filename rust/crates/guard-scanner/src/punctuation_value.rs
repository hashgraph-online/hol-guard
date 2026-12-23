//! A credential name followed by a few marks that spell no value.
//!
//! Prose and comments name a setting in a Markdown code span and close the span
//! right after its separator: "`API_TOKEN=` followed by `NODE_ENV=…`". The
//! assignment rule reads the closing backtick as the value. A stand-in such as
//! `password = "..."` or `token: "…"` leaves an ellipsis in its place. Either
//! line made a whole file, or a `grep` over the scanner's own docs, read as a
//! leaked credential.
//!
//! Only these two spellings count. A value of dots or an ellipsis, at most three
//! characters, holds nothing a person could use. A lone backtick counts only
//! when it closes a code span opened earlier on the same line by a backtick
//! that starts a word, so a template literal that opens with a space after the
//! separator, or one after a quoted backtick, stays flagged. An ellipsis
//! followed by another string literal, a `+` or a line continuation is part of
//! a longer value and stays flagged. Every other mark stays flagged too, since the rule reads the second character of `==`, `=>` or `={`
//! as the value and the real value follows it.

use crate::line_view::LineView;

/// The most characters an ellipsis value may have.
const MAX_DOTS: usize = 3;

/// The shortest run after a closed span that may be a value given later.
const MIN_SECRET_RUN: usize = 12;

/// Whether `value` is an ellipsis, or a backtick that closes the code span
/// the name was written in. `line` holds the facts of the match's line: the
/// text in front of the match and the text after it.
pub(crate) fn is_bare_marks(value: &str, line: &LineView<'_>) -> bool {
    let rest = line.rest_of_line();
    let count = value.chars().count();
    let ellipsis = (1..=MAX_DOTS).contains(&count)
        && value.chars().all(|mark| matches!(mark, '.' | '…'))
        && !continues_value(rest);
    let closes_span = value == "`" && opens_code_span(line) && !holds_secret_shape(line, rest);
    ellipsis || closes_span
}

/// Whether the text after a quoted value joins another piece to it: an
/// adjacent string literal, a `+`, or a line continuation.
fn continues_value(rest: &str) -> bool {
    let rest = rest.trim_start();
    rest.starts_with(['"', '\'', '+', '\\'])
}

/// Whether the rest of the line holds a run that could be the value the
/// prose goes on to give, as in "set `NAME=` to `<value>`": twelve or more
/// letters, digits or token marks with at least one letter and one digit.
fn holds_secret_shape(line: &LineView<'_>, rest: &str) -> bool {
    line.holds_run(rest, is_run_mark, secret_shaped)
}

fn is_run_mark(mark: char) -> bool {
    mark.is_ascii_alphanumeric() || matches!(mark, '_' | '-' | '+' | '/')
}

fn secret_shaped(run: &str) -> bool {
    run.len() >= MIN_SECRET_RUN
        && run.bytes().any(|byte| byte.is_ascii_digit())
        && run.bytes().any(|byte| byte.is_ascii_alphabetic())
}

/// Whether the line in front of the match ends inside a code span: it holds
/// an odd number of backticks and the last one starts a word, as a span
/// opener in prose does. A backtick written inside a string, such as `'`'`,
/// follows a quote and opens nothing.
fn opens_code_span(line: &LineView<'_>) -> bool {
    let (backticks, last) = line.backticks_before();
    if backticks % 2 == 0 {
        return false;
    }
    let Some(before) = last else {
        return false;
    };
    before.is_none_or(|before| before.is_whitespace() || matches!(before, '(' | '[' | '*' | '_'))
}

#[cfg(test)]
mod tests {
    use crate::line_view::OwnedLine;

    fn is_bare_marks(value: &str, preceding: &str, rest: &str) -> bool {
        super::is_bare_marks(value, &OwnedLine::new(preceding, "", rest).view())
    }
    use crate::scan_text;
    use guard_rules::MAX_SCAN_BYTES;

    fn credential_assignment(text: &str) -> bool {
        [(false, false), (true, true)]
            .iter()
            .any(|(local, source)| {
                scan_text(text, *local, *source, MAX_SCAN_BYTES, None)
                    .matches
                    .iter()
                    .any(|matched| matched.classifier == "credential-assignment")
            })
    }

    #[test]
    fn bare_marks_hold_no_value() {
        assert!(is_bare_marks("...", "password = ", ""));
        assert!(is_bare_marks("…", "token: ", ""));
        assert!(is_bare_marks("`", "Set `", ""));
        assert!(is_bare_marks("`", "first line\n`if not ", ""));
        assert!(!is_bare_marks("`", "const ", ""));
        assert!(!is_bare_marks("`", "a `b` ", ""));
        assert!(!is_bare_marks("`", "`open\n", ""));
        assert!(!is_bare_marks(
            "`",
            "const marker = '`'; const token = ",
            ""
        ));
        assert!(!is_bare_marks("...", "token = ", " \"tail\""));
        assert!(!is_bare_marks("...", "token = ", " 'tail'"));
        assert!(!is_bare_marks("...", "token = ", " + tail"));
        assert!(!is_bare_marks("...", "token = ", " \\"));
        assert!(is_bare_marks("...", "token = ", "  # filled in later"));
        assert!(!is_bare_marks(
            "`",
            "Set `",
            " to `Zq8wV3nB7kL2pT6r` first."
        ));
        assert!(is_bare_marks(
            "`",
            "Set `",
            " before `NODE_ENV=development` runs."
        ));
        assert!(!is_bare_marks("", "", ""));
        assert!(!is_bare_marks("....", "", ""));
        assert!(!is_bare_marks("=", "", ""));
        assert!(!is_bare_marks(">", "", ""));
        assert!(!is_bare_marks("-", "", ""));
        assert!(!is_bare_marks("..1", "", ""));
    }

    #[test]
    fn a_closed_code_span_or_an_ellipsis_is_not_a_credential() {
        for line in [
            "// in an environment template, `API_TOKEN=` followed by `NODE_ENV=development` leaves the token empty",
            "/// swallowed word instead: `if not password:` followed by",
            "/// `password = \"...\"` reads as a self-named value",
            "Set `SERVICE_SECRET=` in the shell before you start the worker.",
            "docs/setup.md:14:Leave `token: \"…\"` blank until the first login.",
        ] {
            assert!(!credential_assignment(line), "{line}");
        }
    }

    #[test]
    fn a_value_with_any_letter_digit_or_fourth_mark_stays_flagged() {
        let visible = "q7Lm2Xv9Rt4Kp8Wz";
        for line in [
            format!("Set `SERVICE_SECRET={visible}` in the shell."),
            format!("API_TOKEN=`{visible}`"),
            "password = \"..a\"".to_string(),
            "password = \"!@#$%^\"".to_string(),
            "password = \"-\"".to_string(),
            format!("const token = ` {visible}`;"),
            format!("const a = `b`; const token = ` {visible}`;"),
            format!("token: \"…{visible}\""),
            format!("token = \"...\" \"{visible}\""),
            format!("token = \"...\" + \"{visible}\""),
            format!("const marker = '`'; const token = `{visible}`;"),
            format!("Set `REMINDER_TOKEN=` to `{visible}` in the shell."),
        ] {
            assert!(credential_assignment(&line), "{line}");
        }
    }
}
