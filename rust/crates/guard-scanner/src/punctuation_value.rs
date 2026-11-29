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
//! when it closes a code span opened earlier on the same line, so a template
//! literal that opens with a space after the separator stays flagged. Every
//! other mark stays
//! flagged too, since the rule reads the second character of `==`, `=>` or `={`
//! as the value and the real value follows it.

/// The most characters an ellipsis value may have.
const MAX_DOTS: usize = 3;

/// Whether `value` is an ellipsis, or a backtick that closes the code span
/// the name was written in. `preceding` is the text before the match.
pub(crate) fn is_bare_marks(value: &str, preceding: &str) -> bool {
    let count = value.chars().count();
    let ellipsis =
        (1..=MAX_DOTS).contains(&count) && value.chars().all(|mark| matches!(mark, '.' | '…'));
    let line = preceding.rsplit(['\r', '\n']).next().unwrap_or("");
    let closes_span = value == "`" && line.matches('`').count() % 2 == 1;
    ellipsis || closes_span
}

#[cfg(test)]
mod tests {
    use super::is_bare_marks;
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
        assert!(is_bare_marks("...", "password = "));
        assert!(is_bare_marks("…", "token: "));
        assert!(is_bare_marks("`", "Set `"));
        assert!(is_bare_marks("`", "first line\n`if not "));
        assert!(!is_bare_marks("`", "const "));
        assert!(!is_bare_marks("`", "a `b` "));
        assert!(!is_bare_marks("`", "`open\n"));
        assert!(!is_bare_marks("", ""));
        assert!(!is_bare_marks("....", ""));
        assert!(!is_bare_marks("=", ""));
        assert!(!is_bare_marks(">", ""));
        assert!(!is_bare_marks("-", ""));
        assert!(!is_bare_marks("..1", ""));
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
        ] {
            assert!(credential_assignment(&line), "{line}");
        }
    }
}
