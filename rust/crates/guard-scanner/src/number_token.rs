//! A failing test's `token` that spells a number, not a credential.
//!
//! Number parsers call the text they read a token, and test runners print the
//! parameters of a failing case, so the line that names the failure can hold a
//! quoted `token` of `inf` or `1.5`. The assignment rule reads any quoted value
//! after `token` as a credential, so an agent could not read the failure it
//! was asked to fix.
//!
//! All of these must hold:
//!
//! - the line uses unittest's failure header: `ERROR:` or `FAIL:`, a
//!   method name repeated at the end of a qualified name, then a separate
//!   parameter tuple. A bounded grep hit prefix may precede the header;
//! - the name is `token` alone. `password` and `api_token` stay flagged;
//! - the quoted value is a whole float: `inf`, `infinity` or `nan`, or at most
//!   [`MAX_DIGITS`] digits around one decimal point, either with a sign. A
//!   bare digit run may be a one-time code and stays flagged;
//! - other tuple fields, if present, have simple inert values, and nothing
//!   except whitespace follows the closing parenthesis.

/// Most digits a float may have. Fewer than a six-digit one-time code, so
/// one split by a point is not read as a number.
const MAX_DIGITS: usize = 5;

/// How a test runner starts the line that names a failing test.
const REPORTS: [&str; 2] = ["ERROR:", "FAIL:"];
const MAX_CONTEXT: usize = 512;

/// Whether the match assigns a quoted float to a name that is only `token`,
/// among the parameters of a failing test. `preceding` is the line before the
/// match and `rest` the line after it.
pub(crate) fn is_number_token(matched: &str, preceding: &str, rest: &str) -> bool {
    let Some((name, value)) = matched.split_once('=') else {
        return false;
    };
    // The rule reads a value from the next line too; that one is no parameter
    // of this report.
    if matched.contains(['\r', '\n']) {
        return false;
    }
    let value = value.trim();
    let quoted = ['\'', '"']
        .into_iter()
        .find_map(|quote| value.strip_prefix(quote)?.strip_suffix(quote));
    name.trim().eq_ignore_ascii_case("token")
        && quoted.is_some_and(is_float)
        && ends_parameters(rest)
        && starts_parameters(preceding)
}

/// The rest of the tuple is either its close or simple named parameters.
fn ends_parameters(rest: &str) -> bool {
    if rest.len() > MAX_CONTEXT {
        return false;
    }
    let Some(fields) = rest.trim_end().strip_suffix(')') else {
        return false;
    };
    fields.is_empty() || fields.strip_prefix(", ").is_some_and(inert_fields)
}

fn starts_parameters(preceding: &str) -> bool {
    if preceding.len() > MAX_CONTEXT {
        return false;
    }
    let Some(header) = REPORTS.iter().find_map(|mark| {
        let (prefix, header) = preceding.split_once(mark)?;
        (prefix.is_empty() || is_search_hit(prefix)).then(|| header.strip_prefix(' '))?
    }) else {
        return false;
    };
    let Some((name, qualified)) = header.split_once(" (") else {
        return false;
    };
    let Some((qualified, fields)) = qualified.split_once(") (") else {
        return false;
    };
    let Some((module, method)) = qualified.rsplit_once('.') else {
        return false;
    };
    identifier(name)
        && name == method
        && module.split('.').all(identifier)
        && (fields.is_empty() || fields.strip_suffix(", ").is_some_and(inert_fields))
}

fn identifier(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Reject unknown tuple syntax rather than treating it as a test parameter.
fn inert_fields(fields: &str) -> bool {
    fields.split(", ").all(|field| {
        field.split_once('=').is_some_and(|(name, value)| {
            identifier(name) && matches!(value, "[]" | "True" | "False" | "None")
        })
    })
}

/// grep emits a line number, optionally preceded by a log path. Context
/// lines use the same separator on both sides of the number.
fn is_search_hit(prefix: &str) -> bool {
    [':', '-'].into_iter().any(|mark| {
        let Some(prefix) = prefix.strip_suffix(mark) else {
            return false;
        };
        let (path, line) = prefix.rsplit_once(mark).unwrap_or(("", prefix));
        (1..=7).contains(&line.len())
            && line.bytes().all(|byte| byte.is_ascii_digit())
            && (path.is_empty()
                || (path.trim() == path
                    && path.ends_with(".log")
                    && path.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric()
                            || matches!(byte, b'/' | b'.' | b'_' | b'-' | b' ')
                    })))
    })
}

fn is_float(value: &str) -> bool {
    let unsigned = value.strip_prefix(['+', '-']).unwrap_or(value);
    if ["inf", "infinity", "nan"]
        .iter()
        .any(|word| unsigned.eq_ignore_ascii_case(word))
    {
        return true;
    }
    let Some((whole, fraction)) = unsigned.split_once('.') else {
        return false;
    };
    let digits = whole.len() + fraction.len();
    (1..=MAX_DIGITS).contains(&digits)
        && whole
            .bytes()
            .chain(fraction.bytes())
            .all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use crate::scan_text;
    use guard_rules::MAX_SCAN_BYTES;

    const REPORT: &str = "ERROR: test_float (tests.test_misc.TestMisc.test_float) ";

    fn flagged(text: &str) -> bool {
        scan_text(text, true, true, MAX_SCAN_BYTES, None)
            .matches
            .iter()
            .any(|matched| matched.classifier == "credential-assignment")
    }

    /// Built from parts, so this file holds no match itself.
    fn assigned(name: &str, value: &str) -> String {
        format!("{name}={value}")
    }

    #[test]
    fn a_numeric_parameter_requires_a_complete_unittest_tuple() {
        let field = assigned("token", "'1.5'");
        let grep = "logs/failed run.log:12:FAIL: check_float (tests.TestMisc.check_float) ";
        for (before, after) in [
            (format!("{REPORT}("), ")"),
            (format!("{grep}(value=[], "), ", strict=True)"),
        ] {
            assert!(super::is_number_token(&field, &before, after));
        }
        for (before, after) in [
            (format!("{REPORT}result ("), ")"),
            (format!("{REPORT}("), ") extra text"),
            (format!("{REPORT}(value=[], "), ""),
            ("FAILED tests/test_misc.py::test_float[".to_owned(), "]"),
        ] {
            assert!(!super::is_number_token(&field, &before, after));
        }
    }

    #[test]
    fn a_failing_float_test_names_its_parameters() {
        for (before, value, after) in [
            (REPORT, "'inf'", ")"),
            (REPORT, "'1.5'", ", strict=True)"),
            (
                "logs/a.log-12-ERROR: test_float (tests.TestMisc.test_float) ",
                "'1.5'",
                ")",
            ),
            (
                "12:ERROR: test_float (tests.TestMisc.test_float) ",
                "'1.5'",
                ")",
            ),
            (
                "logs/failed run.log:12:FAIL: test_float (tests.TestMisc.test_float) ",
                "'+0.25'",
                ")",
            ),
            (
                "FAIL: check_float (tests.TestMisc.check_float) ",
                "\"-nan\"",
                ")",
            ),
        ] {
            let field = assigned("token", value);
            let text = format!("{before}(value=[], {field}{after}\n");
            assert!(!flagged(&text), "{text}");
        }
    }

    #[test]
    fn the_report_is_found_below_other_lines_of_the_log() {
        let report = format!("{REPORT}({})\n", assigned("token", "'inf'"));
        assert!(!flagged(&format!("=====\nRan 2 tests\n\n{report}-----\n")));
        // A report on an earlier line says nothing about this one.
        let call = format!("call({})\n", assigned("token", "'inf'"));
        assert!(flagged(&format!("{REPORT}\n{call}")));
        let split = assigned("token", "\n'inf'");
        assert!(flagged(&format!("{REPORT}({split})\n")));
    }

    #[test]
    fn a_number_outside_a_failing_test_stays_flagged() {
        for before in [
            "",
            "parse(",
            "export ",
            "ERROR: login failed (",
            "ERROR: ",
            "x='ERROR: test_float (",
            "echo ERROR: test_float (",
            "not-a-report-ERROR: test_float (",
            "x=a:12:ERROR: test_float (",
            "ERROR: test_float (tests.TestMisc.unrelated) (",
            "ERROR: test_float (tests.TestMisc.test_float) result (",
            "ERROR: test_float (tests.TestMisc.test_float) (value=call(), ",
        ] {
            let text = format!("{before}{})\n", assigned("token", "'1.5'"));
            assert!(flagged(&text), "{text}");
        }
    }

    #[test]
    fn other_names_and_values_stay_flagged() {
        for (name, value, end) in [
            ("password", "'1.5'", ")"),
            ("api_token", "'1.5'", ")"),
            ("secret", "'inf'", ")"),
            ("token", "'482913'", ")"),
            ("token", "'482.913'", ")"),
            ("token", "'1.5.2'", ")"),
            ("token", "'1.5e9'", ")"),
            ("token", "'inf7Kq9xP2m'", ")"),
            ("token", "'Kq7xP9mN2vR8'", ")"),
            ("token", "'1.5'", " 'Kq7xP9mN2vR8')"),
            ("token", "'1.5'", " + tail)"),
            ("token", "'1.5'", ",Kq7xP9mN2vR8"),
            ("token", "'1.5'", "]Kq7xP9mN2vR8"),
            ("token", "'1.5'", ")Kq7xP9mN2vR8"),
            ("token", "'1.5'", ""),
        ] {
            let text = format!("{REPORT}({}{end}\n", assigned(name, value));
            assert!(flagged(&text), "{text}");
        }
    }

    #[test]
    fn a_credential_beside_the_number_stays_flagged() {
        let number = assigned("token", "'inf'");
        let other = assigned("password", "'Kq7xP9mN2vR8'");
        assert!(flagged(&format!("{REPORT}({number}, {other})\n")));
    }
}
