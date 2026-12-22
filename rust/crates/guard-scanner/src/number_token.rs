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
//! - the line is a test runner's report of a failing test: `ERROR:`, `FAIL:`
//!   or `FAILED`, then the test's name, behind nothing but a search hit's
//!   prefix. The same text in a script, a setting or a call stays flagged;
//! - the name is `token` alone. `password` and `api_token` stay flagged;
//! - the quoted value is a whole float: `inf`, `infinity` or `nan`, or at most
//!   [`MAX_DIGITS`] digits around one decimal point, either with a sign. A
//!   bare digit run may be a one-time code and stays flagged;
//! - a closing bracket ends the word there, or a comma and a space follow, so
//!   text joined to the value stays flagged.

/// Most digits a float may have. Fewer than a six-digit one-time code, so
/// one split by a point is not read as a number.
const MAX_DIGITS: usize = 5;

/// How a test runner starts the line that names a failing test.
const REPORTS: [&str; 3] = ["ERROR:", "FAIL:", "FAILED"];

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
        && ends_parameter(rest)
        && names_failing_test(preceding)
}

/// Whether `rest` closes the parameter list, or goes on to the next one.
fn ends_parameter(rest: &str) -> bool {
    match rest.strip_prefix([')', ']']) {
        Some(after) => after.is_empty() || after.starts_with(char::is_whitespace),
        None => rest.starts_with(", "),
    }
}

/// Whether `preceding` starts with a test runner's report of a failing test.
fn names_failing_test(preceding: &str) -> bool {
    let mut words = preceding.split_whitespace();
    let (Some(report), Some(test)) = (words.next(), words.next()) else {
        return false;
    };
    let reported = REPORTS.iter().any(|mark| {
        (report.strip_suffix(mark)).is_some_and(|hit| hit.is_empty() || is_search_hit(hit))
    });
    let name = test.split(['[', '(']).next().unwrap_or_default();
    reported && name.to_ascii_lowercase().contains("test")
}

/// Whether `hit` is a search hit's `<line>:` or `<path>:<line>:`, or the same
/// with `-`, which `grep` prints for a line of context.
fn is_search_hit(hit: &str) -> bool {
    [':', '-'].into_iter().any(|mark| {
        let Some(hit) = hit.strip_suffix(mark) else {
            return false;
        };
        let (path, line) = hit.rsplit_once(mark).unwrap_or(("", hit));
        !line.is_empty()
            && line.bytes().all(|byte| byte.is_ascii_digit())
            && !path.contains(['=', '\'', '"', '`'])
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
    fn a_failing_float_test_names_its_parameters() {
        for (before, value, after) in [
            (REPORT, "'inf'", ")"),
            (REPORT, "'1.5'", ", strict=True)"),
            ("logs/a.log-12-ERROR: test_float ", "'1.5'", ")"),
            ("12:ERROR: test_float (tests.TestMisc) ", "'1.5'", ")"),
            ("logs/a.log:12:FAIL: test_float ", "'+0.25'", ")"),
            (
                "FAILED tests/test_misc.py::test_float[",
                "\"-nan\"",
                "] - E",
            ),
        ] {
            let text = format!("{before}({}{after}\n", assigned("token", value));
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
