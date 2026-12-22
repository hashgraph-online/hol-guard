//! A parser's `token` that spells a number, not a credential.
//!
//! Number parsers call the text they read a token, and test runners print the
//! parameters of a failing case: `(value=[], token='inf')` or
//! `test_float[token="1.5"]`. The assignment rule reads any quoted value after
//! `token` as a credential, so an agent could not read the failure it was
//! asked to fix.
//!
//! Only a quoted value that is a whole float counts: `inf`, `infinity` or
//! `nan`, or at most [`MAX_DIGITS`] digits around one decimal point, either
//! with a sign. The name must be `token` alone, and a closing bracket or a
//! comma must follow. A bare digit run may be a one-time code and stays
//! flagged, as does every other name, such as `password` or `api_token`.

/// Most digits a float may have. Fewer than a six-digit one-time code, so
/// one split by a point is not read as a number.
const MAX_DIGITS: usize = 5;

/// Whether the match assigns a quoted float to a name that is only `token`,
/// inside a call or parameter list. `rest` is the line after the match.
pub(crate) fn is_number_token(matched: &str, rest: &str) -> bool {
    let Some((name, value)) = matched.split_once('=') else {
        return false;
    };
    let value = value.trim();
    let quoted = ['\'', '"']
        .into_iter()
        .find_map(|quote| value.strip_prefix(quote)?.strip_suffix(quote));
    name.trim().eq_ignore_ascii_case("token")
        && rest.starts_with([')', ']', ','])
        && quoted.is_some_and(is_float)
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

    fn flagged(text: &str) -> bool {
        scan_text(text, true, true, MAX_SCAN_BYTES, None)
            .matches
            .iter()
            .any(|matched| matched.classifier == "credential-assignment")
    }

    #[test]
    fn a_failing_float_test_names_its_parameters() {
        for text in [
            "ERROR: test_float (tests.test_misc.TestMisc.test_float) (value=[], token='inf')\n",
            "ERROR: test_float (tests.test_misc.TestMisc.test_float) (value={}, token='1.5')\n",
            "FAILED tests/test_misc.py::test_float[token=\"-nan\"]\n",
            "parse(token='+0.25', strict=True)\n",
        ] {
            assert!(!flagged(text), "{text}");
        }
    }

    #[test]
    fn other_names_and_values_stay_flagged() {
        // Built from parts, so this file holds no match itself.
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
            ("token", "'1.5'", ""),
        ] {
            let text = format!("call({name}={value}{end}\n");
            assert!(flagged(&text), "{text}");
        }
    }

    #[test]
    fn a_credential_beside_the_number_stays_flagged() {
        let text = format!("call(token='inf', {}='{}')\n", "password", "Kq7xP9mN2vR8");
        assert!(flagged(&text));
    }
}
