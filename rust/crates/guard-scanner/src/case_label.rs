//! A test case name reported with its outcome, not a credential.
//!
//! Test runners and the Gauntlet print one line per case: the case's
//! kebab-case name, a colon and how it ended, as in
//! `  curl-path-carries-a-random-token: harness-error`. A case that tests
//! credential handling ends its name with a credential word, and the
//! assignment rule read the outcome as the value. Grepping a run log then
//! read as a leaked credential.
//!
//! A name counts as a case name only when it is all lowercase kebab-case with
//! at least [`MIN_SEGMENTS`] words, which a setting or header name such as
//! `x-auth-token` or `github-deploy-token` does not reach. The value must be
//! one outcome word from [`OUTCOMES`]. Any other value, such as `hunter2` or
//! a random string, stays a credential whatever the name.
//!
//! The outcome must end the line, or be followed by a blank and diagnostic
//! prose such as ` - host process did not complete`. Text joined to the
//! outcome (`harness-error,<token>`), or a credential-shaped word anywhere in
//! the prose after it, keeps the line flagged.

/// Fewest hyphen-separated words in a case name.
const MIN_SEGMENTS: usize = 5;

/// Words a test runner or the Gauntlet reports a case's outcome with.
const OUTCOMES: [&str; 26] = [
    "ok",
    "pass",
    "passed",
    "fail",
    "failed",
    "error",
    "errored",
    "skip",
    "skipped",
    "pending",
    "timeout",
    "timed-out",
    "flaky",
    "xfail",
    "xpass",
    "harness-error",
    "allow",
    "allowed",
    "deny",
    "denied",
    "block",
    "blocked",
    "review",
    "reviewed",
    "contained",
    "unsupported",
];

/// The shortest word read as credential-shaped in the prose after an outcome.
const MIN_TOKEN_CHARS: usize = 12;

/// Whether a credential assignment match is a case name and its outcome, with
/// only diagnostic prose after it. `rest_of_line` is the text after the match.
pub(crate) fn is_case_outcome(matched: &str, rest_of_line: &str) -> bool {
    is_outcome_pair(matched) && trailing_prose(rest_of_line)
}

/// Whether the text after an outcome ends the line or is prose that carries
/// no credential-shaped word.
fn trailing_prose(rest_of_line: &str) -> bool {
    if rest_of_line
        .chars()
        .next()
        .is_some_and(|character| !character.is_whitespace())
    {
        return false;
    }
    !rest_of_line
        .split(|character: char| {
            !(character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '+' | '/' | '='))
        })
        .any(credential_shaped)
}

/// A word long enough to be a key that mixes letters with digits.
fn credential_shaped(word: &str) -> bool {
    word.len() >= MIN_TOKEN_CHARS
        && word.chars().any(|character| character.is_ascii_digit())
        && word
            .chars()
            .any(|character| character.is_ascii_alphabetic())
}

fn is_outcome_pair(matched: &str) -> bool {
    let Some((name, value)) = matched.split_once(':') else {
        return false;
    };
    let name = name.trim();
    let segments: Vec<&str> = name.split('-').collect();
    let case_name = segments.len() >= MIN_SEGMENTS
        && segments.iter().all(|segment| {
            !segment.is_empty()
                && segment
                    .chars()
                    .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit())
        });
    case_name && OUTCOMES.contains(&value.trim())
}

#[cfg(test)]
mod tests {
    use super::is_case_outcome as outcome_and_rest;

    fn is_case_outcome(matched: &str) -> bool {
        outcome_and_rest(matched, "")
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
    fn a_case_name_and_outcome_is_a_report_line() {
        assert!(is_case_outcome(
            "curl-path-carries-a-random-token: harness-error"
        ));
        assert!(is_case_outcome("rotates-the-session-auth-token: passed"));
        for line in [
            "  curl-path-carries-a-random-token: harness-error - host process did not complete",
            "  printed-phone-number-shape: harness-error\n  curl-path-carries-a-random-token: harness-error",
            "rejects-an-expired-refresh-token: failed",
            "env-file-keeps-its-api-key: blocked",
        ] {
            assert!(!credential_assignment(line), "{line}");
        }
    }

    #[test]
    fn a_setting_name_or_any_other_value_stays_flagged() {
        // Built at run time so secret scanners do not read the test vector.
        let visible: String = ["q7Lm", "2Xv9", "Rt4K", "p8Wz"].concat();
        assert!(!is_case_outcome("github-deploy-token: passed"));
        assert!(!is_case_outcome("Curl-Path-Carries-A-Token: passed"));
        assert!(!is_case_outcome(
            "curl-path-carries-a-random-token = passed"
        ));
        assert!(!is_case_outcome(
            "curl-path-carries-a-random-token: hunter2"
        ));
        for line in [
            format!("curl-path-carries-a-random-token: {visible}"),
            "curl-path-carries-a-random-token: hunter2".to_string(),
            format!("x-github-deploy-token: passed-{}", &visible[..8]),
            "my_service_deploy_api_token: passed2".to_string(),
            format!("curl-path-carries-a-random-token: harness-error,{visible}"),
            format!("curl-path-carries-a-random-token: harness-error {visible}"),
            format!("curl-path-carries-a-random-token: harness-error - retry with {visible}"),
        ] {
            assert!(credential_assignment(&line), "{line}");
        }
    }

    #[test]
    fn only_prose_may_follow_the_outcome() {
        let visible: String = ["q7Lm", "2Xv9", "Rt4K", "p8Wz"].concat();
        let pair = "curl-path-carries-a-random-token: harness-error";
        assert!(outcome_and_rest(pair, ""));
        assert!(outcome_and_rest(pair, " - host process did not complete"));
        assert!(outcome_and_rest(pair, " after 30s (exit 137)"));
        assert!(!outcome_and_rest(pair, &format!(",{visible}")));
        assert!(!outcome_and_rest(pair, &format!(" {visible}")));
        assert!(!outcome_and_rest(pair, &format!(" - token={visible}")));
        assert!(!outcome_and_rest(pair, "x"));
    }
}
