//! A secret scanner's finding location, not a credential.
//!
//! Gitleaks and similar scanners name each finding `<file>:<rule-id>:<line>`,
//! and their fingerprints put a commit before it:
//! `<commit>:<file>:<rule-id>:<line>`. Rule ids end in the credential word
//! they look for (`generic-api-key`, `aws-access-token`), so the credential
//! assignment rule read the rule id as a setting name and the line number as
//! its value. Reading a CI log or an ignore file such as `.gitleaksignore`
//! was then flagged as a leaked key.
//!
//! A match is a location when all of these hold:
//!
//! - the name is lowercase kebab-case with at least three words, starts with
//!   a scanner rule family such as `generic-` or `aws-`, and ends in the
//!   credential kind a rule looks for, such as `-api-key` or `-access-token`;
//!   settings such as `db-password` or `prod-db-password` do not;
//! - a `:` joins it to its value with no space, and the value is a line
//!   number of at most seven digits that ends the word;
//! - a file path, a word with a `/` or a file extension, ends right before
//!   it with a `:`; the whole whitespace-bounded word is read, so a file
//!   named `credentials` or `token` that the rule reads as a name still
//!   counts.
//!
//! Any other value, a spaced or `=` separator, a shorter name or a name with
//! no file before it stays a credential.

/// The longest line number read as a location.
const MAX_LINE_DIGITS: usize = 7;

/// The longest location word read. A longer word is not read as one, so each
/// match costs bounded work.
const MAX_WORD: usize = 1024;

/// The fewest kebab-case words in a rule id.
const MIN_RULE_WORDS: usize = 3;

/// First words of scanner rule ids: the generic rule and the providers the
/// common rule sets name.
const RULE_FAMILIES: &[&str] = &[
    "generic",
    "aws",
    "gcp",
    "azure",
    "github",
    "gitlab",
    "bitbucket",
    "slack",
    "stripe",
    "twilio",
    "sendgrid",
    "mailgun",
    "mailchimp",
    "npm",
    "pypi",
    "openai",
    "anthropic",
    "heroku",
    "digitalocean",
    "discord",
    "shopify",
    "datadog",
    "jfrog",
    "okta",
    "atlassian",
    "hashicorp",
    "doppler",
    "pulumi",
];

/// Credential kinds rule ids end in.
const RULE_KINDS: &[&str] = &[
    "-api-key",
    "-api-token",
    "-access-token",
    "-access-key",
    "-secret-key",
    "-private-key",
    "-client-secret",
    "-auth-token",
    "-bot-token",
    "-refresh-token",
];

/// Whether the whitespace-bounded word holding a match is a finding location.
/// The match may start inside the location: a file whose last component is a
/// credential word, as in `config/credentials:<rule-id>:<line>`, is itself
/// read as the setting name, so the file, rule id and line are read from the
/// whole word rather than from the match alone.
pub(crate) fn is_finding_location(matched: &str, preceding: &str, rest_of_line: &str) -> bool {
    // A word longer than the cap is never read, so the search for its ends
    // stops one character past the cap.
    let mut window = preceding.len().saturating_sub(MAX_WORD + 1);
    while !preceding.is_char_boundary(window) {
        window -= 1;
    }
    let lead_start = match preceding[window..].rfind(char::is_whitespace) {
        Some(at) => {
            window
                + at
                + preceding[window + at..]
                    .chars()
                    .next()
                    .map_or(1, char::len_utf8)
        }
        None if window == 0 => 0,
        None => return false,
    };
    let mut reach = rest_of_line.len().min(MAX_WORD + 1);
    while !rest_of_line.is_char_boundary(reach) {
        reach += 1;
    }
    let Some(tail_end) = rest_of_line[..reach]
        .find(char::is_whitespace)
        .or((reach == rest_of_line.len()).then_some(reach))
    else {
        return false;
    };
    let (lead, tail) = (&preceding[lead_start..], &rest_of_line[..tail_end]);
    if lead.len() + matched.len() + tail.len() > MAX_WORD {
        return false;
    }
    let word = format!("{lead}{matched}{tail}");
    // A spaced separator inside the match, as in `password: <value>:...`,
    // makes the word an assignment followed by text, not one location.
    if word.contains(char::is_whitespace) {
        return false;
    }
    let mut parts = word.rsplitn(3, ':');
    let (Some(line), Some(rule), Some(file)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    // The file part is a bare path, or a fingerprint's commit and a bare
    // path. Anything else before the path, such as `password=` or
    // `token:<value>`, is an assignment the suffix would otherwise hide.
    let (path, path_start) = match file.split_once(':') {
        Some((commit, path)) if commit_hash(commit) => (path, commit.len() + 1),
        Some(_) => return false,
        None => (file, 0),
    };
    // The match starts in the file's last component, which the rule read as
    // a setting name, or at the rule id itself.
    let leaf_start = path_start + path.rfind('/').map_or(0, |at| at + 1);
    let rule_start = file.len() + 1;
    let start = lead.len();
    rule_id(rule)
        && line_number(line)
        && names_a_file(path)
        && (leaf_start..=rule_start).contains(&start)
}

/// The fewest and most hex digits read as a fingerprint's commit.
const COMMIT_DIGITS: std::ops::RangeInclusive<usize> = 7..=64;

fn commit_hash(value: &str) -> bool {
    COMMIT_DIGITS.contains(&value.len())
        && value
            .chars()
            .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character))
}

fn rule_id(name: &str) -> bool {
    let words: Vec<&str> = name.split('-').collect();
    words.len() >= MIN_RULE_WORDS
        && RULE_FAMILIES.contains(&words[0])
        && RULE_KINDS.iter().any(|kind| name.ends_with(kind))
        && words.iter().all(|word| {
            !word.is_empty()
                && word
                    .chars()
                    .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit())
        })
}

fn line_number(value: &str) -> bool {
    (1..=MAX_LINE_DIGITS).contains(&value.len())
        && value.chars().all(|character| character.is_ascii_digit())
}

/// Whether a location's file part is a file path: it has a `/`, or a last
/// component with a short extension after a `.`.
fn names_a_file(file: &str) -> bool {
    if file.is_empty() || file.contains(['"', '\'', '=', '`', ':']) {
        return false;
    }
    let last = file.rsplit('/').next().unwrap_or_default();
    let extension = last.rsplit_once('.').map(|(_, extension)| extension);
    (file.contains('/') && !last.is_empty())
        || extension.is_some_and(|extension| {
            (1..=8).contains(&extension.len())
                && extension
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric())
        })
}

#[cfg(test)]
mod tests {
    use super::is_finding_location;
    use crate::scan_text;
    use guard_rules::MAX_SCAN_BYTES;

    fn credential_assignment(text: &str) -> bool {
        scan_text(text, true, true, MAX_SCAN_BYTES, None)
            .matches
            .iter()
            .any(|matched| matched.classifier == "credential-assignment")
    }

    #[test]
    fn scanner_finding_locations_are_not_credentials() {
        for text in [
            "tests/fixtures/gate.json:generic-api-key:43105\n",
            "rust/src/case_label.rs:generic-api-key:113\n",
            "src/a.rs:aws-access-token:7\n",
            "0123456789abcdef0123456789abcdef01234567:src/config.ts:generic-api-key:12\n",
            "Fingerprint: 0123456789abcdef0123456789abcdef01234567:docs/setup.md:generic-api-key:9\n",
            "app.py:generic-api-key:4 is a test vector\n",
            "config/credentials:generic-api-key:42\n",
            "deploy/token:generic-api-key:42\n",
            "app/password:generic-api-key:42\n",
            "0123456789abcdef0123456789abcdef01234567:deploy/token:generic-api-key:9\n",
        ] {
            assert!(!credential_assignment(text), "{text}");
        }
    }

    #[test]
    fn values_and_names_that_are_not_locations_stay_credentials() {
        // Built at runtime so secret scanners do not read the test source as a leak.
        let random = ["Kq7xY2mN", "9pL4vR8tW3sZ"].concat();
        for text in [
            format!("src/a.rs:generic-api-key:{random}\n"),
            "generic-api-key:113\n".to_owned(),
            "src/a.rs:generic-api-key: 113\n".to_owned(),
            "src/a.rs:generic-api-key=113\n".to_owned(),
            "src/a.rs:generic-api-key:11300000000\n".to_owned(),
            "src/a.rs:generic-api-key:113abc\n".to_owned(),
            "config/app.properties:db-password:123456\n".to_owned(),
            "config/app.properties:prod-db-password:4829137\n".to_owned(),
            "config/app.properties:prod-api-key:4829137\n".to_owned(),
            "config/app.properties:generic-db-password:4829137\n".to_owned(),
            "service SECRET:shared-api-key:482913\n".to_owned(),
            "token:generic-api-key:42\n".to_owned(),
            "config/credentials:generic-api-key:42x\n".to_owned(),
            "config/credentials:db-password:42\n".to_owned(),
            // A location suffix after an assignment does not hide it.
            format!("{}=:a/b:generic-api-key:42\n", ["pass", "word"].concat()),
            format!(
                "export {}=:x.js:generic-api-key:42\n",
                ["API_", "KEY"].concat()
            ),
            format!(
                "{}:{random}/x:generic-api-key:42\n",
                ["pass", "word"].concat()
            ),
            format!(
                "{}:deadbeef12/x:generic-api-key:42\n",
                ["to", "ken"].concat()
            ),
            format!(
                "{}: {random}:a/b:generic-api-key:42\n",
                ["pass", "word"].concat()
            ),
        ] {
            assert!(credential_assignment(&text), "{text}");
        }
    }

    #[test]
    fn the_location_reader_needs_every_part() {
        assert!(is_finding_location("generic-api-key:113", "src/a.rs:", ""));
        assert!(is_finding_location(
            "credentials:generic-api-key",
            "config/",
            ":42 next"
        ));
        assert!(!is_finding_location(
            "credentials:generic-api-key",
            "config/",
            ":42x"
        ));
        let long = "a/".repeat(super::MAX_WORD);
        assert!(!is_finding_location(
            "generic-api-key:113",
            &format!("{long}:"),
            ""
        ));
        assert!(is_finding_location("generic-api-key:113", "x a/b:", " "));
        assert!(is_finding_location(
            "generic-api-key:113",
            "x 0123456789abcdef:a/b:",
            " "
        ));
        // Text before the path that is not a commit is an assignment.
        assert!(!is_finding_location(
            "generic-api-key:113",
            "x README:a/b:",
            " "
        ));
        assert!(!is_finding_location(
            "secret=:a/b:generic-api-key",
            "",
            ":113"
        ));
        // The match starts in the path's last component or at the rule id.
        assert!(!is_finding_location(
            "config/credentials:generic-api-key",
            "",
            ":42"
        ));
        assert!(!is_finding_location("generic-api-key:113", "src/a.rs", ""));
        assert!(!is_finding_location("generic-api-key:113", "README:", ""));
        assert!(!is_finding_location(
            "generic-api-key:113",
            "src/a.rs:",
            "x"
        ));
        assert!(!is_finding_location("api-key:113", "src/a.rs:", ""));
        assert!(!is_finding_location("prod-api-key:113", "src/a.rs:", ""));
        assert!(!is_finding_location(
            "generic-db-password:113",
            "src/a.rs:",
            ""
        ));
        assert!(is_finding_location(
            "github-access-token:113",
            "src/a.rs:",
            ""
        ));
        assert!(!is_finding_location("Generic-API-Key:113", "src/a.rs:", ""));
        assert!(!is_finding_location("generic-api-key:", "src/a.rs:", ""));
        assert!(!is_finding_location("generic-api-key=113", "src/a.rs:", ""));
    }
}
