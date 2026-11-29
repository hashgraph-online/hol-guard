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
//!   it with a `:`.
//!
//! Any other value, a spaced or `=` separator, a shorter name or a name with
//! no file before it stays a credential.

/// The longest line number read as a location.
const MAX_LINE_DIGITS: usize = 7;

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

pub(crate) fn is_finding_location(matched: &str, preceding: &str, rest_of_line: &str) -> bool {
    let Some((name, value)) = matched.split_once(':') else {
        return false;
    };
    rule_id(name)
        && line_number(value)
        && rest_of_line
            .chars()
            .next()
            .is_none_or(|character| character.is_whitespace())
        && preceding.strip_suffix(':').is_some_and(names_a_file)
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

/// Whether the word that ends `preceding` is a file path: it has a `/`, or a
/// last component with a short extension after a `.`.
fn names_a_file(preceding: &str) -> bool {
    let word = preceding
        .rsplit(char::is_whitespace)
        .next()
        .unwrap_or_default();
    let file = word.rsplit(':').next().unwrap_or_default();
    if file.is_empty() || file.contains(['"', '\'', '=', '`']) {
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
        ] {
            assert!(credential_assignment(&text), "{text}");
        }
    }

    #[test]
    fn the_location_reader_needs_every_part() {
        assert!(is_finding_location("generic-api-key:113", "src/a.rs:", ""));
        assert!(is_finding_location(
            "generic-api-key:113",
            "x README:a/b:",
            " "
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
