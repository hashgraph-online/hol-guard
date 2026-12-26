//! Name the contained run in every denial its Seatbelt profile writes.
//!
//! macOS reports a sandbox denial to the unified log only, as
//! `Sandbox: <process>(<pid>) deny(<count>) <operation> <target>`. Nothing in
//! that line says which run's profile denied it. A deny rule written as
//! `(deny <operation> <filters> (with message "<text>"))` appends the text on
//! a second line of the same entry, so the resident's collector can count a
//! run's denials without reading any path the agent named.
//!
//! The tag is `guard-run:` followed by the run's 32-character hex id. Every
//! deny rule in the profile carries it, the default deny included, so a
//! denial an explicit rule writes is counted as well. A tag in any other
//! shape is refused rather than written into the profile: the profile is
//! code, and only the sink's own run id may reach it.

use super::{RestrictedPytestError, PYTEST_INVALID_COMMAND_REASON_CODE};

/// The prefix every tag starts with.
pub const DENIAL_TAG_PREFIX: &str = "guard-run:";
const RUN_ID_LENGTH: usize = 32;

/// Whether `tag` is `guard-run:` plus a 32-character lowercase hex run id.
pub fn is_denial_tag(tag: &str) -> bool {
    tag.strip_prefix(DENIAL_TAG_PREFIX).is_some_and(|id| {
        id.len() == RUN_ID_LENGTH && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// `lines` with `tag` added to every deny rule. Without a tag the lines are
/// returned unchanged.
pub(super) fn tagged(
    lines: Vec<String>,
    tag: Option<&str>,
) -> Result<Vec<String>, RestrictedPytestError> {
    let Some(tag) = tag else {
        return Ok(lines);
    };
    if !is_denial_tag(tag) {
        return Err(RestrictedPytestError::new(
            PYTEST_INVALID_COMMAND_REASON_CODE,
            "Invalid restricted execution request.",
        ));
    }
    let modifier = format!(" (with message \"{tag}\"))");
    Ok(lines
        .into_iter()
        .map(|line| match line.strip_suffix(')') {
            Some(rule) if line.starts_with("(deny ") => format!("{rule}{modifier}"),
            _ => line,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAG: &str = "guard-run:0123456789abcdef0123456789abcdef";

    #[test]
    fn every_deny_rule_carries_the_tag_and_nothing_else_changes() {
        let lines = vec![
            "(version 1)".to_owned(),
            "(deny default)".to_owned(),
            "(allow process-fork)".to_owned(),
            "(deny file-write* (regex #\"^/a$\"))".to_owned(),
        ];
        let tagged = tagged(lines, Some(TAG)).unwrap();
        assert_eq!(tagged[0], "(version 1)");
        assert_eq!(
            tagged[1],
            format!("(deny default (with message \"{TAG}\"))")
        );
        assert_eq!(tagged[2], "(allow process-fork)");
        assert_eq!(
            tagged[3],
            format!("(deny file-write* (regex #\"^/a$\") (with message \"{TAG}\"))")
        );
    }

    #[test]
    fn no_tag_leaves_the_profile_alone() {
        let lines = vec!["(deny default)".to_owned()];
        assert_eq!(tagged(lines.clone(), None).unwrap(), lines);
    }

    #[test]
    fn a_tag_in_any_other_shape_is_refused() {
        for tag in [
            "guard-run:",
            "guard-run:0123",
            "guard-run:0123456789ABCDEF0123456789ABCDEF",
            "guard-run:0123456789abcdef0123456789abcde\"",
            "other:0123456789abcdef0123456789abcdef",
            "guard-run:0123456789abcdef0123456789abcdef0",
        ] {
            assert!(!is_denial_tag(tag), "{tag}");
            assert!(tagged(vec!["(deny default)".to_owned()], Some(tag)).is_err());
        }
        assert!(is_denial_tag(TAG));
    }
}
