//! Addresses and structured identifiers under names that hold them.
//!
//! Git picks a signing key by the address on it as readily as by its key ID:
//! `git -c user.signingkey=4815162+dev@users.noreply.github.com commit -S`.
//! The author address has a credential-looking name too, since
//! `GIT_AUTHOR_EMAIL` contains `AUTH`. A GitHub no-reply address starts with
//! the account number, so the whole value read as a generated secret.
//!
//! An address is public: it goes into every commit it signs or authors. Only
//! Git's `user.signingkey` and names that end in `email` or `mail` qualify,
//! and neither the part before `@` nor any label of the domain may look
//! generated, so a key written as `<generated>@example.com` or
//! `dev@<generated>.example.com` keeps its screen.

use super::looks_random;
use std::sync::LazyLock;

pub(super) fn identifier(
    text: &str,
    span: std::ops::Range<usize>,
    name: &str,
    value: &str,
) -> bool {
    static EVENT_FIELD: LazyLock<regex::Regex> = LazyLock::new(|| {
        super::pattern(
            r"(?i)^(?:(?:external|internal|source|target|parent|related|previous|next)[_-]?)?event[_-]?key$",
        )
    });
    static EVENT_LABEL: LazyLock<regex::Regex> = LazyLock::new(|| {
        super::pattern(r"^[a-z]{2,6}[-_][0-9]{1,3}[-_][a-z][0-9]{1,2}(?:[-_][a-z]{2,4})?$")
    });
    // ASSIGN can start inside a larger field. Only grant the exception at
    // the start of a field or a quoted label, never after a path separator.
    let start = span.start;
    let prefix = &text[..start];
    let mut tail = &text[span.end..];
    let key_tail = &text[start + name.len()..];
    let mut before = prefix;
    if let Some(unquoted) = prefix.strip_suffix(['\'', '"']) {
        let quote = &prefix[unquoted.len()..];
        before = unquoted;
        if !key_tail.starts_with(quote) {
            // The quote encloses the entire assignment, not just the key.
            let Some(rest) = tail.strip_prefix(quote) else {
                return false;
            };
            tail = rest;
            if before.ends_with([' ', '\t'])
                && (tail.is_empty() || tail.starts_with(char::is_whitespace))
            {
                before = "";
            }
        }
    } else if key_tail.starts_with(['\'', '"']) {
        return false;
    }
    if !tail.is_empty()
        && !tail.starts_with(char::is_whitespace)
        && !tail.starts_with([',', '}', ']', ')', ';'])
    {
        return false;
    }
    let before = before.trim_end_matches([' ', '\t']);
    (before.is_empty() || before.ends_with(['{', '[', ',', '\n', '=', '(', ':']))
        && (author_uuid(name, value) || EVENT_FIELD.is_match(name) && EVENT_LABEL.is_match(value))
}

/// An author identifier can occur inside a label such as `book_author_index:UUID`.
/// Only a whole author word accounts for the apparent `auth` marker. A second
/// credential marker, even in another component, keeps the assignment in review.
fn author_uuid(name: &str, value: &str) -> bool {
    static UUID: LazyLock<regex::Regex> =
        LazyLock::new(|| super::pattern(r"(?i)^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$"));
    if value.len() != 36 || !UUID.is_match(value) {
        return false;
    }
    const MARKERS: &[&str] = &[
        "auth",
        "pass",
        "pwd",
        "key",
        "credential",
        "secret",
        "token",
    ];
    let mut author = false;
    let lower = name.to_ascii_lowercase();
    for part in lower.split(['.', '_', '-']) {
        if matches!(part, "author" | "authors") {
            author = true;
        } else if MARKERS.iter().any(|marker| part.contains(marker)) {
            return false;
        }
    }
    author
}

#[test]
fn partial_field_names_keep_the_assignment_screen() {
    for prefix in ["auth/", "auth ", "auth@", "auth+"] {
        for (name, value) in [
            ("author", "0000ab12-0000-4abc-8def-0abc00000000"),
            ("eventKey", "batch-42-v2"),
        ] {
            let text = format!(r#"{{"{prefix}{name}":"{value}"}}"#);
            assert!(super::holds_literal_secret(&text), "{text}");
        }
    }
}

/// Longest local part an address may have (RFC 5321).
const MAX_LOCAL: usize = 64;

/// Longest domain an address may have (RFC 1035).
const MAX_DOMAIN: usize = 253;

/// Whether `value`, assigned to `name`, is an email address that names who
/// signs or authors a commit.
pub(super) fn identity_address(name: &str, value: &str) -> bool {
    if !holds_address(name) {
        return false;
    }
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    plain_local(local) && plain_domain(domain)
}

/// Whether `value`, assigned to Git's `user.signingkey`, has the shape of an
/// address but a part before `@` or a domain label that looks generated. The
/// whole value can read as words (a run of digits counts as a sequence), so
/// each part is judged on its own. Only the signing key is judged this way:
/// it is where a key can be written in the shape of a UID, while an author
/// or contact address with a generated part is ordinary in tests.
pub(super) fn generated_address(name: &str, value: &str) -> bool {
    if !name.eq_ignore_ascii_case("user.signingkey") {
        return false;
    }
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    let login = match local.split_once('+') {
        Some((number, login)) if number.bytes().all(|byte| byte.is_ascii_digit()) => login,
        _ => local,
    };
    looks_random(login) || domain.split('.').any(looks_random)
}

fn holds_address(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name == "user.signingkey" || name.ends_with("email") || name.ends_with("mail")
}

fn plain_local(local: &str) -> bool {
    if local.is_empty()
        || local.len() > MAX_LOCAL
        || !local.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'%' | b'+' | b'-')
        })
    {
        return false;
    }
    // GitHub's no-reply address is `<account number>+<login>`.
    let login = match local.split_once('+') {
        Some((number, login)) if number.bytes().all(|byte| byte.is_ascii_digit()) => login,
        _ => local,
    };
    !login.is_empty() && !looks_random(login)
}

fn plain_domain(domain: &str) -> bool {
    let labels: Vec<&str> = domain.split('.').collect();
    domain.len() <= MAX_DOMAIN
        && labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !looks_random(label)
        })
        && labels
            .last()
            .is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|byte| byte.is_ascii_alphabetic()))
}
