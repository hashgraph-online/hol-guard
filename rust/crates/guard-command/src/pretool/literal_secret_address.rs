//! An email address under a name that holds one.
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

/// An author identifier can occur inside a label such as `book_author_index:UUID`.
/// Only a whole author word accounts for the apparent `auth` marker. A second
/// credential marker, even in another component, keeps the assignment in review.
pub(super) fn author_uuid(name: &str, value: &str) -> bool {
    static UUID: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        super::pattern(r"(?i)^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
    });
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
