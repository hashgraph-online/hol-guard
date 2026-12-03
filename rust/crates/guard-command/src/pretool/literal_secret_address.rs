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

/// Longest local part an address may have (RFC 5321).
const MAX_LOCAL: usize = 64;

/// Longest domain an address may have (RFC 1035).
const MAX_DOMAIN: usize = 253;

/// Whether `value`, assigned to `name`, is an email address that names who
/// signs or authors a commit.
pub(super) fn identity_address(name: &str, value: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let holds_address =
        name == "user.signingkey" || name.ends_with("email") || name.ends_with("mail");
    if !holds_address {
        return false;
    }
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    plain_local(local) && plain_domain(domain)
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
