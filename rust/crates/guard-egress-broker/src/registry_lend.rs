//! The package registry rule (GSB-T084).
//!
//! Installs run in the box with no credential. A private registry's token
//! stays with the broker, which lends it to a package read under the path the
//! person configured it for. npm's audit `POST` and a read of the registry's
//! own account and token endpoints go on with no credential. Every other
//! request is a held effect: a publish, unpublish, tag, owner, access, login
//! or token change never leaves the box, with or without a credential.

use crate::credential::Use;

/// The audit endpoints npm posts a dependency tree to. They answer with
/// advisories and change nothing.
const AUDIT: &[&str] = &[
    "-/npm/v1/security/advisories/bulk",
    "-/npm/v1/security/audits/quick",
    "-/npm/v1/security/audits",
];

/// What the broker does with a request to a lent registry. `prefix` is the
/// configured registry path, which starts and ends with `/`.
pub(crate) fn registry_use(method: &str, target: &str, prefix: &str) -> Use {
    let path = target.split(['?', '#']).next().unwrap_or_default();
    let rest = path.strip_prefix(prefix);
    match method {
        "GET" | "HEAD" => {}
        "POST" if rest.is_some_and(|rest| AUDIT.contains(&rest)) => return Use::Pass,
        _ => return Use::Held,
    }
    match rest {
        Some(rest) if package_path(rest) => Use::Lend,
        _ => Use::Pass,
    }
}

/// A package document or tarball path below the registry path: not the
/// registry's own `-/` endpoints, and nothing a server could resolve to a
/// path outside the prefix.
fn package_path(rest: &str) -> bool {
    !rest.is_empty()
        && !rest.starts_with("-/")
        && !rest.starts_with('/')
        && !rest.contains("//")
        && !rest.contains('\\')
        && !rest.to_ascii_lowercase().contains("%2e")
        && !rest.to_ascii_lowercase().contains("%5c")
        && rest.split('/').all(|part| part != "." && part != "..")
}

#[cfg(test)]
#[path = "registry_lend_tests.rs"]
mod tests;

/// The session gate `lend::forward` applies, run for a lent registry's
/// package download before the registry fetch connects upstream or attaches
/// the credential. The package verdict applies after it, not in its place.
/// `Some` is the refusal already answered to the box.
pub(crate) fn refused(
    box_tls: &mut crate::terminate::BoxTls,
    request: &crate::lend::Request<'_>,
) -> Option<crate::audit::Event> {
    use crate::http_effect::{self, CredentialRequest};
    use crate::policy::Refusal;
    let crate::lend::Request {
        session,
        destination,
        name,
        head,
        ..
    } = *request;
    let lent = session.context.credentials.lent(&destination.host)?;
    let usage =
        crate::credential::family_use(lent, &head.method, &head.target).unwrap_or(Use::Held);
    let effect = http_effect::credential_governed(
        &session.context,
        &CredentialRequest {
            family: lent.family(),
            usage,
            host: name,
            method: &head.method,
            target: &head.target,
            body: &[],
            credential: true,
        },
    );
    if usage != Use::Held && effect.passes() {
        return None;
    }
    let _ = crate::server::respond(box_tls, 403, Refusal::HeldEffect);
    Some(crate::audit::Event {
        effect: Some(effect.id),
        ..crate::audit::refusal_event(&session.id, Refusal::HeldEffect, Some(destination))
    })
}
