//! The code-host API family (GSB-T083): the repositories the workspace's
//! remotes name on the code host, and the token the broker lends for its
//! API host.
//!
//! The token is the one the person's own credential helper holds for the
//! code host's Git host, asked the same way as for a fetch (outside any
//! repository, prompts off, a deadline). The vendor CLI's own credential
//! helper answers for that host when it is set up, so the box's CLI acts as
//! the same account the person's `gh` and `git` do, on the API host only,
//! and only where the code-host policy admits the request.

use std::collections::BTreeMap;
use std::path::Path;

use guard_contracts::CredentialFamilyV1;
use guard_egress_broker::code_host::{Scope, API_HOST, GIT_HOST};
use guard_egress_broker::{Host, Lent};

use crate::guard_store_egress_credentials::{cached_fill, https_hosts};

/// At most this many repositories enter a session's scope.
const MAX_REPOSITORIES: usize = 16;

/// The `owner/name` pairs the remotes name on the code host's Git host,
/// over HTTPS or SSH.
pub(crate) fn scope(remotes: &[String]) -> Scope {
    let mut scope = Scope::default();
    let mut added = 0;
    for remote in remotes {
        if added >= MAX_REPOSITORIES {
            break;
        }
        if let Some((owner, name)) = repository(remote) {
            scope.add(&owner, &name, None);
            added += 1;
        }
    }
    scope
}

/// Lend the token for the API host when the scope names a repository and
/// the helper has an answer for the Git host.
pub(crate) fn lend(
    git: &Path,
    remotes: &[String],
    home: &Path,
    workspace: &Path,
    scope: &Scope,
    lent: &mut BTreeMap<Host, Lent>,
) {
    if scope.is_empty() {
        return;
    }
    let Some(api) = Host::parse(API_HOST) else {
        return;
    };
    let username = https_hosts(remotes)
        .into_iter()
        .find(|(host, _)| host == GIT_HOST)
        .and_then(|(_, username)| username);
    let Some((user, secret)) = cached_fill(git, GIT_HOST, username.as_deref(), home, workspace)
    else {
        return;
    };
    if let Some(credential) = Lent::new(
        CredentialFamilyV1::CodeHostApi,
        user.to_string(),
        secret.to_string(),
    ) {
        lent.insert(api, credential);
    }
}

/// The owner and name one remote names on the Git host: `https://host/o/n`,
/// `ssh://git@host/o/n` or `git@host:o/n`, with or without `.git`.
pub(crate) fn repository(remote: &str) -> Option<(String, String)> {
    let remote = remote.trim();
    let path = if remote.contains("://") {
        let url = url::Url::parse(remote).ok()?;
        let scheme_fits = match url.scheme() {
            "https" => url.port().is_none() && url.password().is_none(),
            "ssh" | "git+ssh" | "ssh+git" => {
                url.username() == "git" && url.port().is_none_or(|port| port == 22)
            }
            _ => false,
        };
        if !scheme_fits || !url.host_str()?.eq_ignore_ascii_case(GIT_HOST) {
            return None;
        }
        url.path().to_owned()
    } else {
        let (authority, path) = remote.split_once(':')?;
        if !authority.eq_ignore_ascii_case(&format!("git@{GIT_HOST}")) {
            return None;
        }
        format!("/{path}")
    };
    let path = path.strip_suffix('/').unwrap_or(&path);
    let path = path.strip_suffix(".git").unwrap_or(path);
    let mut parts = path.strip_prefix('/')?.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    (plain(owner) && plain(name)).then(|| (owner.to_owned(), name.to_owned()))
}

fn plain(part: &str) -> bool {
    (1..=100).contains(&part.len())
        && part != "."
        && part != ".."
        && part
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[cfg(test)]
#[path = "guard_store_egress_code_host_tests.rs"]
mod tests;
