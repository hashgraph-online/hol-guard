//! The package registry family (GSB-T084): the npm token the person's own
//! configuration holds for a private registry the session pins.
//!
//! Only the home folder's `.npmrc` is read for a token, never a workspace
//! file: the box can write the workspace, so a token found there could be
//! one the box planted to learn where the broker sends it. A token is lent
//! only for a registry the workspace or home configuration pins over HTTPS
//! on the default port, and only under the path its `.npmrc` line names. A
//! value that refers to an environment variable is skipped; the resident
//! does not expand it. Installs from a public registry need no token, so a
//! registry with none stays the tunnel it was.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use guard_contracts::CredentialFamilyV1;
use guard_egress_broker::discover::read_capped;
use guard_egress_broker::{Host, Lent};
use zeroize::Zeroizing;

use crate::guard_store_egress_credentials::plain_host_name;

const MAX_REGISTRIES: usize = 8;

/// Lend the home `.npmrc` token for each pinned registry into `lent`. A host
/// another family already lends for keeps that credential.
pub(crate) fn lend(registries: &[String], home: &Path, lent: &mut BTreeMap<Host, Lent>) {
    let Some(text) = read_capped(&home.join(".npmrc")) else {
        return;
    };
    let tokens = tokens(&text);
    for (host, prefix, token) in chosen(registries, &tokens) {
        let Some(parsed) = Host::parse(&host) else {
            continue;
        };
        if lent.contains_key(&parsed) {
            continue;
        }
        let credential = Lent::token(CredentialFamilyV1::PackageRegistry, token.to_string())
            .and_then(|credential| credential.under(&prefix));
        if let Some(credential) = credential {
            lent.insert(parsed, credential);
        }
    }
}

/// `//host/path/:_authToken=value` lines: host, path and value.
fn tokens(text: &str) -> Vec<(String, String, Zeroizing<String>)> {
    let mut found = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with(['#', ';']) {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let Some(key) = name
            .trim()
            .strip_prefix("//")
            .and_then(|key| key.strip_suffix(":_authToken"))
        else {
            continue;
        };
        let Some((host, path)) = key.split_once('/') else {
            continue;
        };
        let host = host.to_ascii_lowercase();
        let path = format!("/{path}");
        let value = unquote(value);
        if !plain_host_name(&host) || !path.ends_with('/') || value.contains("${") {
            continue;
        }
        found.push((host, path, Zeroizing::new(value.to_owned())));
    }
    found
}

/// For each pinned HTTPS registry, the most specific token whose path holds
/// the registry's path. A host whose registries choose different tokens
/// lends none: the broker holds one credential per host.
fn chosen(
    registries: &[String],
    tokens: &[(String, String, Zeroizing<String>)],
) -> Vec<(String, String, Zeroizing<String>)> {
    let mut by_host: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    for registry in registries.iter().take(MAX_REGISTRIES * 4) {
        let Some((host, path)) = registry_path(registry) else {
            continue;
        };
        let best = tokens
            .iter()
            .enumerate()
            .filter(|(_, (token_host, prefix, _))| *token_host == host && path.starts_with(prefix))
            .max_by_key(|(_, (_, prefix, _))| prefix.len())
            .map(|(index, _)| index);
        if let Some(index) = best {
            by_host.entry(host).or_default().insert(index);
        }
    }
    by_host
        .into_iter()
        .filter_map(|(host, picks)| {
            let mut picks = picks.into_iter();
            let index = picks.next()?;
            let (_, prefix, token) = &tokens[index];
            let same = picks.all(|other| tokens[other].2 == *token && tokens[other].1 == *prefix);
            same.then(|| (host, prefix.clone(), token.clone()))
        })
        .take(MAX_REGISTRIES)
        .collect()
}

/// The host and path, ending in `/`, of an `https://` registry URL on the
/// default port with no credential in it.
fn registry_path(registry: &str) -> Option<(String, String)> {
    let url = url::Url::parse(registry.trim()).ok()?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
    {
        return None;
    }
    let url::Host::Domain(host) = url.host()? else {
        return None;
    };
    let mut path = url.path().to_owned();
    if !path.ends_with('/') {
        path.push('/');
    }
    Some((host.to_ascii_lowercase(), path))
}

fn unquote(value: &str) -> &str {
    let value = value.trim();
    for quote in ['"', '\''] {
        if let Some(inner) = value
            .strip_prefix(quote)
            .and_then(|rest| rest.strip_suffix(quote))
        {
            return inner;
        }
    }
    value
}

#[cfg(test)]
#[path = "guard_store_egress_registry_tests.rs"]
mod tests;
