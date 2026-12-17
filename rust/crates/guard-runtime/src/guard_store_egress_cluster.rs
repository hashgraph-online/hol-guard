//! The person's cluster client configuration (GSB-T221).
//!
//! Only the home folder's `.kube/config` is read: never a workspace file, and
//! never the file an environment variable names, since the box can choose
//! both. The current context lends a static token or an inline client
//! certificate, and only to a server named by host name and verified against
//! the inline cluster authority. A context that runs a process for its
//! credential, names a file for any part of it, acts as another user, skips
//! verification or goes through a proxy lends nothing.

use std::path::Path;

use base64::{engine::general_purpose::STANDARD, Engine};
use guard_contracts::CredentialFamilyV1;
use guard_egress_broker::discover::read_capped;
use guard_egress_broker::{Cluster, ClusterAuthentication, Credentials, Destination};
use zeroize::Zeroizing;

use crate::pyjson::PyVal;

const CONFIG_FILE: &str = ".kube/config";

/// Keys that hand the credential, the authority or the connection to
/// something the broker cannot check, in a cluster, user or context entry.
const REFUSED: &[&str] = &[
    "exec",
    "auth-provider",
    "tokenFile",
    "client-certificate",
    "client-key",
    "certificate-authority",
    "insecure-skip-tls-verify",
    "tls-server-name",
    "proxy-url",
    "username",
    "password",
    "as",
    "as-uid",
    "as-groups",
    "as-user-extra",
];

/// Add the cloud key pair, the cluster credential, the database password
/// and the container engine the session's families ask for to
/// `credentials`.
pub(crate) fn lend_tools(
    credentials: Credentials,
    families: &std::collections::BTreeSet<CredentialFamilyV1>,
    home: &Path,
    workspace: &Path,
) -> Credentials {
    let credentials = match families
        .contains(&CredentialFamilyV1::CloudCli)
        .then(|| crate::guard_store_egress_cloud::lend(home))
        .flatten()
    {
        Some(cloud) => credentials.with_cloud(cloud),
        None => credentials,
    };
    let credentials = match families
        .contains(&CredentialFamilyV1::ClusterApi)
        .then(|| lend(home))
        .flatten()
    {
        Some(cluster) => credentials.with_cluster(cluster),
        None => credentials,
    };
    let credentials = match families
        .contains(&CredentialFamilyV1::RemoteDatabase)
        .then(|| crate::guard_store_egress_database::lend(home))
        .flatten()
    {
        Some(database) => credentials.with_database(database),
        None => credentials,
    };
    match families
        .contains(&CredentialFamilyV1::ContainerEngine)
        .then(|| crate::guard_store_egress_container::lend(home, workspace))
        .flatten()
    {
        Some(engine) => credentials.with_container(engine),
        None => credentials,
    }
}

/// The cluster the current context names, when it can be lent safely.
pub(crate) fn lend(home: &Path) -> Option<Cluster> {
    let text = Zeroizing::new(read_capped(&home.join(CONFIG_FILE))?);
    from_text(&text)
}

/// The namespace a parsed configuration's current context selects, when it
/// is a plain name, so the box's client reads the same namespace by default.
fn namespace_of(document: &PyVal) -> Option<String> {
    let current = document.get("current-context")?.as_str()?;
    let context = entry(document, "contexts", current, "context")?;
    let namespace = context.get("namespace")?.as_str()?;
    plain_namespace(namespace).then(|| namespace.to_owned())
}

/// A namespace name as the cluster accepts one: a lowercase DNS label.
pub(crate) fn plain_namespace(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

pub(crate) fn from_text(text: &str) -> Option<Cluster> {
    let document = crate::hermes_yaml::load(text).ok()?.ok()?;
    let current = document.get("current-context")?.as_str()?;
    let context = entry(&document, "contexts", current, "context")?;
    let cluster = entry(
        &document,
        "clusters",
        context.get("cluster")?.as_str()?,
        "cluster",
    )?;
    let user = entry(&document, "users", context.get("user")?.as_str()?, "user")?;
    for part in [context, cluster, user] {
        if part
            .as_dict()?
            .iter()
            .any(|(key, _)| REFUSED.contains(&key.as_str()))
        {
            return None;
        }
    }
    let destination = server(cluster.get("server")?.as_str()?)?;
    let authority = decode(cluster.get("certificate-authority-data")?)?;
    let token = user
        .get("token")
        .map(|token| token.as_str().map(str::to_owned));
    let chain = user.get("client-certificate-data");
    let key = user.get("client-key-data");
    let authentication = match (token, chain, key) {
        (Some(token), None, None) => ClusterAuthentication::Token(token?),
        (None, Some(chain), Some(key)) => ClusterAuthentication::Certificate {
            chain_pem: decode(chain)?,
            key_pem: decode(key)?,
        },
        _ => return None,
    };
    // The namespace comes from this same document, so a context switch
    // between two reads can never pair one context's server with another's
    // namespace.
    Cluster::new(
        &destination.host.to_string(),
        destination.port,
        &authority,
        authentication,
    )
    .map(|cluster| cluster.with_namespace(namespace_of(&document)))
}

/// The `name`d entry of the `list` key, unwrapped to its `field` map.
fn entry<'a>(document: &'a PyVal, list: &str, name: &str, field: &str) -> Option<&'a PyVal> {
    let mut named = document
        .get(list)?
        .as_list()?
        .iter()
        .filter(|item| item.get("name").and_then(PyVal::as_str) == Some(name));
    let found = named.next()?;
    // Two entries of one name leave which one the client uses unclear.
    if named.next().is_some() {
        return None;
    }
    found.get(field).filter(|value| value.as_dict().is_some())
}

/// `https://host[:port]` with no path, user part, query or fragment.
fn server(url: &str) -> Option<Destination> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains(['/', '@', '?', '#']) {
        return None;
    }
    Destination::parse_authority(authority)
        .or_else(|| Destination::parse_authority(&format!("{authority}:443")))
}

fn decode(value: &PyVal) -> Option<Zeroizing<Vec<u8>>> {
    let text = value.as_str()?;
    let bytes = STANDARD.decode(text.trim()).ok()?;
    Some(Zeroizing::new(bytes))
}

#[cfg(test)]
#[path = "guard_store_egress_cluster_tests.rs"]
mod tests;
