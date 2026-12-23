//! Rewrites the browser's discovery answers (`/json/version`, `/json/list`) so every socket URL a
//! driver learns points back at the relay, under the listener capability.
//!
//! Only the path of an upstream socket URL is kept. The relay always connects to its one
//! configured upstream, so a host the browser advertises is never dialled. A socket URL the relay
//! cannot serve is removed, so a driver cannot learn a way around the relay from it. Front-end
//! URLs are removed too: they embed the upstream address and the relay does not serve them.

use serde_json::{Map, Value};

use crate::capability::{socket_path, Capability};

/// Largest discovery body the relay reads.
pub const MAX_DISCOVERY_BYTES: usize = 1024 * 1024;

const SOCKET_FIELD: &str = "webSocketDebuggerUrl";
const FRONT_END_FIELDS: [&str; 2] = ["devtoolsFrontendUrl", "devtoolsFrontendUrlCompat"];

/// Which discovery answer a body is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryKind {
    Version,
    List,
}

/// Why a discovery body was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryError {
    TooLarge,
    NotJson,
    /// `/json/version` that is not an object, or `/json/list` that is not an array of objects.
    UnexpectedShape,
}

/// Rewrites a discovery body for a driver that reaches the relay at `listen` (`host:port`).
pub fn rewrite(
    body: &[u8],
    kind: DiscoveryKind,
    listen: &str,
    capability: &Capability,
) -> Result<Vec<u8>, DiscoveryError> {
    if body.len() > MAX_DISCOVERY_BYTES {
        return Err(DiscoveryError::TooLarge);
    }
    let mut value: Value = serde_json::from_slice(body).map_err(|_| DiscoveryError::NotJson)?;
    let base = format!("ws://{listen}{}", capability.prefix());
    match (kind, &mut value) {
        (DiscoveryKind::Version, Value::Object(entry)) => rewrite_entry(entry, &base),
        (DiscoveryKind::List, Value::Array(entries)) => {
            for entry in entries {
                let Value::Object(entry) = entry else {
                    return Err(DiscoveryError::UnexpectedShape);
                };
                rewrite_entry(entry, &base);
            }
        }
        _ => return Err(DiscoveryError::UnexpectedShape),
    }
    serde_json::to_vec(&value).map_err(|_| DiscoveryError::NotJson)
}

fn rewrite_entry(entry: &mut Map<String, Value>, base: &str) {
    for field in FRONT_END_FIELDS {
        entry.remove(field);
    }
    let path = entry
        .get(SOCKET_FIELD)
        .and_then(Value::as_str)
        .and_then(upstream_path)
        .map(str::to_owned);
    match path {
        Some(path) => {
            entry.insert(
                SOCKET_FIELD.to_owned(),
                Value::String(format!("{base}{path}")),
            );
        }
        None => {
            entry.remove(SOCKET_FIELD);
        }
    }
}

/// The path of a `ws://` or `wss://` socket URL, when the relay serves it.
fn upstream_path(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("ws://")
        .or_else(|| url.strip_prefix("wss://"))?;
    let path = &rest[rest.find('/')?..];
    socket_path(path).then_some(path)
}
