//! What a box may ask of the person's container engine (GSB-T223).
//!
//! The engine runs as the person, or as the system's administrator, so every
//! request a box sends it acts on the host. The broker reads each request
//! before passing it on: reads pass, work on what this session created
//! passes once the engine confirms the session's label on it, and a request
//! that would reach past the workspace is held. Held means the broker answers
//! the box itself and the engine never sees the request.
//!
//! This module only decides. It touches no socket and no file: the caller
//! supplies the test for whether a host path lies within the session's roots,
//! and checks ownership with the engine.

use serde_json::{Map, Value};

#[path = "container_policy_registry.rs"]
mod registry;
#[path = "container_policy_create.rs"]
mod screen;
#[path = "container_policy_unique.rs"]
mod unique;
pub use registry::default_registry;
use screen::create;
pub use screen::mounts_inside;

/// The label the broker puts on every container, volume and network a
/// session creates. Its value is the session identifier.
pub const SESSION_LABEL: &str = "org.hol.guard.session";

/// Largest request body the broker reads. Engine requests that carry
/// configuration are small; image and archive uploads are not lent.
pub const MAX_BODY: usize = 1024 * 1024;

/// An object the engine holds that a request names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Container,
    Volume,
    Network,
    /// An exec instance, which belongs to the session when the container it
    /// runs in does.
    Exec,
}

/// What the broker does with one request.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Pass the request on unchanged.
    Pass,
    /// Pass it on only when the engine shows the session's label on the
    /// named object.
    Owned(Kind, String),
    /// Pass it on with this body. Each named object must carry the session's
    /// label; a named volume the engine does not hold yet is created with it.
    Create {
        body: Vec<u8>,
        owned: Vec<(Kind, String)>,
    },
    /// Start the session's container, once every bind source it names
    /// still resolves within the roots: the engine resolves them again when
    /// it mounts them, so a path the box replaced after the create is
    /// caught here.
    Start(String),
    /// Pass it on only when this registry host is the default registry or
    /// one the session pins: the engine reaches it over its own network.
    Registry(String),
    /// Answer the box with a refusal naming this class.
    Held(&'static str),
}

/// The request's path with any `/vX.Y` version prefix and query removed,
/// and the query.
pub fn split_target(target: &str) -> Option<(&str, &str)> {
    if !target.starts_with('/') {
        return None;
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let path = match path.strip_prefix("/v") {
        Some(rest) => {
            let (version, rest) = rest.split_once('/').unwrap_or((rest, ""));
            let numeric = version
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
            if numeric && rest.is_empty() {
                "/"
            } else if numeric {
                &path[path.len() - rest.len() - 1..]
            } else {
                path
            }
        }
        None => path,
    };
    // A path that climbs or that the engine would decode into another one
    // is never read as the path it spells.
    if path.contains("..") || path.contains('%') || path.contains("//") || path.contains('\\') {
        return None;
    }
    Some((path, query))
}

/// Decide `method` on `target` with `body`. `inside` says whether an
/// absolute host path lies within the session's roots.
pub fn decide(
    method: &str,
    target: &str,
    body: &[u8],
    session: &str,
    inside: &dyn Fn(&str) -> bool,
) -> Decision {
    let Some((path, query)) = split_target(target) else {
        return Decision::Held("container.unreadable");
    };
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match method {
        "GET" | "HEAD" => read(&parts),
        "POST" => post(&parts, query, body, session, inside),
        "DELETE" => match parts.as_slice() {
            ["containers", id] => owned(Kind::Container, id),
            ["volumes", name] => owned(Kind::Volume, name),
            ["networks", id] => owned(Kind::Network, id),
            ["images", ..] => Decision::Held("container.image_remove"),
            _ => Decision::Held("container.unknown"),
        },
        "PUT" => match parts.as_slice() {
            ["containers", id, "archive"] => owned(Kind::Container, id),
            _ => Decision::Held("container.unknown"),
        },
        _ => Decision::Held("container.unknown"),
    }
}

fn owned(kind: Kind, id: &str) -> Decision {
    if id.is_empty() {
        return Decision::Held("container.unreadable");
    }
    Decision::Owned(kind, id.to_owned())
}

fn read(parts: &[&str]) -> Decision {
    match parts {
        ["_ping"] | ["version"] | ["info"] | ["events"] | ["system", "df"] => Decision::Pass,
        ["containers", "json"] | ["networks"] | ["volumes"] => Decision::Pass,
        ["distribution", ..] => registry::distribution(parts),
        // A search makes the engine query the registry its term names, a
        // host the box would choose, so it is never passed.
        ["images", "search"] => Decision::Held("container.unknown"),
        // An export hands the box the layers of any image the engine holds,
        // the person's own private images included.
        ["images", "get"] | ["images", .., "get"] => Decision::Held("container.image_export"),
        ["images", ..] => Decision::Pass,
        ["networks", _] | ["volumes", _] | ["exec", _, "json"] => Decision::Pass,
        ["containers", id, ..] => owned(Kind::Container, id),
        _ => Decision::Held("container.unknown"),
    }
}

fn post(
    parts: &[&str],
    query: &str,
    body: &[u8],
    session: &str,
    inside: &dyn Fn(&str) -> bool,
) -> Decision {
    match parts {
        ["containers", "create"] => match object(body) {
            Some(spec) => create(spec, session, inside),
            None => Decision::Held("container.unreadable"),
        },
        ["containers", "prune"] | ["volumes", "prune"] | ["networks", "prune"] => {
            Decision::Held("container.prune")
        }
        ["images", "prune"] => Decision::Held("container.prune"),
        ["containers", id, "exec"] => match object(body) {
            Some(spec) if spec.get("Privileged").and_then(Value::as_bool) == Some(true) => {
                Decision::Held("container.privileged")
            }
            Some(_) => owned(Kind::Container, id),
            None => Decision::Held("container.unreadable"),
        },
        ["containers", id, "start" | "restart"] if !id.is_empty() => {
            Decision::Start((*id).to_owned())
        }
        ["containers", id, "stop" | "kill" | "wait" | "pause" | "unpause" | "resize" | "attach" | "rename"] => {
            owned(Kind::Container, id)
        }
        ["containers", _, _] => Decision::Held("container.unknown"),
        // An exec another client made is not the session's to run.
        ["exec", id, "start" | "resize"] => owned(Kind::Exec, id),
        ["images", "create"] => {
            // The engine reads `fromImage` and `fromSrc` from a form body
            // before the query, so only a bodyless request is screened by
            // its query. The engine's own client sends none.
            if !body.is_empty() {
                Decision::Held("container.unreadable")
            } else if query_names(query, "fromSrc") != Some(false) {
                // `fromSrc` makes the engine fetch or read an archive itself.
                Decision::Held("container.image_import")
            } else {
                registry::pull(query)
            }
        }
        // A tag moves a name the person's own work may pull or run onto
        // another image, so it is held like a push or a removal.
        ["images", .., "tag"] => Decision::Held("container.image_tag"),
        ["images", .., "push"] => Decision::Held("container.image_push"),
        ["build"] | ["build", ..] | ["session"] | ["grpc"] => Decision::Held("container.build"),
        ["networks", "create"] => match object(body) {
            Some(spec) => network(spec, session),
            None => Decision::Held("container.unreadable"),
        },
        ["volumes", "create"] => match object(body) {
            Some(spec) => volume(spec, session),
            None => Decision::Held("container.unreadable"),
        },
        _ => Decision::Held("container.unknown"),
    }
}

/// Whether the query names `name` the way the engine decodes it: keys are
/// percent-decoded and compared without case. `None` when a key does not
/// decode, or the query uses a separator the engine reads differently.
fn query_names(query: &str, name: &str) -> Option<bool> {
    if query.contains(';') {
        return None;
    }
    let mut found = false;
    for pair in query.split('&') {
        let key = pair.split_once('=').map_or(pair, |(key, _)| key);
        found |= decoded(key)?.eq_ignore_ascii_case(name);
    }
    Some(found)
}

fn decoded(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'%' => {
                let hex = std::str::from_utf8(bytes.get(at + 1..at + 3)?).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                at += 3;
            }
            b'+' => {
                out.push(b' ');
                at += 1;
            }
            byte => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn object(body: &[u8]) -> Option<Map<String, Value>> {
    if body.len() > MAX_BODY {
        return None;
    }
    // A key named twice is read by the engine one way and by this parser
    // another: the engine's decoder keeps `true` when a later `null`
    // follows it, where `Value` keeps the `null`. No client sends one.
    serde_json::from_slice::<unique::Unique>(body).ok()?;
    let value = serde_json::from_slice::<Value>(body).ok()?;
    // The engine matches field names without case, so a spelling the
    // broker does not read could carry a setting past it.
    if screen::aliased(&value, false) {
        return None;
    }
    match value {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

fn labelled(mut spec: Map<String, Value>, session: &str) -> Option<Vec<u8>> {
    let labels = spec
        .entry("Labels")
        .or_insert_with(|| Value::Object(Map::new()));
    if labels.is_null() {
        *labels = Value::Object(Map::new());
    }
    labels
        .as_object_mut()?
        .insert(SESSION_LABEL.to_owned(), Value::String(session.to_owned()));
    serde_json::to_vec(&spec).ok()
}

fn empty(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::Array(items)) => items.is_empty(),
        Some(Value::Object(map)) => map.is_empty(),
        Some(Value::String(text)) => text.is_empty(),
        Some(Value::Bool(flag)) => !flag,
        Some(Value::Number(_)) => false,
    }
}

fn network(mut spec: Map<String, Value>, session: &str) -> Decision {
    let driver = spec.get("Driver").and_then(Value::as_str).unwrap_or("");
    if !matches!(driver, "" | "bridge")
        || !empty(spec.get("ConfigFrom"))
        || !empty(spec.get("Options"))
        || spec.get("ConfigOnly").and_then(Value::as_bool) == Some(true)
    {
        return Decision::Held("container.network");
    }
    // A session network has no route out: the engine's traffic would not
    // pass the broker.
    spec.insert("Internal".to_owned(), Value::Bool(true));
    match labelled(spec, session) {
        Some(body) => Decision::Create {
            body,
            owned: Vec::new(),
        },
        None => Decision::Held("container.unreadable"),
    }
}

fn volume(spec: Map<String, Value>, session: &str) -> Decision {
    let driver = spec.get("Driver").and_then(Value::as_str).unwrap_or("");
    if !matches!(driver, "" | "local")
        || !empty(spec.get("DriverOpts"))
        || !empty(spec.get("ClusterVolumeSpec"))
    {
        return Decision::Held("container.volume");
    }
    match labelled(spec, session) {
        Some(body) => Decision::Create {
            body,
            owned: Vec::new(),
        },
        None => Decision::Held("container.unreadable"),
    }
}

#[cfg(test)]
#[path = "container_policy_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "container_policy_screen_tests.rs"]
mod screen_tests;
