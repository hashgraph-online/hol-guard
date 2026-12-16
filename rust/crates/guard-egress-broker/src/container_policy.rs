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
        ["images", ..] | ["distribution", ..] => Decision::Pass,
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
        ["containers", id, action] => match *action {
            "start" | "stop" | "restart" | "kill" | "wait" | "pause" | "unpause" | "resize"
            | "attach" | "rename" => owned(Kind::Container, id),
            _ => Decision::Held("container.unknown"),
        },
        ["exec", _, "start"] | ["exec", _, "resize"] => Decision::Pass,
        ["images", "create"] => {
            // `fromSrc` makes the engine fetch or read an archive itself.
            if query_names(query, "fromSrc") {
                Decision::Held("container.image_import")
            } else {
                Decision::Pass
            }
        }
        ["images", .., "tag"] => Decision::Pass,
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

fn query_names(query: &str, name: &str) -> bool {
    query
        .split('&')
        .any(|pair| pair.split_once('=').map_or(pair, |(key, _)| key) == name)
}

fn object(body: &[u8]) -> Option<Map<String, Value>> {
    if body.len() > MAX_BODY {
        return None;
    }
    match serde_json::from_slice::<Value>(body).ok()? {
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

fn network(spec: Map<String, Value>, session: &str) -> Decision {
    let driver = spec.get("Driver").and_then(Value::as_str).unwrap_or("");
    if !matches!(driver, "" | "bridge")
        || !empty(spec.get("ConfigFrom"))
        || !empty(spec.get("Options"))
        || spec.get("ConfigOnly").and_then(Value::as_bool) == Some(true)
    {
        return Decision::Held("container.network");
    }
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

/// Namespace settings that join the host's, or another container's.
const NAMESPACE_MODES: &[&str] = &[
    "PidMode",
    "IpcMode",
    "UTSMode",
    "UsernsMode",
    "CgroupnsMode",
];

/// Host settings a box never sets: each widens what the container reaches
/// on the host.
const HELD_SETTINGS: &[(&str, &str)] = &[
    ("Devices", "container.device"),
    ("DeviceRequests", "container.device"),
    ("DeviceCgroupRules", "container.device"),
    ("CapAdd", "container.capability"),
    ("VolumesFrom", "container.mount"),
    ("CgroupParent", "container.cgroup"),
    ("PublishAllPorts", "container.public_port"),
    ("VolumeDriver", "container.volume"),
];

fn create(mut spec: Map<String, Value>, session: &str, inside: &dyn Fn(&str) -> bool) -> Decision {
    let mut owned = Vec::new();
    let mut host = match spec.remove("HostConfig") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(map)) => map,
        Some(_) => return Decision::Held("container.unreadable"),
    };
    if let Err(class) = screen_host(&mut host, inside, &mut owned) {
        return Decision::Held(class);
    }
    // Volumes named in the container's own volume list are anonymous; they
    // carry no host path.
    spec.insert("HostConfig".to_owned(), Value::Object(host));
    match labelled(spec, session) {
        Some(body) => Decision::Create { body, owned },
        None => Decision::Held("container.unreadable"),
    }
}

fn screen_host(
    host: &mut Map<String, Value>,
    inside: &dyn Fn(&str) -> bool,
    owned: &mut Vec<(Kind, String)>,
) -> Result<(), &'static str> {
    if host.get("Privileged").and_then(Value::as_bool) == Some(true) {
        return Err("container.privileged");
    }
    for (name, class) in HELD_SETTINGS {
        if !empty(host.get(*name)) {
            return Err(class);
        }
    }
    // The engine masks parts of the host's kernel interface by default, and
    // any list here replaces those defaults: an empty one unmasks them all.
    for name in ["MaskedPaths", "ReadonlyPaths"] {
        if host.get(name).is_some_and(|value| !value.is_null()) {
            return Err("container.security");
        }
    }
    for name in NAMESPACE_MODES {
        let mode = host.get(*name).and_then(Value::as_str).unwrap_or("");
        if mode == "host" || mode.starts_with("container:") {
            return Err("container.host_namespace");
        }
    }
    match host
        .get("NetworkMode")
        .and_then(Value::as_str)
        .unwrap_or("")
    {
        "" | "default" | "bridge" | "none" => {}
        "host" => return Err("container.host_namespace"),
        mode if mode.starts_with("container:") => return Err("container.host_namespace"),
        network => owned.push((Kind::Network, network.to_owned())),
    }
    match host.get("Runtime").and_then(Value::as_str).unwrap_or("") {
        "" | "runc" => {}
        _ => return Err("container.runtime"),
    }
    for option in strings(host.get("SecurityOpt"))? {
        if !matches!(
            option,
            "no-new-privileges" | "no-new-privileges:true" | "no-new-privileges=true"
        ) {
            return Err("container.security");
        }
    }
    if let Some(sysctls) = host.get("Sysctls").and_then(Value::as_object) {
        if sysctls.keys().any(|key| !key.starts_with("net.")) {
            return Err("container.security");
        }
    }
    for bind in strings(host.get("Binds"))? {
        mount_source(bind.split(':').next().unwrap_or(""), inside, owned)?;
    }
    if let Some(mounts) = host.get("Mounts") {
        for mount in mounts.as_array().ok_or("container.unreadable")? {
            screen_mount(mount, inside, owned)?;
        }
    }
    loopback_ports(host)
}

fn strings(value: Option<&Value>) -> Result<Vec<&str>, &'static str> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().ok_or("container.unreadable"))
            .collect(),
        Some(_) => Err("container.unreadable"),
    }
}

/// A bind source must be an absolute path within the roots; anything else
/// names a volume, which must be the session's.
fn mount_source(
    source: &str,
    inside: &dyn Fn(&str) -> bool,
    owned: &mut Vec<(Kind, String)>,
) -> Result<(), &'static str> {
    if source.starts_with('/') {
        if source.split('/').any(|part| part == "..") || !inside(source) {
            return Err("container.mount");
        }
        return Ok(());
    }
    if source.is_empty()
        || !source
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err("container.mount");
    }
    owned.push((Kind::Volume, source.to_owned()));
    Ok(())
}

fn screen_mount(
    mount: &Value,
    inside: &dyn Fn(&str) -> bool,
    owned: &mut Vec<(Kind, String)>,
) -> Result<(), &'static str> {
    let mount = mount.as_object().ok_or("container.unreadable")?;
    let source = mount.get("Source").and_then(Value::as_str).unwrap_or("");
    match mount.get("Type").and_then(Value::as_str).unwrap_or("") {
        "bind" => {
            let propagation = mount
                .get("BindOptions")
                .and_then(|options| options.get("Propagation"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if !matches!(propagation, "" | "private" | "rprivate") {
                return Err("container.mount");
            }
            if !source.starts_with('/') {
                return Err("container.mount");
            }
            mount_source(source, inside, owned)
        }
        "volume" => {
            if !empty(
                mount
                    .get("VolumeOptions")
                    .and_then(|options| options.get("DriverConfig")),
            ) {
                return Err("container.volume");
            }
            if source.is_empty() {
                return Ok(());
            }
            if source.starts_with('/') {
                return Err("container.mount");
            }
            mount_source(source, inside, owned)
        }
        "tmpfs" => Ok(()),
        _ => Err("container.mount"),
    }
}

/// A published port listens on the loopback address alone. A binding that
/// names no address is given the loopback one; any other address is held.
fn loopback_ports(host: &mut Map<String, Value>) -> Result<(), &'static str> {
    let Some(bindings) = host.get_mut("PortBindings") else {
        return Ok(());
    };
    let Some(ports) = bindings.as_object_mut() else {
        return if bindings.is_null() {
            Ok(())
        } else {
            Err("container.unreadable")
        };
    };
    for list in ports.values_mut() {
        let Some(list) = list.as_array_mut() else {
            if list.is_null() {
                continue;
            }
            return Err("container.unreadable");
        };
        for binding in list {
            let binding = binding.as_object_mut().ok_or("container.unreadable")?;
            match binding.get("HostIp").and_then(Value::as_str).unwrap_or("") {
                "" => {
                    binding.insert("HostIp".to_owned(), Value::String("127.0.0.1".to_owned()));
                }
                "127.0.0.1" | "::1" => {}
                _ => return Err("container.public_port"),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "container_policy_tests.rs"]
mod tests;
