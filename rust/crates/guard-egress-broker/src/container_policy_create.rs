//! The container create screen (GSB-T223): what a new container may reach
//! on the host.

use serde_json::{Map, Value};

use super::{empty, labelled, Decision, Kind};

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

pub(super) fn create(
    mut spec: Map<String, Value>,
    session: &str,
    inside: &dyn Fn(&str) -> bool,
) -> Decision {
    let mut owned = Vec::new();
    let mut host = match spec.remove("HostConfig") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(map)) => map,
        Some(_) => return Decision::Held("container.unreadable"),
    };
    if let Err(class) = screen_host(&mut host, inside, &mut owned)
        .and_then(|()| endpoints(spec.get("NetworkingConfig"), &mut owned))
    {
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
    restart_and_logs(host)?;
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
    loopback_ports(host)?;
    network_mode(
        host.get("NetworkMode")
            .map_or(Some(""), Value::as_str)
            .ok_or("container.unreadable")?,
        owned,
    )
}

/// The engine restarts a container on its own and mounts its binds again
/// without the start-time recheck, so a container is restarted only through
/// the broker. A log driver other than the local ones sends output from the
/// engine to an address it names, past the broker, so only those are kept.
fn restart_and_logs(host: &Map<String, Value>) -> Result<(), &'static str> {
    if let Some(policy) = host.get("RestartPolicy").filter(|value| !value.is_null()) {
        let policy = policy.as_object().ok_or("container.unreadable")?;
        match policy.get("Name") {
            None | Some(Value::Null) => {}
            Some(Value::String(name)) if name.is_empty() || name == "no" => {}
            Some(_) => return Err("container.restart"),
        }
    }
    if let Some(logs) = host.get("LogConfig").filter(|value| !value.is_null()) {
        let logs = logs.as_object().ok_or("container.unreadable")?;
        match logs.get("Type") {
            None | Some(Value::Null) => {}
            Some(Value::String(kind)) if matches!(kind.as_str(), "" | "json-file" | "local") => {}
            Some(_) => return Err("container.log_driver"),
        }
        if !empty(logs.get("Config")) {
            return Err("container.log_driver");
        }
    }
    Ok(())
}

/// A network the container joins. The engine's default network routes
/// straight out, past the broker, so a container joins none or one of the
/// session's own networks, which are made with no route out.
fn network_mode(mode: &str, owned: &mut Vec<(Kind, String)>) -> Result<(), &'static str> {
    match mode {
        "none" => Ok(()),
        "" | "default" | "bridge" => Err("container.network_egress"),
        "host" => Err("container.host_namespace"),
        mode if mode.starts_with("container:") => Err("container.host_namespace"),
        network if engine_name(network) => {
            owned.push((Kind::Network, network.to_owned()));
            Ok(())
        }
        _ => Err("container.unreadable"),
    }
}

/// Whether a volume or network name is one the engine would make, a letter
/// or digit and then letters, digits, `_`, `.` or `-`: the
/// broker puts it into the path of its own engine requests, so a space, a
/// slash or a line break is refused rather than carried there.
pub(super) fn engine_name(name: &str) -> bool {
    name.as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Every network the create body attaches beside the network mode.
fn endpoints(config: Option<&Value>, owned: &mut Vec<(Kind, String)>) -> Result<(), &'static str> {
    let Some(config) = config.filter(|config| !config.is_null()) else {
        return Ok(());
    };
    let config = config.as_object().ok_or("container.unreadable")?;
    match config.get("EndpointsConfig") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Object(networks)) => networks
            .keys()
            .try_for_each(|network| network_mode(network, owned)),
        Some(_) => Err("container.unreadable"),
    }
}

/// Whether the engine's answer for a container shows every bind source
/// still within the roots. Read when the container starts, since the engine
/// resolves each source again then.
pub fn mounts_inside(inspect: &Value, inside: &dyn Fn(&str) -> bool) -> bool {
    let Some(host) = inspect.get("HostConfig").and_then(Value::as_object) else {
        return false;
    };
    let mut owned = Vec::new();
    let binds = strings(host.get("Binds")).and_then(|binds| {
        binds.iter().try_for_each(|bind| {
            mount_source(bind.split(':').next().unwrap_or(""), inside, &mut owned)
        })
    });
    let mounts = match host.get("Mounts") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Array(mounts)) => mounts
            .iter()
            .try_for_each(|mount| screen_mount(mount, inside, &mut owned)),
        Some(_) => Err("container.unreadable"),
    };
    binds.is_ok() && mounts.is_ok()
}

/// Field names the screens read. The engine matches a body's field names
/// without case, so any other spelling of one of these is refused.
const SCREENED: &[&str] = &[
    "HostConfig",
    "Privileged",
    "Labels",
    "NetworkMode",
    "NetworkingConfig",
    "EndpointsConfig",
    "Binds",
    "Mounts",
    "Source",
    "Type",
    "BindOptions",
    "Propagation",
    "VolumeOptions",
    "DriverConfig",
    "Runtime",
    "SecurityOpt",
    "Sysctls",
    "PortBindings",
    "HostIp",
    "MaskedPaths",
    "ReadonlyPaths",
    "PidMode",
    "IpcMode",
    "UTSMode",
    "UsernsMode",
    "CgroupnsMode",
    "Devices",
    "DeviceRequests",
    "DeviceCgroupRules",
    "CapAdd",
    "VolumesFrom",
    "CgroupParent",
    "PublishAllPorts",
    "VolumeDriver",
    "Driver",
    "ConfigFrom",
    "Options",
    "ConfigOnly",
    "DriverOpts",
    "ClusterVolumeSpec",
    "Internal",
    "Name",
    "RestartPolicy",
    "LogConfig",
    "Config",
];

/// Fields whose keys are the person's data, such as label names, rather
/// than field names.
const DATA_MAPS: &[&str] = &[
    "Labels",
    "Sysctls",
    "PortBindings",
    "ExposedPorts",
    "Volumes",
    "EndpointsConfig",
    "DriverOpts",
    "Options",
    "StorageOpt",
    "Tmpfs",
];

/// Whether a body spells a field name the engine would read as a screened
/// field another way, or names a field outside ASCII, which the engine's
/// case folding could match to one.
pub(super) fn aliased(value: &Value, data: bool) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, value)| {
            let alias = !data
                && (!key.is_ascii()
                    || SCREENED
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(key) && name != key));
            alias || aliased(value, !data && DATA_MAPS.contains(&key.as_str()))
        }),
        Value::Array(items) => items.iter().any(|item| aliased(item, false)),
        _ => false,
    }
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
    if !engine_name(source) {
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
