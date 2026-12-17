//! The registry an image pull or a registry lookup makes the engine reach
//! (GSB-T223).
//!
//! The engine fetches an image from the registry its name carries, over its
//! own network, so the box would choose the host and could encode workspace
//! data in the name. The broker reads that host and lets the request on only
//! to the default registry or to a host the session already pins.

use super::{decoded, Decision};

/// The default registry an image name without a host refers to.
pub const DEFAULT_REGISTRY: &str = "docker.io";

/// The registry a pull's `fromImage` names. Held when the query does not
/// name exactly one image the broker can read.
pub(super) fn pull(query: &str) -> Decision {
    if query.contains(';') {
        return Decision::Held("container.unreadable");
    }
    let mut images = Vec::new();
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let Some(key) = decoded(key) else {
            return Decision::Held("container.unreadable");
        };
        if key.eq_ignore_ascii_case("fromImage") {
            images.push(value);
        }
    }
    match images.as_slice() {
        [image] => lookup(&decoded(image).unwrap_or_default()),
        _ => Decision::Held("container.unreadable"),
    }
}

/// The registry a `/distribution/{name}/json` lookup names.
pub(super) fn distribution(parts: &[&str]) -> Decision {
    match parts {
        ["distribution", name @ .., "json"] if !name.is_empty() => {
            let name: Option<Vec<String>> = name.iter().map(|part| decoded(part)).collect();
            lookup(&name.map(|name| name.join("/")).unwrap_or_default())
        }
        _ => Decision::Held("container.unknown"),
    }
}

fn lookup(reference: &str) -> Decision {
    match registry(reference) {
        Some(host) => Decision::Registry(host),
        None => Decision::Held("container.unreadable"),
    }
}

/// The registry host of an image reference, lower-cased and without a
/// port. `None` when the reference holds anything an image name cannot.
pub fn registry(reference: &str) -> Option<String> {
    let readable = !reference.is_empty()
        && reference.len() <= 512
        && reference
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-/:@".contains(&byte));
    if !readable || reference.starts_with('/') {
        return None;
    }
    let Some((first, _)) = reference.split_once('/') else {
        return Some(DEFAULT_REGISTRY.to_owned());
    };
    // The engine reads the first segment as a host when it has a dot, a
    // port or an uppercase letter, or is `localhost`; a namespace is always
    // lowercase.
    let host_like = first.contains('.')
        || first.contains(':')
        || first == "localhost"
        || first.bytes().any(|byte| byte.is_ascii_uppercase());
    if !host_like {
        return Some(DEFAULT_REGISTRY.to_owned());
    }
    let host = first.split(':').next().unwrap_or("");
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// Whether `host` is the default registry, under any of its names.
pub fn default_registry(host: &str) -> bool {
    matches!(
        host,
        DEFAULT_REGISTRY | "index.docker.io" | "registry-1.docker.io"
    )
}

#[cfg(test)]
#[path = "container_policy_registry_tests.rs"]
mod tests;
