//! The host-trigger catalog (GSB-T140): repository files, workspace files
//! and configuration keys that host tools act on without being asked. The
//! data is `host_triggers.v1.json` beside this file, validated by
//! `contracts/effects/host-triggers.v1.schema.json`. The box profile and the
//! Linux overlay compile their host-trigger denials from it, so adding a
//! surface is a data change.
//!
//! The catalog is built into the binary. When it does not parse, every
//! accessor answers `None` and callers refuse to build a box profile rather
//! than run one without these denials.

use std::sync::OnceLock;

use serde::Deserialize;

const SOURCE: &str = include_str!("host_triggers.v1.json");
const SCHEMA_VERSION: &str = "guard.host-triggers.v1";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Catalog {
    schema_version: String,
    #[allow(dead_code)]
    comment: String,
    surfaces: Vec<Surface>,
    upstream_keys: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Surface {
    id: String,
    #[allow(dead_code)]
    summary: String,
    #[serde(default)]
    git_directory: Vec<String>,
    #[serde(default)]
    workspace_files: Vec<String>,
    #[serde(default)]
    workspace_directories: Vec<String>,
    #[serde(default)]
    config_keys: Vec<String>,
}

/// The catalog, or `None` when the built-in copy is malformed.
fn catalog() -> Option<&'static Catalog> {
    static CATALOG: OnceLock<Option<Catalog>> = OnceLock::new();
    CATALOG.get_or_init(|| parse(SOURCE)).as_ref()
}

fn parse(source: &str) -> Option<Catalog> {
    let catalog: Catalog = serde_json::from_str(source).ok()?;
    if catalog.schema_version != SCHEMA_VERSION || catalog.surfaces.is_empty() {
        return None;
    }
    for (index, surface) in catalog.surfaces.iter().enumerate() {
        let unnamed = surface.git_directory.is_empty()
            && surface.workspace_files.is_empty()
            && surface.workspace_directories.is_empty();
        let repeated = catalog.surfaces[..index]
            .iter()
            .any(|other| other.id == surface.id);
        if surface.id.is_empty() || unnamed || repeated {
            return None;
        }
    }
    let names = catalog.surfaces.iter().flat_map(|surface| {
        surface
            .git_directory
            .iter()
            .chain(&surface.workspace_files)
            .chain(&surface.workspace_directories)
    });
    for name in names {
        if !relative_name(name) {
            return None;
        }
    }
    for key in catalog
        .surfaces
        .iter()
        .flat_map(|surface| &surface.config_keys)
        .chain(&catalog.upstream_keys)
    {
        if !config_key_pattern(key) {
            return None;
        }
    }
    Some(catalog)
}

/// A relative path of plain segments: no `.` or `..`, no empty segment, no
/// leading separator, and only characters the profile regex escapes plainly.
fn relative_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

/// `section.key` or `section.subsection.key`, where a subsection or key may
/// be `*`.
fn config_key_pattern(key: &str) -> bool {
    let parts: Vec<&str> = key.split('.').collect();
    (2..=3).contains(&parts.len())
        && parts[0]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && parts[0]
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic())
        && parts[1..].iter().all(|part| {
            *part == "*"
                || (!part.is_empty()
                    && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        })
}

fn collect(select: impl Fn(&Surface) -> &[String]) -> Option<Vec<&'static str>> {
    let mut names: Vec<&'static str> = Vec::new();
    for surface in &catalog()?.surfaces {
        for name in select(surface) {
            if !names.contains(&name.as_str()) {
                names.push(name.as_str());
            }
        }
    }
    Some(names)
}

/// Paths relative to a Git directory (`config`, `hooks`, `objects/info`).
pub(crate) fn git_directory_entries() -> Option<Vec<&'static str>> {
    collect(|surface| &surface.git_directory)
}

/// File names denied at any depth of the workspace (`.gitattributes`).
pub(crate) fn workspace_files() -> Option<Vec<&'static str>> {
    collect(|surface| &surface.workspace_files)
}

/// Directories denied, with everything below them, at any depth of the
/// workspace (`.vscode`, `.hg`).
pub(crate) fn workspace_directories() -> Option<Vec<&'static str>> {
    collect(|surface| &surface.workspace_directories)
}

#[cfg(test)]
#[path = "host_trigger_catalog_tests.rs"]
mod tests;
