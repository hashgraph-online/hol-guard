//! Runners that ship their native executable in a per-platform package.
//!
//! `esbuild` publishes its binary as `@esbuild/<os>-<cpu>` and lists every
//! platform package in its own `optionalDependencies` at the exact release it
//! was built with. Bun links `node_modules/.bin/esbuild` straight to that
//! platform binary, so the executable sits outside `node_modules/esbuild`
//! even though nothing outside the pinned install runs. The binary is accepted
//! only when the runner's installed manifest pins that platform package to one
//! exact version and the package installed beside it is that version.

use std::path::Path;

use serde_json::Value;

use super::{linked_install, read_json_object};

/// Whether `executable`, already canonical, belongs to a platform package that
/// the canonical `package_root`'s installed manifest pins as an exact optional
/// dependency, installed in `node_modules` or linked from another install.
pub(super) fn pinned_platform_binary(
    node_modules: &Path,
    package_root: &Path,
    executable: &Path,
) -> bool {
    let Some(manifest) = read_json_object(&package_root.join("package.json")) else {
        return false;
    };
    let Some(optional) = manifest
        .get("optionalDependencies")
        .and_then(Value::as_object)
    else {
        return false;
    };
    optional.iter().any(|(name, pinned)| {
        pinned.as_str().is_some_and(|pinned| {
            exact_version(pinned) && installed_at(node_modules, name, pinned, executable)
        })
    })
}

/// A single complete release such as `0.28.1`, `1.0.0-rc.2` or
/// `1.0.0+build.5`: three numeric components with optional prerelease and
/// build identifiers. Never a range, wildcard, tag, path or URL.
fn exact_version(version: &str) -> bool {
    let (rest, build) = match version.split_once('+') {
        Some((rest, build)) => (rest, Some(build)),
        None => (version, None),
    };
    let (core, prerelease) = match rest.split_once('-') {
        Some((core, prerelease)) => (core, Some(prerelease)),
        None => (rest, None),
    };
    let numeric = |part: &str| {
        !part.is_empty()
            && part.chars().all(|character| character.is_ascii_digit())
            && (part == "0" || !part.starts_with('0'))
    };
    let identifiers = |text: &str| {
        text.split('.').all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '-')
        })
    };
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|part| numeric(part))
        && prerelease.is_none_or(identifiers)
        && build.is_none_or(identifiers)
}

/// A registry package name: one plain component, or `@scope/name`.
fn package_name(name: &str) -> bool {
    let plain = |part: &str| {
        !part.is_empty()
            && part.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
            })
            && !part.starts_with('.')
    };
    match name.split_once('/') {
        None => plain(name),
        Some((scope, rest)) => scope.strip_prefix('@').is_some_and(plain) && plain(rest),
    }
}

fn installed_at(node_modules: &Path, name: &str, pinned: &str, executable: &Path) -> bool {
    if !package_name(name) {
        return false;
    }
    let Ok(root) = std::fs::canonicalize(node_modules.join(name)) else {
        return false;
    };
    if !(root.starts_with(node_modules) || linked_install(&root, name))
        || !executable.starts_with(&root)
    {
        return false;
    }
    read_json_object(&root.join("package.json")).is_some_and(|installed| {
        installed.get("name").and_then(Value::as_str) == Some(name)
            && installed.get("version").and_then(Value::as_str) == Some(pinned)
    })
}
