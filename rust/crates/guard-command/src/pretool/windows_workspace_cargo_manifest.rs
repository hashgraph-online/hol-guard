//! The manifests behind a contained `cargo build|check|test`.
//!
//! The lockfile alone cannot vouch for the build: a dependency added to a
//! manifest after the lockfile was written still has to come from a registry,
//! and the private copy has no registry. So every manifest the build reads
//! (the crate's own, the workspace that holds it, its members and its path
//! dependencies) must name only dependencies that live inside the root.
//! Anything this reading cannot establish keeps the review.
use std::collections::HashSet;
use std::path::{Path, PathBuf};

const MAX_MANIFESTS: usize = 256;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
// Cargo still reads the older underscore spellings.
const DEPENDENCY_TABLES: [&str; 5] = [
    "dependencies",
    "dev-dependencies",
    "build-dependencies",
    "dev_dependencies",
    "build_dependencies",
];

/// The lockfiles that decide what the build downloads. Under a Cargo workspace
/// that is every lockfile from the crate up to the workspace root, so a stale
/// member lockfile never stands in for the root's; a crate outside any
/// workspace answers to the nearest lockfile above it.
pub(super) fn lockfiles(manifest_directory: &Path, root: &Path) -> Option<Vec<PathBuf>> {
    let mut chain = Vec::new();
    let mut workspace = false;
    let mut probe = Some(manifest_directory);
    while let Some(directory) = probe.filter(|directory| directory.starts_with(root)) {
        chain.push(directory.join("Cargo.lock"));
        if directory.join("Cargo.toml").is_file()
            && read(&directory.join("Cargo.toml"))?.contains_key("workspace")
        {
            workspace = true;
            break;
        }
        probe = directory.parent();
    }
    let mut present: Vec<PathBuf> = chain
        .into_iter()
        .filter(|lock| std::fs::symlink_metadata(lock).is_ok())
        .collect();
    if !workspace {
        // A session started inside a member: the workspace that governs the
        // build, and its lockfile, lie above the root the copy holds.
        if workspace_above(root)? {
            return None;
        }
        present.truncate(1);
    }
    Some(present)
}

/// Whether a `Cargo.toml` declaring a workspace sits in a folder above `root`.
/// A manifest that cannot be read counts as one.
fn workspace_above(root: &Path) -> Option<bool> {
    let mut probe = root.parent();
    let mut depth = 0;
    while let Some(directory) = probe {
        depth += 1;
        if depth > 64 {
            return None;
        }
        let manifest = directory.join("Cargo.toml");
        if manifest.is_file() && read(&manifest).is_none_or(|table| table.contains_key("workspace"))
        {
            return Some(true);
        }
        probe = directory.parent();
    }
    Some(false)
}

/// Whether every manifest the build of `manifest_directory` reads names only
/// path dependencies inside `root` (both canonical).
pub(super) fn dependencies_are_local(manifest_directory: &Path, root: &Path) -> Option<()> {
    let mut pending = vec![manifest_directory.to_path_buf()];
    let mut probe = manifest_directory.parent();
    while let Some(directory) = probe {
        if !directory.starts_with(root) {
            break;
        }
        // Cargo looks for the workspace that holds a crate among its ancestors.
        if directory.join("Cargo.toml").is_file()
            && read(&directory.join("Cargo.toml"))?.contains_key("workspace")
        {
            pending.push(directory.to_path_buf());
        }
        probe = directory.parent();
    }
    let mut seen = HashSet::new();
    let mut defined = HashSet::new();
    let mut inherited = Vec::new();
    while let Some(directory) = pending.pop() {
        if !seen.insert(directory.clone()) {
            continue;
        }
        // The contained copy leaves out every crate's `target` folder, so a
        // manifest the build needs from inside one would be missing there.
        if in_output_folder(&directory, root) {
            return None;
        }
        if seen.len() > MAX_MANIFESTS {
            return None;
        }
        let manifest = read(&directory.join("Cargo.toml"))?;
        // Rewrites of where a dependency comes from, and a workspace named
        // by path, are more than this reading follows.
        if manifest.contains_key("patch")
            || manifest.contains_key("replace")
            || manifest
                .get("package")
                .and_then(toml::Value::as_table)
                .is_some_and(|package| package.contains_key("workspace"))
        {
            return None;
        }
        for table in dependency_tables(&manifest) {
            for (name, spec) in table {
                match dependency(spec, &directory, root)? {
                    Dependency::Path(path) => pending.push(path),
                    Dependency::Inherited => inherited.push(name.clone()),
                }
            }
        }
        if let Some(workspace) = manifest.get("workspace") {
            let workspace = workspace.as_table()?;
            if let Some(table) = workspace.get("dependencies") {
                for (name, spec) in table.as_table()? {
                    match dependency(spec, &directory, root)? {
                        Dependency::Path(path) => pending.push(path),
                        Dependency::Inherited => return None,
                    }
                    defined.insert(name.clone());
                }
            }
            if let Some(members) = workspace.get("members") {
                for member in members.as_array()? {
                    pending.extend(member_directories(member.as_str()?, &directory, root)?);
                }
            }
        }
    }
    inherited
        .iter()
        .all(|name| defined.contains(name))
        .then_some(())
}

enum Dependency {
    Path(PathBuf),
    Inherited,
}

/// Whether `directory` lies in a `target` folder at `root` or beside a
/// `Cargo.toml` below it: the folders a contained cargo copy leaves out.
fn in_output_folder(directory: &Path, root: &Path) -> bool {
    let Ok(relative) = directory.strip_prefix(root) else {
        return false;
    };
    let mut parent = root.to_path_buf();
    for component in relative.components() {
        if component.as_os_str().eq_ignore_ascii_case("target")
            && (parent == root || parent.join("Cargo.toml").is_file())
        {
            return true;
        }
        parent.push(component);
    }
    false
}

/// One dependency entry: a path inside the root, or `workspace = true`.
fn dependency(spec: &toml::Value, directory: &Path, root: &Path) -> Option<Dependency> {
    let table = spec.as_table()?;
    if table.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
        return Some(Dependency::Inherited);
    }
    if ["git", "registry", "registry-index"]
        .iter()
        .any(|key| table.contains_key(*key))
    {
        return None;
    }
    let path = directory
        .join(table.get("path")?.as_str()?)
        .canonicalize()
        .ok()?;
    (path.starts_with(root) && path.join("Cargo.toml").is_file()).then_some(Dependency::Path(path))
}

/// The dependency tables of a manifest, top level and per target.
fn dependency_tables(manifest: &toml::Table) -> Vec<&toml::Table> {
    fn collect<'a>(table: &'a toml::Table, tables: &mut Vec<&'a toml::Table>) {
        for name in DEPENDENCY_TABLES {
            if let Some(found) = table.get(name).and_then(toml::Value::as_table) {
                tables.push(found);
            }
        }
    }
    let mut tables = Vec::new();
    collect(manifest, &mut tables);
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for target in targets.values().filter_map(toml::Value::as_table) {
            collect(target, &mut tables);
        }
    }
    tables
}

/// The directories a `members` entry names: a literal path or `<dir>/*`.
fn member_directories(member: &str, directory: &Path, root: &Path) -> Option<Vec<PathBuf>> {
    if member.contains(['?', '[', '{']) || member.matches('*').count() > 1 {
        return None;
    }
    let mut found = Vec::new();
    if let Some(parent) = member.strip_suffix("/*") {
        if parent.contains('*') {
            return None;
        }
        let parent = directory.join(parent).canonicalize().ok()?;
        if !parent.starts_with(root) {
            return None;
        }
        for entry in std::fs::read_dir(&parent).ok()? {
            let path = entry.ok()?.path();
            if path.join("Cargo.toml").is_file() {
                found.push(path.canonicalize().ok()?);
            }
        }
    } else if member.contains('*') {
        return None;
    } else {
        found.push(directory.join(member).canonicalize().ok()?);
    }
    found
        .iter()
        .all(|path| path.starts_with(root) && path.join("Cargo.toml").is_file())
        .then_some(found)
}

fn read(manifest: &Path) -> Option<toml::Table> {
    let metadata = std::fs::symlink_metadata(manifest).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    std::fs::read_to_string(manifest).ok()?.parse().ok()
}
