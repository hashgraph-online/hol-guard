//! Roots a workspace declares itself, granted to its contained runs without
//! asking.
//!
//! A build that depends on a sibling checkout by path needs that checkout to
//! read: a Cargo `path` dependency, a Node `file:` or `link:` dependency, a Go
//! `replace` or `go.work` `use` directive, a uv or Poetry path source. The
//! workspace's own top-level manifests name those directories, so the run may
//! read them and nothing else outside its roots. A derived root is read-only,
//! it is never the home directory, a broad system directory, an ancestor of
//! the workspace, a hidden directory or a credential location, and the
//! credential denials still cover every file inside it.
//!
//! The manifests are the repository's own text, so a root must also be what
//! the manifest says it is: a project of the same kind, with its own manifest
//! at the top. A dependency entry that names a documents folder or another
//! data directory grants nothing. The profile compiles the roots from the
//! workspace each time it is built, so a root appears and goes with the
//! manifest.

use std::fs;
use std::path::{Component, Path, PathBuf};

use serde_json::Value as Json;
use toml::Value as Toml;

/// A manifest larger than this is not read: real ones are a few kilobytes.
const MANIFEST_BYTES: usize = 512 * 1024;
/// At most this many derived roots. The first ones found win, in a fixed
/// precedence: `Cargo.toml`, `pyproject.toml`, `package.json`, `go.mod`,
/// then `go.work`; within a manifest, its sections in the order this module
/// reads them (for `package.json`: `dependencies`, `devDependencies`,
/// `optionalDependencies`, `peerDependencies`, each by package name). TOML
/// tables keep their file order.
pub(super) const ROOT_LIMIT: usize = 16;
/// The manifest a dependency of each kind keeps at its top: a root must hold
/// one of its kind's, as a regular file, to be granted.
const CARGO_PROJECT: &[&str] = &["Cargo.toml"];
const PYTHON_PROJECT: &[&str] = &["pyproject.toml", "setup.py", "setup.cfg"];
const NODE_PROJECT: &[&str] = &["package.json"];
const GO_PROJECT: &[&str] = &["go.mod"];

/// The directories outside `workspace` that its manifests declare as path
/// dependencies, each canonical, existing and admissible as a read root.
pub(crate) fn declared(
    workspace: &Path,
    home: Option<&Path>,
    guard_home: Option<&Path>,
) -> Vec<PathBuf> {
    let mut named: Vec<(String, &[&str])> = Vec::new();
    let mut add = |paths: Vec<String>, markers: &'static [&'static str]| {
        named.extend(paths.into_iter().map(|path| (path, markers)));
    };
    if let Some(text) = manifest(workspace, "Cargo.toml") {
        add(toml_paths(&text, cargo_paths), CARGO_PROJECT);
    }
    if let Some(text) = manifest(workspace, "pyproject.toml") {
        add(toml_paths(&text, python_paths), PYTHON_PROJECT);
    }
    if let Some(text) = manifest(workspace, "package.json") {
        add(node_paths(&text), NODE_PROJECT);
    }
    if let Some(text) = manifest(workspace, "go.mod") {
        add(go_replace_paths(&text), GO_PROJECT);
    }
    if let Some(text) = manifest(workspace, "go.work") {
        add(go_work_paths(&text), GO_PROJECT);
    }
    let mut roots: Vec<PathBuf> = Vec::new();
    for (relative, markers) in named {
        if roots.len() == ROOT_LIMIT {
            break;
        }
        if let Some(root) = admissible(workspace, &relative, markers, home, guard_home) {
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
    }
    roots
}

/// A regular manifest file directly in `workspace`, read whole when small.
/// The read opens the file without following a link, enforces the size on
/// the opened file and fails if the file changes while it is read, so a
/// manifest that grows after the check is not parsed.
fn manifest(workspace: &Path, name: &str) -> Option<String> {
    let read = guard_secure_fs::read_stable(&workspace.join(name), MANIFEST_BYTES, false).ok()?;
    String::from_utf8(read.bytes).ok()
}

/// A named path that is a project directory outside the workspace and safe
/// to grant: relative, without a home shorthand, holding one of `markers`,
/// not broad or sensitive, not hidden, not an ancestor of the workspace, not
/// the Guard home or anything that holds or sits in it, and not a credential
/// location.
fn admissible(
    workspace: &Path,
    named: &str,
    markers: &[&str],
    home: Option<&Path>,
    guard_home: Option<&Path>,
) -> Option<PathBuf> {
    let relative = Path::new(named);
    if named.is_empty()
        || relative.is_absolute()
        || named.starts_with('~')
        || named.contains('$')
        || !relative.components().all(|part| {
            matches!(
                part,
                Component::Normal(_) | Component::ParentDir | Component::CurDir
            )
        })
    {
        return None;
    }
    let root = workspace.join(relative).canonicalize().ok()?;
    let text = root.to_str()?;
    let in_guard_home = guard_home
        .and_then(|guard| guard.canonicalize().ok())
        .is_some_and(|guard| root.starts_with(&guard) || guard.starts_with(&root));
    (root.is_dir()
        && !in_guard_home
        && !root.starts_with(workspace)
        && !workspace.starts_with(&root)
        && within_reach(&root, workspace, home)
        && !hidden(&root, workspace)
        && project(&root, markers)
        && same_owner(&root, workspace)
        && !crate::workspace_roots::workspace_is_broad_or_sensitive_for_home(&root, home)
        && !crate::secret_path_probe::is_request_secret_path(text, None, home)
        && !guard_secure_fs::credential_named_path(&root))
    .then_some(root)
}

/// Whether `root` sits beside the workspace or inside the repository that
/// holds it. A manifest is the repository's own text, so it may name a
/// sibling checkout or another package of its own repository, but a path
/// that climbs further reaches projects the repository has no claim on and
/// waits for the "Folder outside the workspace" review instead.
fn within_reach(root: &Path, workspace: &Path, home: Option<&Path>) -> bool {
    // A sibling counts only when the shared parent is a folder of projects
    // in its own right. Beside a workspace that sits directly in the home
    // folder or another broad folder, every project of the user is a
    // sibling, so the manifest claims nothing there.
    if workspace.parent().is_some_and(|parent| {
        root.starts_with(parent)
            && !crate::workspace_roots::workspace_is_broad_or_sensitive_for_home(parent, home)
    }) {
        return true;
    }
    // The nearest repository marker wins, the workspace's own included: a
    // checkout nested inside another repository claims nothing of the outer
    // one, and a workspace that is its own repository reaches no further
    // than its parent.
    workspace
        .ancestors()
        .find(|ancestor| fs::symlink_metadata(ancestor.join(".git")).is_ok())
        .is_some_and(|repository| {
            root.starts_with(repository)
                && !crate::workspace_roots::workspace_is_broad_or_sensitive_for_home(
                    repository, home,
                )
        })
}

/// Whether `root` reaches a hidden name below the directory it shares with
/// the workspace: tool state, caches and key stores live under those, never
/// a dependency's checkout. The shared part is where the workspace itself
/// lives, so it is not judged here.
fn hidden(root: &Path, workspace: &Path) -> bool {
    let mut shared = workspace.components();
    let mut below = false;
    root.components().any(|part| {
        below = below || shared.next() != Some(part);
        below
            && match part {
                Component::Normal(name) => name.to_str().is_none_or(|name| name.starts_with('.')),
                _ => false,
            }
    })
}

/// Whether one account owns both: another account's folder is not lent.
#[cfg(unix)]
fn same_owner(root: &Path, workspace: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let owner = |path: &Path| fs::metadata(path).ok().map(|metadata| metadata.uid());
    owner(workspace).is_some_and(|user| owner(root) == Some(user))
}

#[cfg(not(unix))]
fn same_owner(_root: &Path, _workspace: &Path) -> bool {
    true
}

/// Whether `root` holds one of `markers` as a regular file.
fn project(root: &Path, markers: &[&str]) -> bool {
    markers.iter().any(|marker| {
        fs::symlink_metadata(root.join(marker)).is_ok_and(|meta| meta.file_type().is_file())
    })
}

fn toml_paths(text: &str, collect: fn(&Toml, &mut Vec<String>)) -> Vec<String> {
    let mut paths = Vec::new();
    if let Ok(document) = text.parse::<Toml>() {
        collect(&document, &mut paths);
    }
    paths
}

/// The `path` of every dependency in a dependency table, at any depth that
/// Cargo reads one: `[dependencies]`, `[dev-dependencies]`,
/// `[build-dependencies]`, `[target.*.dependencies]`,
/// `[workspace.dependencies]` and `[patch.*]`.
fn cargo_paths(document: &Toml, paths: &mut Vec<String>) {
    let Some(table) = document.as_table() else {
        return;
    };
    for (key, value) in table {
        match key.as_str() {
            "workspace" => {
                cargo_members(value, paths);
                cargo_paths(value, paths);
            }
            "target" | "patch" => {
                for inner in value.as_table().into_iter().flat_map(|t| t.values()) {
                    if key == "target" {
                        cargo_paths(inner, paths);
                    } else if let Some(sources) = inner.as_table() {
                        dependency_paths(sources, paths);
                    }
                }
            }
            name if name.ends_with("dependencies") => {
                if let Some(dependencies) = value.as_table() {
                    dependency_paths(dependencies, paths);
                }
            }
            _ => {}
        }
    }
}

/// Literal `[workspace] members`: Cargo admits a member outside the
/// workspace directory when its own manifest points back. A glob names no
/// single directory, so it grants nothing.
fn cargo_members(workspace: &Toml, paths: &mut Vec<String>) {
    let members = workspace.get("members").and_then(Toml::as_array);
    for member in members.into_iter().flatten().filter_map(Toml::as_str) {
        if !member.contains(['*', '?', '[']) {
            paths.push(member.to_owned());
        }
    }
}

/// The `path` of each dependency, including every constraint of a Poetry
/// multiple-constraints array.
fn dependency_paths(table: &toml::map::Map<String, Toml>, paths: &mut Vec<String>) {
    for value in table.values() {
        let constraints = match value {
            Toml::Array(items) => items.iter().collect(),
            other => vec![other],
        };
        for constraint in constraints {
            if let Some(path) = constraint.get("path").and_then(Toml::as_str) {
                paths.push(path.to_owned());
            }
        }
    }
}

/// uv's `[tool.uv.sources]` and Poetry's dependency groups.
fn python_paths(document: &Toml, paths: &mut Vec<String>) {
    let tool = document.get("tool");
    if let Some(sources) = tool
        .and_then(|tool| tool.get("uv"))
        .and_then(|uv| uv.get("sources"))
        .and_then(Toml::as_table)
    {
        for source in sources.values() {
            let entries = match source {
                Toml::Array(items) => items.iter().collect(),
                other => vec![other],
            };
            for entry in entries {
                if let Some(path) = entry.get("path").and_then(Toml::as_str) {
                    paths.push(path.to_owned());
                }
            }
        }
    }
    let Some(poetry) = tool.and_then(|tool| tool.get("poetry")) else {
        return;
    };
    let mut tables: Vec<&Toml> = ["dependencies", "dev-dependencies"]
        .iter()
        .filter_map(|key| poetry.get(*key))
        .collect();
    if let Some(groups) = poetry.get("group").and_then(Toml::as_table) {
        tables.extend(
            groups
                .values()
                .filter_map(|group| group.get("dependencies")),
        );
    }
    for table in tables.into_iter().filter_map(Toml::as_table) {
        dependency_paths(table, paths);
    }
}

/// `file:` and `link:` specifiers in the dependency maps of `package.json`.
fn node_paths(text: &str) -> Vec<String> {
    let Ok(document) = serde_json::from_str::<Json>(text) else {
        return Vec::new();
    };
    [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ]
    .iter()
    .filter_map(|key| document.get(*key).and_then(Json::as_object))
    .flat_map(|map| map.values())
    .filter_map(Json::as_str)
    .filter_map(|spec| {
        spec.strip_prefix("file:")
            .or_else(|| spec.strip_prefix("link:"))
    })
    .map(str::to_owned)
    .collect()
}

/// The local targets of `replace` directives in `go.mod`, single-line and in
/// a block. A target that does not start with `./` or `../` is a module path.
fn go_replace_paths(text: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let mut block = false;
    for line in text.lines().map(|line| go_uncommented(line).trim()) {
        let directive = if block {
            if line == ")" {
                block = false;
                continue;
            }
            line
        } else if let Some(rest) = line.strip_prefix("replace") {
            let rest = rest.trim();
            if rest == "(" {
                block = true;
                continue;
            }
            rest
        } else {
            continue;
        };
        if let Some((_, target)) = directive.split_once("=>") {
            if let Some(path) = go_token(target) {
                if path.starts_with("./") || path.starts_with("../") {
                    paths.push(path);
                }
            }
        }
    }
    paths
}

/// The directories `go.work` names in `use` directives.
fn go_work_paths(text: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let mut block = false;
    for line in text.lines().map(|line| go_uncommented(line).trim()) {
        let target = if block {
            if line == ")" {
                block = false;
                continue;
            }
            line
        } else if let Some(rest) = line.strip_prefix("use") {
            let rest = rest.trim();
            if rest == "(" {
                block = true;
                continue;
            }
            rest
        } else {
            continue;
        };
        if let Some(path) = go_token(target) {
            paths.push(path);
        }
    }
    paths
}

/// `line` up to a `//` comment that starts outside a quoted string.
fn go_uncommented(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quote = None;
    let mut index = 0;
    while index < bytes.len() {
        match (quote, bytes[index]) {
            (Some(b'"'), b'\\') => index += 1,
            (Some(open), byte) if byte == open => quote = None,
            (None, byte @ (b'"' | b'`')) => quote = Some(byte),
            (None, b'/') if bytes.get(index + 1) == Some(&b'/') => return &line[..index],
            _ => {}
        }
        index += 1;
    }
    line
}

/// The first token of a `go.mod` or `go.work` directive, decoded the way Go
/// reads it: bare up to whitespace, or an interpreted string between double
/// quotes with its escapes decoded. Go refuses a raw string between
/// backquotes in these directives, and a string it cannot decode names no
/// root either.
fn go_token(text: &str) -> Option<String> {
    let text = text.trim_start();
    let token = if let Some(rest) = text.strip_prefix('"') {
        go_interpreted(rest)?
    } else if text.starts_with('`') {
        return None;
    } else {
        let bare = text.split_whitespace().next()?;
        if bare.contains(['"', '`']) {
            return None;
        }
        bare.to_owned()
    };
    (!token.is_empty()).then_some(token)
}

/// The value of a Go interpreted string whose opening quote is already
/// consumed: escapes decoded, up to the closing quote.
fn go_interpreted(rest: &str) -> Option<String> {
    let mut bytes = Vec::new();
    let mut chars = rest.chars();
    loop {
        match chars.next()? {
            '"' => break,
            '\\' => {
                let escape = chars.next()?;
                let simple = match escape {
                    'a' => Some(0x07),
                    'b' => Some(0x08),
                    'f' => Some(0x0c),
                    'n' => Some(b'\n'),
                    'r' => Some(b'\r'),
                    't' => Some(b'\t'),
                    'v' => Some(0x0b),
                    '\\' => Some(b'\\'),
                    '"' => Some(b'"'),
                    _ => None,
                };
                if let Some(byte) = simple {
                    bytes.push(byte);
                    continue;
                }
                let (digits, radix) = match escape {
                    'x' => (2, 16),
                    '0'..='7' => (2, 8),
                    'u' => (4, 16),
                    'U' => (8, 16),
                    _ => return None,
                };
                let mut text = String::new();
                if radix == 8 {
                    text.push(escape);
                }
                for _ in 0..digits {
                    text.push(chars.next()?);
                }
                if !text.chars().all(|digit| digit.is_digit(radix)) {
                    return None;
                }
                let value = u32::from_str_radix(&text, radix).ok()?;
                if matches!(escape, 'x' | '0'..='7') {
                    bytes.push(u8::try_from(value).ok()?);
                } else {
                    let mut buffer = [0; 4];
                    bytes.extend_from_slice(
                        char::from_u32(value)?.encode_utf8(&mut buffer).as_bytes(),
                    );
                }
            }
            '\n' => return None,
            other => {
                let mut buffer = [0; 4];
                bytes.extend_from_slice(other.encode_utf8(&mut buffer).as_bytes());
            }
        }
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
#[path = "derived_roots_tests.rs"]
mod tests;
