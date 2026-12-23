//! Which names under a box's roots mark a credential store or a Git index,
//! and what the search remembers of the files behind them.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use super::walker::unfound;
use super::{FileId, CREDENTIAL_NAMES_REASON_CODE, MAX_ALIASES, MAX_CREDENTIAL_NAMES};
use crate::restricted_command::RestrictedPytestError;

/// The most linked indexes of Git object stores the box names.
const MAX_INDEXES: usize = 256;
/// The longest pack list or graph chain read to tell that it is one.
const MAX_INDEX_LIST: u64 = 1 << 20;
/// How much of an installed file is read to tell that it is code.
const CODE_START: u64 = 4096;

/// The names a box withholds.
#[derive(Default)]
pub(in crate::restricted_pytest) struct Withheld {
    /// Neither read nor written.
    pub(in crate::restricted_pytest) closed: Vec<PathBuf>,
    /// Read, so a gating hook can run, and never written.
    pub(in crate::restricted_pytest) unwritable: Vec<PathBuf>,
    /// Linked indexes of a Git object store, which hold nothing secret: read,
    /// and never written. A backend that can only hide a file leaves them.
    pub(in crate::restricted_pytest) indexes: Vec<PathBuf>,
}

/// Whether `relative`, a path below `root`, is named like a credential store
/// by the rule the read review applies. A name inside `.git` is Git's own
/// bookkeeping, such as a branch named for a feature, not a stored secret.
/// A name inside a Cargo build directory is a compiled file named for the
/// source it was built from, such as the test binary of `tests/secret_scan.rs`;
/// source names are exempt, so their build outputs are too.
pub(super) fn credential_named(root: &Path, relative: &str) -> bool {
    !relative
        .split('/')
        .any(|part| part.eq_ignore_ascii_case(".git"))
        && guard_secure_fs::credential_named_path(Path::new(relative))
        && !in_cargo_build_directory(root, relative)
}

/// Whether `relative`, an ordinary file below `root`, is withheld for its
/// name. A package installs its interfaces and the maps of its compiled code
/// under the names of its sources, which are not withheld, so neither are
/// those: `token.d.ts.map`, `secret_manager.proto`. The file at `path` must
/// also read as one, so a key stored under such a name is withheld.
pub(super) fn credential_file(root: &Path, relative: &str, path: &Path, package: bool) -> bool {
    credential_named(root, relative) && !(package && packaged_code(relative) && reads_as_code(path))
}

/// Whether the file at `path` starts as a source map or an interface does.
fn reads_as_code(path: &Path) -> bool {
    let Some((_, start)) = index_start(path, CODE_START) else {
        return false;
    };
    let text = String::from_utf8_lossy(&start);
    let text = text.trim_start_matches('\u{feff}').trim_start();
    let is_map = path
        .extension()
        .is_some_and(|kind| kind.eq_ignore_ascii_case("map"));
    let starts: &[&str] = if is_map {
        &["{", ")]}'"]
    } else {
        &[
            "//", "/*", "syntax", "edition", "package", "import", "option", "message",
        ]
    };
    let map_field = || {
        ["\"version\"", "\"mappings\"", "\"sources\"", "\"sections\""]
            .iter()
            .any(|field| text.contains(field))
    };
    starts.iter().any(|start| text.starts_with(start))
        && (!is_map || map_field())
        && !text.contains("-----BEGIN")
        && !text.contains("\"private_key\"")
}

fn packaged_code(relative: &str) -> bool {
    let name = relative.to_ascii_lowercase();
    match name.strip_suffix(".map") {
        Some(source) => [".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".css"]
            .iter()
            .any(|code| source.ends_with(code)),
        None => name.ends_with(".proto"),
    }
}

/// Whether `relative` is an index Git derives for an object store: the pack
/// list or the commit graph. `alternates` is not one, since it names another
/// store for Git to read.
pub(super) fn git_object_index(relative: &str) -> bool {
    let parts: Vec<String> = relative.split('/').map(str::to_ascii_lowercase).collect();
    let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
    match parts.as_slice() {
        [.., ".git", "objects", "info", "packs" | "commit-graph"] => true,
        [.., ".git", "objects", "info", "commit-graphs", name] => {
            *name == "commit-graph-chain"
                || (name.starts_with("graph-") && name.ends_with(".graph"))
        }
        _ => false,
    }
}

/// The file at `path`, under an index's name, when it also reads as one. A
/// private file linked under such a name does not, so the box still refuses.
/// A key can be one line of hex, as the graph chain is, so each graph the
/// chain names must be there as well.
pub(super) fn holds_git_index(path: &Path) -> Option<FileId> {
    let (id, start) = index_start(path, MAX_INDEX_LIST)?;
    let name = path.file_name()?.to_str()?.to_ascii_lowercase();
    let object = |name: &str| {
        matches!(name.len(), 40 | 64) && name.bytes().all(|byte| byte.is_ascii_hexdigit())
    };
    let pack = |line: &str| {
        line.strip_prefix("P pack-")
            .and_then(|line| line.strip_suffix(".pack"))
            .is_some_and(object)
    };
    let graph = |line: &str| {
        object(line)
            && index_start(&path.with_file_name(format!("graph-{line}.graph")), 4)
                .is_some_and(|(_, start)| start.starts_with(b"CGPH"))
    };
    let lines = || {
        (start.len() as u64 <= MAX_INDEX_LIST)
            .then(|| std::str::from_utf8(&start).ok())
            .flatten()
    };
    let reads = match name.as_str() {
        "packs" => lines()?.lines().all(|line| line.is_empty() || pack(line)),
        "commit-graph-chain" => lines()?.lines().all(graph),
        _ => start.starts_with(b"CGPH"),
    };
    reads.then_some(id)
}

/// The identity of the plain file at `path` and its first `limit + 1` bytes.
fn index_start(path: &Path, limit: u64) -> Option<(FileId, Vec<u8>)> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok().filter(|metadata| metadata.is_file())?;
    let mut start = Vec::new();
    file.take(limit + 1).read_to_end(&mut start).ok()?;
    Some(((metadata.dev(), metadata.ino()), start))
}

/// Whether `relative` lies under a `target` directory beside a `Cargo.toml`.
fn in_cargo_build_directory(root: &Path, relative: &str) -> bool {
    let parts: Vec<&str> = relative.split('/').collect();
    parts
        .iter()
        .enumerate()
        .take(parts.len().saturating_sub(1))
        .any(|(at, part)| {
            *part == "target"
                && std::fs::symlink_metadata(root.join(parts[..at].join("/")).join("Cargo.toml"))
                    .is_ok_and(|metadata| metadata.is_file())
        })
}

/// The credential-named files the box withholds: all of `named` but the
/// tracked, secret-free documents the read review opens and the files that
/// still hold the blob their repository committed. The object store under
/// `.git` already gives a command the second kind, so withholding them hides
/// nothing and only breaks `git add -u` or a reader handed `git ls-files`.
/// Too many to name, or a name that is not text, refuses the box, so the
/// command keeps its review.
pub(super) fn untracked(
    named: Vec<(PathBuf, &Path)>,
) -> Result<Vec<PathBuf>, RestrictedPytestError> {
    use crate::pretool::search_scope_tracked::blobs::CommittedBlobs;
    use crate::pretool::search_scope_tracked::names::{document_walk, tracked_document};
    let _walk = document_walk();
    let mut committed = CommittedBlobs::default();
    let kept: Vec<PathBuf> = named
        .into_iter()
        .filter(|(path, root)| !tracked_document(path, root.to_str()))
        .filter(|(path, _)| !committed.unchanged(path))
        .map(|(path, _)| path)
        .collect();
    if kept.len() > MAX_CREDENTIAL_NAMES || kept.iter().any(|name| name.to_str().is_none()) {
        return Err(RestrictedPytestError::new(
            CREDENTIAL_NAMES_REASON_CODE,
            "HOL Guard did not run this command in its workspace sandbox: the workspace holds \
             more credential-named files than the sandbox can withhold by name.",
        ));
    }
    Ok(kept)
}

/// Sorts every name found of the linked `indexes`: the index names, returned,
/// and any other, added to `unwritable`. The box may write a name no rule
/// covers, so one of those is hidden where a backend cannot make a file
/// read-only.
pub(super) fn index_lists(
    indexes: impl Iterator<Item = BTreeSet<PathBuf>>,
    index_names: &BTreeMap<PathBuf, FileId>,
    unwritable: &mut Vec<PathBuf>,
) -> Result<Vec<PathBuf>, RestrictedPytestError> {
    let (list, other): (Vec<PathBuf>, Vec<PathBuf>) = indexes
        .flatten()
        .partition(|name| index_names.contains_key(name));
    unwritable.extend(other);
    let mut all = unwritable.iter().chain(&list);
    if unwritable.len() > MAX_ALIASES
        || list.len() > MAX_INDEXES
        || all.any(|name| name.to_str().is_none())
    {
        return Err(unfound());
    }
    Ok(list)
}

/// Records a linked protected file with the most links any look at it saw, so
/// a name removed between two looks leaves the count short and refuses.
pub(super) fn keep_count(linked: &mut BTreeMap<FileId, u64>, id: FileId, count: u64) {
    let kept = linked.entry(id).or_insert(count);
    *kept = count.max(*kept);
}

/// Records the file a walk saw under a protected or credential name.
pub(super) fn keep_seen(
    seen: &mut BTreeMap<PathBuf, BTreeMap<FileId, u64>>,
    path: &Path,
    metadata: &std::fs::Metadata,
) {
    let id = (metadata.dev(), metadata.ino());
    keep_count(
        seen.entry(path.to_path_buf()).or_default(),
        id,
        metadata.nlink(),
    );
}
