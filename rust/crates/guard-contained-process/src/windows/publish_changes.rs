//! Copies what a workspace-contained run changed in its private snapshot back
//! to the live workspace.
//!
//! The container is never granted the live workspace. It runs against a
//! private writable copy, and this module weighs and then applies the
//! difference between that copy as it was handed over (`Manifest`) and as the
//! run left it. Only regular files and plain directories cross: a link or
//! other reparse point anywhere in the copy fails the whole publish, so a
//! junction planted by the run is never followed and nothing is ever removed
//! through it.
//!
//! Everything is weighed before anything is written. A tree that holds a
//! link, a name Windows would read as another file, more entries or bytes
//! than the run allows, or a live file that no longer matches what the copy
//! started from, publishes nothing. A name the snapshot withheld is neither
//! written nor removed, so credential files and `.git` are untouched whatever
//! the run did under that name. Every path is a plain relative name resolved
//! through a handle-bound directory, so a deletion cannot leave the workspace.
//!
//! Each file is then replaced or removed on its own, against the identity and
//! digest weighed beforehand. A live file that changes between the weighing
//! and its own step stops the publish with an error and is never overwritten,
//! but steps already applied are not undone: the workspace is never left with
//! a half-written file, though a batch can be left partly applied.
use crate::bound_fs::{self, identity, Directory};
use std::collections::BTreeMap;
use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

const REPARSE_POINT: u32 = 0x400;
/// One live file compared or replaced; a source file is far smaller.
const LIVE_FILE_LIMIT: usize = 256 * 1024 * 1024;

/// What a workspace-contained run may copy back.
pub struct WorkspaceWrites {
    /// Entries (files and directories) the snapshot may hold, and the most a
    /// publish may create, replace or remove.
    pub max_entries: usize,
    /// Bytes of file content the snapshot may hold and a publish may write.
    pub max_bytes: usize,
    /// Refuse a run that left a withheld name, not just drop it.
    pub refuse_withheld: bool,
    /// The names a run may read but not make, change or remove.
    pub protected: fn(&Path) -> bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
enum Node {
    Directory,
    File { size: u64, digest: String },
}

/// The snapshot as the container was started on it.
#[derive(Debug)]
pub(super) struct Manifest {
    nodes: BTreeMap<PathBuf, Node>,
}

struct Walk<'a> {
    withhold: &'a dyn Fn(&Path) -> bool,
    max_entries: usize,
    max_bytes: usize,
    entries: usize,
    bytes: usize,
    nodes: BTreeMap<PathBuf, Node>,
}

pub(super) fn capture(
    snapshot: &Path,
    withhold: &dyn Fn(&Path) -> bool,
    writes: &WorkspaceWrites,
) -> io::Result<Manifest> {
    Ok(Manifest {
        nodes: survey(snapshot, withhold, writes)?,
    })
}

fn survey(
    snapshot: &Path,
    withhold: &dyn Fn(&Path) -> bool,
    writes: &WorkspaceWrites,
) -> io::Result<BTreeMap<PathBuf, Node>> {
    let root = Directory::open(snapshot)?;
    let mut walk = Walk {
        withhold,
        max_entries: writes.max_entries,
        max_bytes: writes.max_bytes,
        entries: 0,
        bytes: 0,
        nodes: BTreeMap::new(),
    };
    walk.visit(&root, Path::new("."))?;
    Ok(walk.nodes)
}

pub(super) fn linked(metadata: &std::fs::Metadata) -> bool {
    metadata.file_type().is_symlink() || metadata.file_attributes() & REPARSE_POINT != 0
}

fn exceeded() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "workspace write budget exceeded",
    )
}

/// A name Windows resolves to another file than the one it spells: an
/// alternate data stream, a short `~1` alias such as `GIT~1`, or a trailing
/// dot or space that the Win32 layer drops. Writing one into the live
/// workspace could land on a withheld name, so a copy holding one is refused.
pub(super) fn aliased(name: &std::ffi::OsStr) -> bool {
    let name = name.to_string_lossy();
    if name.contains(':') || name.ends_with('.') || name.ends_with(' ') {
        return true;
    }
    let bytes = name.as_bytes();
    bytes
        .windows(2)
        .any(|pair| pair[0] == b'~' && pair[1].is_ascii_digit())
}

impl Walk<'_> {
    fn visit(&mut self, root: &Directory, relative: &Path) -> io::Result<()> {
        let remaining = self.max_entries.saturating_sub(self.entries);
        for name in root.entries(relative, remaining)? {
            let child = if relative == Path::new(".") {
                PathBuf::from(&name)
            } else {
                relative.join(&name)
            };
            if (self.withhold)(&child) {
                continue;
            }
            if aliased(&name) {
                return Err(bound_fs::changed());
            }
            self.entries += 1;
            if self.entries > self.max_entries {
                return Err(exceeded());
            }
            let metadata = root.metadata(&child)?;
            if linked(&metadata) {
                return Err(bound_fs::changed());
            }
            if metadata.is_dir() {
                self.nodes.insert(child.clone(), Node::Directory);
                self.visit(root, &child)?;
            } else if metadata.is_file() {
                let left = self.max_bytes.saturating_sub(self.bytes);
                let file = root.read(&child, left).map_err(|error| {
                    if error.kind() == io::ErrorKind::InvalidData {
                        exceeded()
                    } else {
                        error
                    }
                })?;
                self.bytes += file.bytes.len();
                self.nodes.insert(
                    child,
                    Node::File {
                        size: file.bytes.len() as u64,
                        digest: file.digest,
                    },
                );
            } else {
                return Err(bound_fs::changed());
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct Changes {
    /// Directories to create, parents first.
    directories: Vec<PathBuf>,
    /// Files to create or replace, with the digest the live file must hold
    /// beforehand (`None` for a file the live tree must not have).
    writes: Vec<(PathBuf, Option<String>)>,
    /// Files the run removed, with the digest the live file must still hold.
    removed_files: Vec<(PathBuf, String)>,
    /// Directories the run removed, deepest first.
    removed_directories: Vec<PathBuf>,
}

fn changes(before: &BTreeMap<PathBuf, Node>, after: &BTreeMap<PathBuf, Node>) -> Changes {
    let mut changes = Changes::default();
    for (path, node) in before {
        if after.get(path) == Some(node) {
            continue;
        }
        match (node, after.get(path)) {
            (Node::File { digest, .. }, None | Some(Node::Directory)) => {
                changes.removed_files.push((path.clone(), digest.clone()));
            }
            (Node::Directory, None | Some(Node::File { .. })) => {
                changes.removed_directories.push(path.clone());
            }
            _ => {}
        }
    }
    for (path, node) in after {
        match (node, before.get(path)) {
            (Node::Directory, Some(Node::Directory)) => {}
            (Node::Directory, _) => changes.directories.push(path.clone()),
            (Node::File { .. }, Some(Node::File { digest, .. })) => {
                if Some(node) != before.get(path) {
                    changes.writes.push((path.clone(), Some(digest.clone())));
                }
            }
            (Node::File { .. }, _) => changes.writes.push((path.clone(), None)),
        }
    }
    changes
        .removed_directories
        .sort_by(|left, right| right.cmp(left));
    changes
}

fn missing(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
}

/// Weighs and applies what the run changed in `snapshot`. Nothing is written
/// unless the whole change passes: no link, no aliased name, within budget,
/// and every live file it replaces or removes still the one the copy began
/// from. A change in a withheld path never reaches this point, because the
/// walk of the snapshot skips withheld names.
pub(super) fn publish_changes(
    workspace: &Path,
    snapshot: &Path,
    before: &Manifest,
    withhold: &dyn Fn(&Path) -> bool,
    writes: &WorkspaceWrites,
) -> io::Result<()> {
    let after = survey(snapshot, withhold, writes)?;
    let changes = changes(&before.nodes, &after);
    let live = Directory::open(workspace)?;
    let staged = Directory::open(snapshot)?;
    apply(&live, &staged, &changes, &after, withhold, writes)
}

fn apply(
    live: &Directory,
    staged: &Directory,
    changes: &Changes,
    after: &BTreeMap<PathBuf, Node>,
    withhold: &dyn Fn(&Path) -> bool,
    writes: &WorkspaceWrites,
) -> io::Result<()> {
    // Weigh.
    let touched = changes.directories.len()
        + changes.writes.len()
        + changes.removed_files.len()
        + changes.removed_directories.len();
    if touched > writes.max_entries {
        return Err(exceeded());
    }
    let mut bytes = 0usize;
    for (path, _) in &changes.writes {
        if let Some(Node::File { size, .. }) = after.get(path) {
            bytes = bytes
                .checked_add(usize::try_from(*size).map_err(|_| exceeded())?)
                .ok_or_else(exceeded)?;
        }
    }
    if bytes > writes.max_bytes {
        return Err(exceeded());
    }
    for path in changes
        .directories
        .iter()
        .chain(changes.writes.iter().map(|(path, _)| path))
        .chain(changes.removed_files.iter().map(|(path, _)| path))
        .chain(changes.removed_directories.iter())
    {
        bound_fs::relative_components(path)?;
        if withhold(path) {
            return Err(bound_fs::changed());
        }
        super::withheld_left::refuse_protected(path, writes.protected)?;
    }
    // Check the live side for everything that could conflict.
    for (path, digest) in &changes.removed_files {
        match live.metadata(path) {
            Ok(metadata) if linked(&metadata) || !metadata.is_file() => {
                return Err(bound_fs::changed());
            }
            Ok(_) => {
                if live.read(path, LIVE_FILE_LIMIT)?.digest != *digest {
                    return Err(bound_fs::changed());
                }
            }
            // Already gone; nothing to remove.
            Err(error) if missing(&error) => {}
            Err(error) => return Err(error),
        }
    }
    for path in &changes.removed_directories {
        match live.metadata(path) {
            Ok(metadata) if linked(&metadata) => return Err(bound_fs::changed()),
            Ok(_) => {}
            Err(error) if missing(&error) => {}
            Err(error) => return Err(error),
        }
    }
    // A path the run replaced with the other kind is both removed and written.
    // The removal runs first, so the live tree's old kind is not a conflict
    // there; a replaced directory may hold only files the run removed, so that its
    // removal frees the name.
    let replaced = |path: &PathBuf| {
        changes
            .removed_files
            .iter()
            .any(|(removed, _)| removed == path)
            || changes.removed_directories.contains(path)
    };
    // A path below a file the run replaced with a directory has no live
    // counterpart yet: the live file is removed first, and looking below it
    // would fail on the file, not report the path missing.
    let beneath_removed_file = |path: &PathBuf| {
        path.ancestors().skip(1).any(|ancestor| {
            changes
                .removed_files
                .iter()
                .any(|(removed, _)| removed == ancestor)
        })
    };
    for (path, expected) in &changes.writes {
        if expected.is_none() && beneath_removed_file(path) {
            continue;
        }
        if expected.is_none() && replaced(path) {
            match live.metadata(path) {
                Ok(metadata) if linked(&metadata) => return Err(bound_fs::changed()),
                // Only files and directories the run removed may still sit
                // anywhere below it; anything else would keep the directory,
                // and the name, taken. A removed subdirectory is walked too:
                // a live file deep inside it the run never removed would
                // otherwise survive the removals and leave the write to fail
                // after other changes were already applied.
                Ok(metadata) if metadata.is_dir() => {
                    let mut pending = vec![path.clone()];
                    while let Some(directory) = pending.pop() {
                        for name in live.entries(&directory, writes.max_entries)? {
                            let child = directory.join(name);
                            if changes
                                .removed_files
                                .iter()
                                .any(|(removed, _)| *removed == child)
                            {
                                continue;
                            }
                            if !changes.removed_directories.contains(&child) {
                                return Err(bound_fs::changed());
                            }
                            match live.metadata(&child) {
                                Ok(metadata) if linked(&metadata) => {
                                    return Err(bound_fs::changed())
                                }
                                Ok(metadata) if metadata.is_dir() => pending.push(child),
                                Ok(_) => return Err(bound_fs::changed()),
                                Err(error) if missing(&error) => {}
                                Err(error) => return Err(error),
                            }
                        }
                    }
                }
                Ok(_) => {}
                Err(error) if missing(&error) => {}
                Err(error) => return Err(error),
            }
            continue;
        }
        match (live.metadata(path), expected) {
            (Ok(metadata), _) if linked(&metadata) => return Err(bound_fs::changed()),
            (Ok(metadata), Some(expected)) => {
                if !metadata.is_file() || live.read(path, LIVE_FILE_LIMIT)?.digest != *expected {
                    return Err(bound_fs::changed());
                }
            }
            // A file the run created where the live tree has one now: only an
            // identical file is accepted, anything else is a conflict.
            (Ok(metadata), None) => {
                let wanted = match after.get(path) {
                    Some(Node::File { digest, .. }) => digest,
                    _ => return Err(bound_fs::changed()),
                };
                if !metadata.is_file() || live.read(path, LIVE_FILE_LIMIT)?.digest != *wanted {
                    return Err(bound_fs::changed());
                }
            }
            (Err(error), _) if missing(&error) => {
                if expected.is_some() {
                    return Err(bound_fs::changed());
                }
            }
            (Err(error), _) => return Err(error),
        }
    }
    for directory in &changes.directories {
        if beneath_removed_file(directory) {
            continue;
        }
        if replaced(directory) {
            match live.metadata(directory) {
                Ok(metadata) if linked(&metadata) => return Err(bound_fs::changed()),
                Ok(_) => {}
                Err(error) if missing(&error) => {}
                Err(error) => return Err(error),
            }
            continue;
        }
        match live.metadata(directory) {
            Ok(metadata) if linked(&metadata) || !metadata.is_dir() => {
                return Err(bound_fs::changed());
            }
            Ok(_) => {}
            Err(error) if missing(&error) => {}
            Err(error) => return Err(error),
        }
    }
    // Apply. Removals first, so a file replaced by a directory, or the other
    // way round, finds its name free.
    for (path, expected) in &changes.removed_files {
        match live.metadata(path) {
            Ok(_) => {
                let file = live.read(path, LIVE_FILE_LIMIT)?;
                // An edit saved since the check keeps the file.
                if file.digest != *expected {
                    return Err(bound_fs::changed());
                }
                live.atomic_remove(path, (&file.identity, &file.digest))?;
            }
            Err(error) if missing(&error) => {}
            Err(error) => return Err(error),
        }
    }
    for path in &changes.removed_directories {
        let entries = match live.entries(path, writes.max_entries) {
            Ok(entries) => entries,
            // Already gone; nothing to remove.
            Err(error) if missing(&error) => continue,
            Err(error) => return Err(error),
        };
        // A directory still holding something the run did not own, such as a
        // withheld file, stays.
        if !entries.is_empty() {
            continue;
        }
        let directory = live.directory(path)?;
        let expected = identity(directory.handle())?;
        drop(directory);
        live.atomic_remove_directory(path, &expected)?;
    }
    for directory in &changes.directories {
        live.mkdir_all(directory)?;
    }
    for (path, expected) in &changes.writes {
        let file = staged.read(path, writes.max_bytes)?;
        match expected {
            Some(expected) => {
                let current = live.read(path, LIVE_FILE_LIMIT)?;
                if current.digest != *expected {
                    return Err(bound_fs::changed());
                }
                live.atomic_replace(
                    path,
                    Some((&current.identity, &current.digest)),
                    &file.bytes,
                )?;
            }
            None => match live.metadata(path) {
                // A file that appeared since the check is accepted only when
                // it holds what the run wrote.
                Ok(metadata) => {
                    if linked(&metadata)
                        || !metadata.is_file()
                        || live.read(path, LIVE_FILE_LIMIT)?.digest != file.digest
                    {
                        return Err(bound_fs::changed());
                    }
                }
                Err(error) if missing(&error) => {
                    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                        live.mkdir_all(parent)?;
                    }
                    live.create(path, &file.bytes, false)?;
                }
                Err(error) => return Err(error),
            },
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "publish_changes_tests.rs"]
mod tests;
