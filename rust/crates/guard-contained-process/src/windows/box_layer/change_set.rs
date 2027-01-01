//! What a run changed in one root's copy, as ordered steps.
use super::{git_data, Hold, Result, Withhold};
use crate::bound_fs::{Directory, ReadFile};
use crate::windows::publish_changes::{aliased, linked};
use guard_undo_journal::write_ahead::State;
use guard_undo_journal::{Budget, Limit};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// The key two spellings of one Windows name share.
pub(super) fn folded(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

/// What is left of a run's budget.
pub(super) struct Meter {
    entries: usize,
    bytes: u64,
    until: Instant,
}

impl Meter {
    pub(super) fn new(budget: &Budget) -> Self {
        Self {
            entries: budget.entries,
            bytes: budget.bytes,
            until: Instant::now() + budget.time,
        }
    }

    pub(super) fn entry(&mut self) -> Result<()> {
        if Instant::now() > self.until {
            return Err(Hold::OverBudget(Limit::Time));
        }
        self.entries = self
            .entries
            .checked_sub(1)
            .ok_or(Hold::OverBudget(Limit::Entries))?;
        Ok(())
    }

    pub(super) fn fits(&self, len: u64) -> Result<()> {
        match len <= self.bytes {
            true => Ok(()),
            false => Err(Hold::OverBudget(Limit::Bytes)),
        }
    }

    pub(super) fn bytes(&mut self, len: usize) -> Result<()> {
        self.fits(len as u64)?;
        self.bytes -= len as u64;
        Ok(())
    }

    pub(super) fn bytes_left(&self) -> usize {
        usize::try_from(self.bytes).unwrap_or(usize::MAX)
    }

    pub(super) fn entries_left(&self) -> usize {
        self.entries
    }

    /// A listing that ran past what is left reads as spent entries.
    pub(super) fn weigh(&self, error: io::Error) -> Hold {
        match error.kind() {
            io::ErrorKind::InvalidData => Hold::OverBudget(Limit::Entries),
            _ => Hold::Io(error),
        }
    }
}

/// The directories and files below a root.
#[derive(Default)]
pub(super) struct Tree {
    nodes: BTreeMap<PathBuf, State>,
    names: BTreeMap<String, PathBuf>,
}

impl Tree {
    pub(super) fn directory(&mut self, path: PathBuf) -> Result<()> {
        self.insert(path, State::Directory)
    }

    pub(super) fn file(&mut self, path: PathBuf, file: ReadFile) -> Result<()> {
        let len = file.bytes.len() as u64;
        self.insert(
            path,
            State::File {
                digest: file.digest,
                len,
            },
        )
    }

    /// Whether `path` is a folder here, in any letter case.
    pub(super) fn holds_directory(&self, path: &Path) -> bool {
        self.names
            .get(&folded(path))
            .and_then(|path| self.nodes.get(path))
            .is_some_and(|state| matches!(state, State::Directory))
    }

    /// A folder can be set to tell letter case apart. Two names that differ
    /// only in case are one file almost everywhere, so they are refused.
    fn insert(&mut self, path: PathBuf, state: State) -> Result<()> {
        if self.names.insert(folded(&path), path.clone()).is_some() {
            return Err(Hold::UnsafeEntry(path));
        }
        self.nodes.insert(path, state);
        Ok(())
    }
}

/// Reads a copy after its run. Nothing is skipped here, so a withheld name
/// the run made is seen and can be refused.
pub(super) fn survey(copy: &Path, meter: &mut Meter) -> Result<Tree> {
    let root = Directory::open(copy)?;
    let mut tree = Tree::default();
    let mut pending = vec![PathBuf::from(".")];
    while let Some(directory) = pending.pop() {
        for name in root
            .entries(&directory, meter.entries_left())
            .map_err(|error| meter.weigh(error))?
        {
            let child = match directory == Path::new(".") {
                true => PathBuf::from(&name),
                false => directory.join(&name),
            };
            meter.entry()?;
            let metadata = root.metadata(&child)?;
            if aliased(&name) || name.to_str().is_none() || linked(&metadata) {
                return Err(Hold::UnsafeEntry(child));
            }
            if metadata.is_dir() {
                tree.directory(child.clone())?;
                pending.push(child);
            } else if metadata.is_file() {
                meter.fits(metadata.len())?;
                let file = root.read(&child, meter.bytes_left()).map_err(|error| {
                    match error.kind() {
                        // A second name, or a file that changed as it was read.
                        io::ErrorKind::InvalidData => Hold::UnsafeEntry(child.clone()),
                        _ => Hold::Io(error),
                    }
                })?;
                meter.bytes(file.bytes.len())?;
                tree.file(child, file)?;
            } else {
                return Err(Hold::UnsafeEntry(child));
            }
        }
    }
    Ok(tree)
}

/// One path going from one state to another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Change {
    pub(super) path: PathBuf,
    pub(super) before: State,
    pub(super) after: State,
}

/// The changes between two trees in the order that applies them: removed
/// files, removed directories from the deepest up, new directories from the
/// top down, then files. A path that changes kind is removed and then made.
/// One withheld name refuses all of them.
pub(super) fn changes(before: &Tree, after: &Tree, withhold: Withhold<'_>) -> Result<Vec<Change>> {
    let mut removed_files = Vec::new();
    let mut removed_directories = Vec::new();
    let mut directories = Vec::new();
    let mut files = Vec::new();
    let change = |path: &PathBuf, before: &State, after: &State| Change {
        path: path.clone(),
        before: before.clone(),
        after: after.clone(),
    };
    for (path, state) in &before.nodes {
        match (state, after.nodes.get(path)) {
            (State::File { .. }, None | Some(State::Directory)) => {
                removed_files.push(change(path, state, &State::Absent));
            }
            (State::Directory, None | Some(State::File { .. })) => {
                removed_directories.push(change(path, state, &State::Absent));
            }
            _ => {}
        }
    }
    for (path, state) in &after.nodes {
        match (state, before.nodes.get(path)) {
            (State::Directory, Some(State::Directory)) => {}
            (State::Directory, _) => directories.push(change(path, &State::Absent, state)),
            (_, Some(old @ State::File { .. })) if old == state => {}
            (_, Some(old @ State::File { .. })) => files.push(change(path, old, state)),
            _ => files.push(change(path, &State::Absent, state)),
        }
    }
    removed_directories.reverse();
    let changes: Vec<Change> = [removed_files, removed_directories, directories, files]
        .into_iter()
        .flatten()
        .collect();
    match changes
        .iter()
        .find(|change| withhold(&change.path) || git_data(&change.path))
    {
        Some(change) => Err(Hold::WithheldName(change.path.clone())),
        None => Ok(changes),
    }
}
