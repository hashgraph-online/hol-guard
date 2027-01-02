//! What a run changed in one root's copy, as ordered steps.
use super::{git_data, Hold, Result, Withhold};
use crate::bound_fs::Directory;
use crate::windows::publish_changes::{aliased, linked};
use crate::windows::tree_files::{self, Bytes};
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

    pub(super) fn in_time(&self) -> Result<()> {
        match Instant::now() > self.until {
            true => Err(Hold::OverBudget(Limit::Time)),
            false => Ok(()),
        }
    }

    pub(super) fn entry(&mut self) -> Result<()> {
        self.in_time()?;
        self.entries = self
            .entries
            .checked_sub(1)
            .ok_or(Hold::OverBudget(Limit::Entries))?;
        Ok(())
    }

    /// What is left of the bytes, for the threads that read the files.
    pub(super) fn bytes(&self) -> Bytes {
        Bytes::new(0, usize::try_from(self.bytes).unwrap_or(usize::MAX))
    }

    /// Counts what those threads read. Each looks at the time only before a
    /// file, so files that were slow to read are noticed here.
    pub(super) fn spend(&mut self, bytes: Bytes) -> Result<()> {
        self.bytes = self.bytes.saturating_sub(bytes.used() as u64);
        self.in_time()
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

    pub(super) fn file(&mut self, path: PathBuf, len: u64, digest: String) -> Result<()> {
        self.insert(path, State::File { digest, len })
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
    let mut files = Vec::new();
    let mut pending = vec![PathBuf::from(".")];
    while let Some(directory) = pending.pop() {
        for (name, metadata) in root
            .listed(&directory, meter.entries_left())
            .map_err(|error| meter.weigh(error))?
        {
            let child = match directory == Path::new(".") {
                true => PathBuf::from(&name),
                false => directory.join(&name),
            };
            meter.entry()?;
            if aliased(&name) || name.to_str().is_none() || linked(&metadata) {
                return Err(Hold::UnsafeEntry(child));
            }
            if metadata.is_dir() {
                tree.directory(child.clone())?;
                pending.push(child);
            } else if metadata.is_file() {
                files.push(child);
            } else {
                return Err(Hold::UnsafeEntry(child));
            }
        }
    }
    let bytes = meter.bytes();
    let read = tree_files::each(&files, |file| {
        meter.in_time()?;
        match tree_files::digest(&root, file, &bytes) {
            Ok(Some(read)) => Ok(read),
            Ok(None) => Err(Hold::OverBudget(Limit::Bytes)),
            // A second name, or a file that changed as it was read.
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                Err(Hold::UnsafeEntry(file.to_path_buf()))
            }
            Err(error) => Err(Hold::Io(error)),
        }
    })?;
    meter.spend(bytes)?;
    root.verify()?;
    for (file, (len, digest)) in files.into_iter().zip(read) {
        tree.file(file, len, digest)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn files_that_were_slow_to_read_run_out_of_time() {
        let meter = |time| {
            Meter::new(&Budget {
                entries: 10,
                bytes: 10,
                time,
            })
        };
        let mut slow = meter(Duration::from_millis(1));
        let bytes = slow.bytes();
        std::thread::sleep(Duration::from_millis(40));
        assert!(matches!(
            slow.spend(bytes),
            Err(Hold::OverBudget(Limit::Time))
        ));
        let mut quick = meter(Duration::from_secs(600));
        let bytes = quick.bytes();
        assert!(bytes.take(4));
        assert!(quick.spend(bytes).is_ok());
        assert_eq!(quick.bytes, 6);
    }
}
