//! One live root as a list of changes would leave it, and the single checked
//! write that applies one change.
use super::change_set::{folded, Change};
use super::streams::carries_more;
use super::{git_data, Hold, Result, Withhold};
use crate::bound_fs::{identity, Directory};
use crate::windows::publish_changes::linked;
use guard_undo_journal::write_ahead::State;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

/// The most the atomic file operations compare.
pub(super) const FILE_LIMIT: u64 = 256 * 1024 * 1024;

/// What a live path holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Seen {
    Known(State),
    /// A link, a file with a second name, a file too large to compare, or a
    /// path that cannot be read. It matches no recorded state.
    Other,
}

/// How a change stands against the live root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Weight {
    Apply,
    /// The live path already holds the outcome; there is nothing to undo.
    Done,
    /// A removed directory still holds a name Guard withholds, which the run
    /// never saw. It stays.
    Keep,
    Conflict,
}

/// A live root with the changes weighed so far applied on paper.
pub(super) struct View<'a> {
    live: &'a Directory,
    planned: BTreeMap<String, State>,
    withhold: Option<Withhold<'a>>,
    kept: BTreeSet<String>,
}

impl<'a> View<'a> {
    pub(super) fn new(live: &'a Directory) -> Self {
        Self {
            live,
            planned: BTreeMap::new(),
            withhold: None,
            kept: BTreeSet::new(),
        }
    }

    /// A view that knows which names the copy was made without.
    pub(super) fn without(live: &'a Directory, withhold: Withhold<'a>) -> Self {
        Self {
            withhold: Some(withhold),
            ..Self::new(live)
        }
    }

    pub(super) fn weigh(&mut self, change: &Change) -> Weight {
        let now = self.state(&change.path);
        if now == Seen::Known(change.after.clone()) {
            return Weight::Done;
        }
        if now != Seen::Known(change.before.clone()) {
            return Weight::Conflict;
        }
        if change.after == State::Absent {
            if change.before == State::Directory {
                match self.leftover(&change.path) {
                    Some(Leftover::Nothing) => {}
                    Some(Leftover::Withheld) => {
                        self.kept.insert(folded(&change.path));
                        return Weight::Keep;
                    }
                    Some(Leftover::Added) | None => return Weight::Conflict,
                }
            }
        } else if parent(&change.path)
            .is_some_and(|parent| self.state(parent) != Seen::Known(State::Directory))
        {
            return Weight::Conflict;
        }
        self.planned
            .insert(folded(&change.path), change.after.clone());
        Weight::Apply
    }

    pub(super) fn state(&self, path: &Path) -> Seen {
        let mut made = false;
        let mut above: Vec<&Path> = path.ancestors().skip(1).collect();
        above.pop();
        for ancestor in above.into_iter().rev() {
            match self.node(ancestor, made) {
                Seen::Known(State::Directory) => {}
                Seen::Known(_) => return Seen::Known(State::Absent),
                Seen::Other => return Seen::Other,
            }
            made |= self.planned.contains_key(&folded(ancestor));
        }
        self.node(path, made)
    }

    /// `made` says a directory above is itself planned, so what is below it
    /// is only what is planned too.
    fn node(&self, path: &Path, made: bool) -> Seen {
        if let Some(state) = self.planned.get(&folded(path)) {
            return Seen::Known(state.clone());
        }
        if made {
            return Seen::Known(State::Absent);
        }
        let metadata = match self.live.metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Seen::Known(State::Absent);
            }
            Err(_) => return Seen::Other,
        };
        if linked(&metadata) || metadata.len() > FILE_LIMIT {
            Seen::Other
        } else if metadata.is_dir() {
            Seen::Known(State::Directory)
        } else {
            match self.live.read(path, FILE_LIMIT as usize) {
                Ok(file) => Seen::Known(State::File {
                    digest: file.digest,
                    len: file.bytes.len() as u64,
                }),
                Err(_) => Seen::Other,
            }
        }
    }

    /// What a live directory would still hold once the changes weighed so
    /// far are made. An entry the copy never had was added by someone else
    /// while the run was going.
    fn leftover(&self, directory: &Path) -> Option<Leftover> {
        let mut left = Leftover::Nothing;
        for name in self.live.entries(directory, usize::MAX).ok()? {
            let child = directory.join(name);
            let key = folded(&child);
            if self.planned.get(&key) == Some(&State::Absent) {
                continue;
            }
            let withheld = self
                .withhold
                .is_some_and(|withhold| withhold(&child) || git_data(&child));
            if !withheld && !self.kept.contains(&key) {
                return Some(Leftover::Added);
            }
            left = Leftover::Withheld;
        }
        Some(left)
    }
}

enum Leftover {
    Nothing,
    /// Only names the copy was made without.
    Withheld,
    Added,
}

fn parent(path: &Path) -> Option<&Path> {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
}

/// Applies one change after checking the live path once more. `content` is
/// the new file's bytes. Existing files are replaced and removed against the
/// identity that was just read, so a path that changes in between is left as
/// it is.
pub(super) fn apply(live: &Directory, change: &Change, content: Option<&[u8]>) -> Result<()> {
    let path = &change.path;
    let changed = || Hold::LiveChanged(path.clone());
    if change.before != State::Absent
        && carries_more(live, change).map_err(|error| raced(error, path))?
    {
        return Err(changed());
    }
    match (&change.before, &change.after) {
        (State::File { digest, .. }, after) => {
            let file = live
                .read(path, FILE_LIMIT as usize)
                .map_err(|error| raced(error, path))?;
            if file.digest != *digest {
                return Err(changed());
            }
            let expected = (&file.identity, file.digest.as_str());
            match (after, content) {
                (State::Absent, _) => live.atomic_remove(path, expected),
                (State::File { .. }, Some(bytes)) => {
                    live.atomic_replace(path, Some(expected), bytes)
                }
                _ => return Err(changed()),
            }
        }
        (State::Directory, State::Absent) => {
            if !live
                .entries(path, usize::MAX)
                .map_err(|error| raced(error, path))?
                .is_empty()
            {
                return Err(changed());
            }
            let directory = live.directory(path)?;
            let expected = identity(directory.handle())?;
            drop(directory);
            live.atomic_remove_directory(path, &expected)
        }
        (State::Absent, State::Directory) => {
            if View::new(live).state(path) != Seen::Known(State::Absent) {
                return Err(changed());
            }
            live.mkdir_all(path)
        }
        (State::Absent, State::File { .. }) => match content {
            Some(bytes) => live.atomic_replace(path, None, bytes),
            None => return Err(changed()),
        },
        _ => return Err(changed()),
    }
    .map_err(|error| raced(error, path))
}

/// The checks inside the bound operations report a changed path as invalid
/// data, or as missing or existing.
fn raced(error: io::Error, path: &Path) -> Hold {
    match error.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::NotFound | io::ErrorKind::AlreadyExists => {
            Hold::LiveChanged(PathBuf::from(path))
        }
        _ => Hold::Io(error),
    }
}
