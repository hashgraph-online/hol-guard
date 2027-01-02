//! The credentials near a search that have a second name, and the proof that
//! none has.
//!
//! A hard link raises the link count of every name of its file. When no
//! credential has a count above one, no other file is one of them, however
//! many files the search may reach. Reading the few places credentials live
//! then answers for a project whose package tree is too large to scan.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::{
    home_files, identity, FileKey, HOME_STORES, MAX_DEPTH, MAX_ENTRIES, MAX_WALK, SKIPPED,
};
use crate::shell_secret_read_support::classify_secret_path;

/// The most entries of a project one search reads for credentials beside it.
const MAX_PROJECT_ENTRIES: usize = 5_000;
/// How many folders above a search are looked at for its repository.
const MAX_ANCESTORS: usize = 64;
/// Whether nothing is there to read, as with a store the user never made or a
/// link that leads nowhere.
fn absent(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// Whether `path` is named like a GnuPG lock: `pubring.kbx.lock` and
/// `.#lk0x...` are two names of one file that holds a process number and a
/// host name. One left behind by a crash is often renamed, as in
/// `pubring.db.lock.stale`, or moved to a folder below. The name proves
/// nothing alone: a lock with a name outside `.gnupg`, or one not named like
/// a lock, is counted like a key.
fn gnupg_lock(path: &Path) -> bool {
    path.components().any(|part| part.as_os_str() == ".gnupg")
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name.starts_with(".#lk") || name.ends_with(".lock") || name.contains(".lock.")
            })
}

/// How much one reading may take, shared by every thread that reads.
struct Budget {
    entries: AtomicUsize,
    limit: usize,
    stop: Instant,
}

impl Budget {
    fn new(limit: usize, stop: Instant) -> Self {
        Self {
            entries: AtomicUsize::new(0),
            limit,
            stop,
        }
    }

    fn late(&self) -> bool {
        Instant::now() >= self.stop
    }

    /// Counts one more entry, and whether that is one too many.
    fn spent(&self) -> bool {
        self.entries.fetch_add(1, Ordering::Relaxed) >= self.limit || self.late()
    }
}

/// The credentials a recursive search below one folder could print under
/// another name: those with more than one name in the home folder's stores
/// and in the project the folder belongs to.
///
/// A credential nearly always has one name, so the set is empty and the
/// search costs nothing more. Only a match found here stops a search. A
/// store or project too large to read in the budget adds what was read,
/// nearest its top first, since refusing every search in a large project
/// would protect no named file. This is a second line of defense: making
/// such a link is itself reviewed, and Git does not carry one.
#[derive(Default)]
pub(crate) struct LinkedCredentials {
    found: HashSet<FileKey>,
    /// Those of `found` that belong to the home folder.
    home: HashSet<FileKey>,
    /// How many names each GnuPG lock was seen under, and how many it has.
    locks: HashMap<FileKey, (u64, u64)>,
    /// Some place was too large to read to its end, or could not be read.
    unfinished: bool,
}

impl LinkedCredentials {
    /// Those the home folder's own files and stores name.
    pub(crate) fn in_home(home: &Path) -> Self {
        Self::in_home_until(home, None)
    }

    /// The same, with no walk going on past `stop`.
    fn in_home_until(home: &Path, stop: Option<Instant>) -> Self {
        let budget = || {
            let own = Instant::now() + MAX_WALK;
            Budget::new(MAX_ENTRIES, stop.map_or(own, |stop| own.min(stop)))
        };
        let mut found = Self::default();
        for file in home_files(home) {
            if let Some((key, _)) = found.add(&file, Some(home)) {
                found.found.insert(key);
            }
        }
        // The home folder's own files are listed, not only looked up: some,
        // such as `identity.p12`, are known by their extension. That listing
        // has its own budget, so a crowded store cannot use it up.
        let top = vec![(home.to_path_buf(), 0)];
        found.read(top, &budget(), Some(home), |_| false);
        let stores = HOME_STORES.iter().map(|store| (home.join(store), 2));
        found.read(stores.collect(), &budget(), Some(home), |_| false);
        found.home.clone_from(&found.found);
        found
    }

    /// Those the project `base` holds, nearest its top first. Package trees
    /// and `.git` are left out, as in the search a direct read makes.
    /// `ordinary` answers for a name that no rule can match.
    pub(crate) fn in_project(
        base: &Path,
        home_dir: Option<&Path>,
        ordinary: fn(&str) -> bool,
    ) -> Self {
        let mut found = Self::default();
        let folders = vec![(base.to_path_buf(), MAX_DEPTH)];
        let budget = Budget::new(MAX_PROJECT_ENTRIES, Instant::now() + MAX_WALK);
        found.read(folders, &budget, home_dir, ordinary);
        found
    }

    /// The project a search of `root` belongs to: its repository, or without
    /// one the working folder that holds it, or else the folder above it. A
    /// folder that holds the home folder is not a project, so there only
    /// `root` itself is.
    pub(crate) fn project<'a>(
        root: &'a Path,
        cwd: Option<&Path>,
        home_dir: Option<&Path>,
    ) -> &'a Path {
        let above = |folder: &&Path| folder != &root && Some(*folder) == cwd;
        root.ancestors()
            .take(MAX_ANCESTORS)
            .find(|folder| std::fs::symlink_metadata(folder.join(".git")).is_ok())
            .or_else(|| root.ancestors().find(above))
            .or_else(|| root.parent())
            .filter(|base| home_dir.is_none_or(|home| !home.starts_with(base)))
            .unwrap_or(root)
    }

    pub(crate) fn merge(&mut self, other: Self) {
        self.found.extend(other.found);
        self.home.extend(other.home);
        self.unfinished |= other.unfinished;
    }

    /// Adds what each folder lists, down to the depth given beside it.
    fn read(
        &mut self,
        folders: Vec<(PathBuf, usize)>,
        budget: &Budget,
        home_dir: Option<&Path>,
        ordinary: fn(&str) -> bool,
    ) {
        let mut pending = std::collections::VecDeque::from(folders);
        while let Some((folder, deeper)) = pending.pop_front() {
            if !self.list(&folder, deeper, budget, home_dir, ordinary, |found| {
                pending.push_back(found);
            }) {
                break;
            }
        }
        self.settle_locks();
    }

    /// Counts each lock that has a name where none was seen like a key.
    fn settle_locks(&mut self) {
        let elsewhere = self.locks.drain().filter(|(_, (seen, all))| seen < all);
        self.found.extend(elsewhere.map(|(key, _)| key));
    }

    /// Adds what one folder lists and hands on the folders to read below it.
    /// Answers `false` once the budget is spent.
    fn list(
        &mut self,
        folder: &Path,
        deeper: usize,
        budget: &Budget,
        home_dir: Option<&Path>,
        ordinary: fn(&str) -> bool,
        mut below: impl FnMut((PathBuf, usize)),
    ) -> bool {
        if budget.late() {
            self.unfinished = true;
            return false;
        }
        let listing = match std::fs::read_dir(folder) {
            Ok(listing) => listing,
            Err(error) => {
                self.unfinished |= !absent(&error);
                return true;
            }
        };
        // Below a credential folder every name counts. Elsewhere a name no
        // rule can match is passed over without a `stat`.
        let probe = folder.join("x");
        let kept = classify_secret_path(&probe.to_string_lossy(), None, home_dir).is_some();
        for entry in listing {
            let Ok(entry) = entry else {
                self.unfinished = true;
                continue;
            };
            if budget.spent() {
                self.unfinished = true;
                return false;
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            match entry.file_type() {
                // A credential that is a symbolic link is the file it
                // leads to, wherever that is kept.
                Ok(kind) if !kind.is_dir() && (kept || !ordinary(&name)) => {
                    if let Some((key, links)) = self.add(&entry.path(), home_dir) {
                        // A symbolic link is not one of the file's names.
                        let seen = u64::from(kind.is_file());
                        self.locks.entry(key).or_insert((0, links)).0 += seen;
                    }
                }
                Ok(kind) if kind.is_dir() && deeper > 0 && !SKIPPED.contains(&name.as_ref()) => {
                    below((entry.path(), deeper - 1));
                }
                Ok(_) => {}
                Err(_) => self.unfinished = true,
            }
        }
        true
    }

    /// Counts the file at `path` when it is a credential with a second name.
    /// A GnuPG lock is handed back with its link count instead.
    fn add(&mut self, path: &Path, home_dir: Option<&Path>) -> Option<(FileKey, u64)> {
        let Some((key, links)) = identity(path, true) else {
            self.unfinished |= std::fs::metadata(path).is_err_and(|error| !absent(&error));
            return None;
        };
        // The link count comes first: one `stat` settles nearly every file.
        if links < 2 || classify_secret_path(&path.to_string_lossy(), None, home_dir).is_none() {
            return None;
        }
        if gnupg_lock(path) {
            return Some((key, links));
        }
        self.found.insert(key);
        None
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.found.is_empty()
    }

    /// Whether `path` leads to one of these credentials. A project's own
    /// credential under a name that says so, such as an ignored `.env`, is
    /// for the checks that read names. One of the home folder counts under
    /// any name, since those checks pass over test fixtures.
    pub(crate) fn hold(&self, path: &Path) -> bool {
        !self.is_empty()
            && identity(path, true).is_some_and(|(key, _)| {
                self.home.contains(&key)
                    || self.found.contains(&key)
                        && classify_secret_path(&path.to_string_lossy(), None, None).is_none()
            })
    }
}

/// The most entries of a project the proof reads.
#[cfg(unix)]
const MAX_PROOF_ENTRIES: usize = 100_000;
/// How many threads read a project for the proof.
#[cfg(unix)]
const PROOF_THREADS: usize = 4;

/// Whether no credential [`super::any_linked_secret`] would compare a file
/// with has a second name. Only places read to the end prove it: one too
/// large to finish within `longest`, or that could not be read, answers
/// `false`, and so does a credential found with a second name.
#[cfg(unix)]
pub(crate) fn no_credential_has_a_second_name(
    cwd: &Path,
    home_dir: Option<&Path>,
    longest: Duration,
) -> bool {
    let budget = Budget::new(MAX_PROOF_ENTRIES, Instant::now() + longest);
    if budget.late() {
        return false;
    }
    let found = home_dir.map_or_else(LinkedCredentials::default, |home| {
        LinkedCredentials::in_home_until(home, Some(budget.stop))
    });
    if !found.is_empty() || found.unfinished {
        return false;
    }
    let mut level = vec![(cwd.to_path_buf(), MAX_DEPTH)];
    while !level.is_empty() {
        let Some(below) = read_level(&level, &budget, home_dir) else {
            return false;
        };
        level = below;
    }
    !budget.late()
}

/// Reads folders of one depth on a few threads, since most of the time goes
/// to waiting for the disk, and answers with the folders below them. None is
/// when a credential has a second name or some folder was not read to its end.
#[cfg(unix)]
fn read_level(
    level: &[(PathBuf, usize)],
    budget: &Budget,
    home_dir: Option<&Path>,
) -> Option<Vec<(PathBuf, usize)>> {
    let next = AtomicUsize::new(0);
    let read = || {
        let mut found = LinkedCredentials::default();
        let mut below = Vec::new();
        while let Some((folder, deeper)) = level.get(next.fetch_add(1, Ordering::Relaxed)) {
            let ordinary = crate::secret_path_walk::is_ordinary;
            let done = found.list(folder, *deeper, budget, home_dir, ordinary, |folder| {
                below.push(folder);
            });
            found.settle_locks();
            if !done || found.unfinished || !found.is_empty() {
                return None;
            }
        }
        Some(below)
    };
    std::thread::scope(|scope| {
        let others: Vec<_> = (1..PROOF_THREADS.min(level.len()))
            .filter_map(|_| std::thread::Builder::new().spawn_scoped(scope, read).ok())
            .collect();
        let mut below = read();
        for other in others {
            let more = other.join().ok().flatten();
            below = below.zip(more).map(|(mut all, more)| {
                all.extend(more);
                all
            });
        }
        below
    })
}
