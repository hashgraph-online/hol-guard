//! Before-and-after capture for a box that writes the workspace in place.
//!
//! [`Snapshot::take`] keeps every entry of a writable root before the run,
//! cloning regular files where the volume allows. [`Snapshot::settle`] walks
//! the root after the run and drops every entry the run left alone, judged
//! by inode and change time: user space cannot set a change time back, so a
//! file that kept both was not written. What is left is the run's record.
//!
//! The full snapshot is published before the run starts, so what it kept
//! stays restorable if the run's process dies or settling fails. Settling
//! then replaces it with the trimmed record.
//!
//! [`Snapshot::take_scoped`] keeps only named paths under a root, with the
//! directories above them: a linked worktree's shared `.git`, where a run may
//! write the refs, the reflogs, the objects and its own admin entry, and
//! nothing else.
//!
//! The sealed variants, [`Snapshot::take_sealed`] and
//! [`Snapshot::take_metadata_sealed`], are for a run whose sandbox seals the
//! repository's objects: they leave the object store and the remote-tracking
//! refs out.

use std::collections::{HashMap, HashSet};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use nix::sys::stat::FileStat;

use crate::at::{self, Kind};
use crate::capture::{list, Capture};
use crate::catalog::Catalog;
use crate::git_seal::GitSeal;
use crate::record::{decode, encode, Prior};
use crate::store::CallWriter;
use crate::tree_plan::Plan;
use crate::trees;
use crate::{unavailable, Budget, JournalError, Result};

/// The identity a later walk compares against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mark {
    kind: Kind,
    ino: u64,
    ctime: (i64, i64),
    mode: u32,
}

impl Mark {
    fn of(stat: &FileStat, kind: Kind) -> Mark {
        Mark {
            kind,
            ino: stat.st_ino,
            ctime: (stat.st_ctime, stat.st_ctime_nsec),
            mode: at::mode(stat),
        }
    }

    /// Whether `now` is this entry untouched. A directory is judged by its
    /// mode alone: its entries are judged one by one.
    fn unchanged(&self, now: &Mark) -> bool {
        self.kind == now.kind
            && match self.kind {
                Kind::Dir => self.mode == now.mode,
                _ => self.ino == now.ino && self.ctime == now.ctime,
            }
    }
}

/// A writable root kept before a run.
#[derive(Debug)]
pub struct Snapshot {
    writer: CallWriter,
    root: PathBuf,
    marks: HashMap<Vec<u8>, Mark>,
    /// Directories the walk skipped as rebuildable. Removing a catalog
    /// marker during the run makes a later walk enter one; it is not new.
    excluded: HashSet<Vec<u8>>,
    /// The named paths of a scoped snapshot, or `None` for the whole root.
    scope: Option<Vec<Vec<u8>>>,
    /// Whether rebuildable directories are left out (see
    /// [`Snapshot::take_metadata`]).
    exclusions: bool,
    /// The Git entries the run's sandbox seals, left out of both walks.
    seal: GitSeal,
}

/// Where a path sits against a scope.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// A named path or a path under one: kept.
    In,
    /// A directory above a named path: entered, kept as a directory.
    Above,
    /// Anything else: not looked at.
    Out,
}

fn reach(scope: Option<&[Vec<u8>]>, path: &[u8]) -> Reach {
    let Some(scope) = scope else {
        return Reach::In;
    };
    let under = |outer: &[u8], inner: &[u8]| {
        inner.len() > outer.len() && inner.starts_with(outer) && inner[outer.len()] == b'/'
    };
    if scope
        .iter()
        .any(|named| named == path || under(named, path))
    {
        Reach::In
    } else if scope.iter().any(|named| under(path, named)) {
        Reach::Above
    } else {
        Reach::Out
    }
}

impl Snapshot {
    /// Keeps every entry under the writer's root outside rebuildable
    /// directories.
    pub fn take(writer: CallWriter, budget: Budget) -> Result<Snapshot> {
        Self::capture(writer, None, budget, true, GitSeal::Off)
    }

    /// [`Snapshot::take`] for a run whose sandbox seals the objects of the
    /// root's `.git`: those, and its remote-tracking refs, are left out.
    pub fn take_sealed(writer: CallWriter, budget: Budget) -> Result<Snapshot> {
        Self::capture(writer, None, budget, true, GitSeal::Checkout)
    }

    /// Keeps each of `scope`, paths relative to the writer's root, with
    /// everything under it, and the directories above it. A named path
    /// that is missing now and present after the run is recorded as new.
    pub fn take_scoped(
        writer: CallWriter,
        scope: Vec<Vec<u8>>,
        budget: Budget,
    ) -> Result<Snapshot> {
        Self::capture(writer, Some(scope), budget, true, GitSeal::Off)
    }

    /// [`Snapshot::take_scoped`] for Git metadata: nothing in it is a
    /// rebuildable cache, even where a name matches one. A linked worktree
    /// named `node_modules` keeps its admin entry at
    /// `.git/worktrees/node_modules`, and its index must still be kept.
    pub fn take_metadata(
        writer: CallWriter,
        scope: Vec<Vec<u8>>,
        budget: Budget,
    ) -> Result<Snapshot> {
        Self::metadata(writer, scope, budget, GitSeal::Off)
    }

    /// [`Snapshot::take_metadata`] for a run whose sandbox seals the objects
    /// of the shared `.git` at the root: those, and its remote-tracking
    /// refs, are left out.
    pub fn take_metadata_sealed(
        writer: CallWriter,
        scope: Vec<Vec<u8>>,
        budget: Budget,
    ) -> Result<Snapshot> {
        Self::metadata(writer, scope, budget, GitSeal::Shared)
    }

    fn metadata(
        mut writer: CallWriter,
        scope: Vec<Vec<u8>>,
        budget: Budget,
        seal: GitSeal,
    ) -> Result<Snapshot> {
        writer.mark_metadata();
        Self::capture(writer, Some(scope), budget, false, seal)
    }

    /// Removes the published snapshot of a run that never started.
    pub fn discard(self) -> Result<()> {
        self.writer.discard()
    }

    fn capture(
        mut writer: CallWriter,
        scope: Option<Vec<Vec<u8>>>,
        budget: Budget,
        exclusions: bool,
        seal: GitSeal,
    ) -> Result<Snapshot> {
        let root = writer.root().to_path_buf();
        let root_fd = at::open_root(&root).map_err(unavailable("cannot open a writable root"))?;
        let root_stat = nix::sys::stat::fstat(root_fd.as_fd())
            .map_err(unavailable("cannot open a writable root"))?;
        let mut marks = HashMap::new();
        let mut excluded = HashSet::new();
        let mut plan = Plan::new(root_stat.st_ino);
        if at::mode(&root_stat) & 0o700 != 0o700 {
            plan.partial(&[]);
        }
        if scope.is_some() {
            plan.partial(&[]);
        }
        {
            let mut capture = Capture::new(&mut writer, &root, budget)?;
            let scope = scope.as_deref();
            let mut visit =
                |dir: BorrowedFd<'_>, path: &[u8], stat: &FileStat, kind: Kind| -> Result<bool> {
                    let reached = reach(scope, path);
                    match reached {
                        Reach::Out => {
                            plan.left_out(path);
                            return Ok(false);
                        }
                        Reach::Above if kind != Kind::Dir => {
                            plan.left_out(path);
                            return Ok(false);
                        }
                        _ => {}
                    }
                    capture.tick()?;
                    marks.insert(path.to_vec(), Mark::of(stat, kind));
                    match kind {
                        Kind::File => plan.file(
                            path,
                            at::mode(stat),
                            u64::try_from(stat.st_size).unwrap_or(0),
                        ),
                        Kind::Link => {
                            let target = at::read_link(dir, crate::capture::leaf_of(path))
                                .map_err(unavailable("cannot read a link"))?;
                            let target = encode(&target);
                            plan.link(path, Prior::Link { target });
                        }
                        Kind::Dir => {
                            let mode = at::mode(stat);
                            plan.dir(path, stat.st_ino, Prior::Dir { mode });
                            if reached == Reach::Above {
                                plan.partial(path);
                            }
                        }
                        // A socket or a pipe has no contents to keep, but it
                        // is marked, so settling never takes it for new.
                        Kind::Other => plan.left_out(path),
                    }
                    Ok(kind == Kind::Dir)
                };
            // An object with a second name is kept: the box can rewrite it
            // through that name, which the seal does not cover.
            let mut skip = |parent: &Path, name: &[u8], path: &[u8], kind: Kind, shared: bool| {
                (seal.left_out(path, kind) && (kind != Kind::File || !shared))
                    || (exclusions
                        && kind == Kind::Dir
                        && Catalog::shipped().rebuildable(parent, at::name(name)))
            };
            walk(
                &root,
                root_fd
                    .try_clone()
                    .map_err(unavailable("cannot open a writable root"))?,
                &[],
                &mut visit,
                &mut skip,
                &mut excluded,
            )?;
            for path in &excluded {
                plan.left_out(path);
            }
            plan.keep(&mut capture, root_fd.as_fd())?;
        }
        writer.publish()?;
        Ok(Snapshot {
            writer,
            root,
            marks,
            excluded,
            scope,
            exclusions,
            seal,
        })
    }

    pub fn call(&self) -> &str {
        self.writer.call()
    }

    /// Compares the root with the snapshot and publishes the record of what
    /// the run changed. `None` when it changed nothing. Settling never holds:
    /// the run has already happened, so an entry this walk cannot judge is
    /// kept. When settling fails, the full snapshot stays published. A walk
    /// that could not read the whole root keeps its record provisional,
    /// including an empty record when every captured entry was judged
    /// unchanged. An unobserved new path cannot be restored as absent.
    pub fn settle(self) -> Result<Option<String>> {
        let (now, complete) = self.current();
        self.settle_against(now, complete)
    }

    fn settle_against(
        mut self,
        now: HashMap<Vec<u8>, Mark>,
        complete: bool,
    ) -> Result<Option<String>> {
        if !complete {
            self.writer.keep_provisional();
        }
        let mut unchanged = HashSet::new();
        for (path, mark) in &self.marks {
            if now.get(path).is_some_and(|current| mark.unchanged(current)) {
                unchanged.insert(path.clone());
            }
        }
        let mut drop_blobs = Vec::new();
        let mut dropped_trees = HashSet::new();
        let mut kept_trees = HashSet::new();
        let mut unchanged_in_trees = Vec::new();
        self.writer.retain(|kept| {
            let path = decode(&kept.path).unwrap_or_default();
            let keep = !unchanged.contains(&path);
            if let Prior::File { blob, .. } = &kept.prior {
                match (keep, trees::tree_of(blob)) {
                    (true, Some(tree)) => {
                        kept_trees.insert(tree.to_owned());
                    }
                    (false, Some(tree)) => {
                        dropped_trees.insert(tree.to_owned());
                        unchanged_in_trees.push(blob.clone());
                    }
                    (false, None) => drop_blobs.push(blob.clone()),
                    (true, None) => {}
                }
            }
            keep
        });
        // A tree is removed whole, and only when no kept file is in it.
        let drop_trees: Vec<PathBuf> = dropped_trees
            .difference(&kept_trees)
            .map(|tree| self.writer.blob_path(tree))
            .collect();
        // A tree that stays holds its unchanged files too: they go, so the
        // journal keeps no more than the record counts.
        let drop_blobs: Vec<String> = drop_blobs
            .into_iter()
            .chain(unchanged_in_trees.into_iter().filter(|blob| {
                trees::parse(blob)
                    .is_some_and(|(tree, inner)| inner.is_some() && kept_trees.contains(tree))
            }))
            .collect();
        let blobs_dir = self.writer.blobs_dir().to_path_buf();
        let mut created: Vec<&Vec<u8>> = now
            .keys()
            .filter(|path| {
                !self.marks.contains_key(*path)
                    && !self.excluded.contains(*path)
                    && reach(self.scope.as_deref(), path) == Reach::In
                    && self.parent_was_kept(path)
            })
            .collect();
        created.sort();
        for path in created {
            self.writer.keep(path, Prior::Absent);
        }
        let Snapshot { writer, .. } = self;
        let gate = writer.restore_gate()?;
        let session = writer.session_dir();
        let call = writer.commit()?;
        if call.is_some() {
            // No restore that planned from the full snapshot is still
            // applying it. Also make the replacement record durable before
            // removing copies that the old record would need after a crash.
            if remove_trimmed_blobs(&blobs_dir, &drop_blobs, |dir| {
                std::fs::File::open(dir)?.sync_all()
            }) {
                for tree in drop_trees {
                    trees::discard_dir(&tree, &session);
                }
            }
        }
        drop(gate);
        Ok(call)
    }

    fn parent_was_kept(&self, path: &[u8]) -> bool {
        match path.iter().rposition(|byte| *byte == b'/') {
            None => true,
            Some(cut) => self
                .marks
                .get(&path[..cut])
                .is_some_and(|mark| mark.kind == Kind::Dir),
        }
    }

    /// The root as it is now: every kept entry, and the first level of each
    /// entry the run created. A new directory is not entered: restoring its
    /// absence removes all of it. Also whether the walk read the whole root.
    fn current(&self) -> (HashMap<Vec<u8>, Mark>, bool) {
        let mut now = HashMap::new();
        let Ok(root_fd) = at::open_root(&self.root) else {
            return (now, false);
        };
        let marks = &self.marks;
        let mut visit =
            |_: BorrowedFd<'_>, path: &[u8], stat: &FileStat, kind: Kind| -> Result<bool> {
                now.insert(path.to_vec(), Mark::of(stat, kind));
                Ok(kind == Kind::Dir && marks.get(path).is_some_and(|mark| mark.kind == Kind::Dir))
            };
        // A walk that fails part way leaves the rest unjudged, which keeps it.
        let (exclusions, seal) = (self.exclusions, self.seal);
        // A directory the capture entered is entered again, even when a
        // marker file the run added now makes it rebuildable, so what the
        // run did inside it is still judged.
        // Sealed entries the capture did not keep stay unmarked, so the run's
        // new objects and refs are not recorded as created.
        let mut skip = |parent: &Path, name: &[u8], path: &[u8], kind: Kind, _: bool| {
            (seal.left_out(path, kind) || seal.is_loose_directory(path, kind))
                && !marks.contains_key(path)
                || exclusions
                    && kind == Kind::Dir
                    && !marks.get(path).is_some_and(|mark| mark.kind == Kind::Dir)
                    && Catalog::shipped().rebuildable(parent, at::name(name))
        };
        let complete = walk(
            &self.root,
            root_fd,
            &[],
            &mut visit,
            &mut skip,
            &mut HashSet::new(),
        )
        .is_ok();
        (now, complete)
    }
}

type Visit<'v> = dyn FnMut(BorrowedFd<'_>, &[u8], &FileStat, Kind) -> Result<bool> + 'v;
/// Whether to skip an entry, by its parent, its name, its path, its kind and
/// whether it has more than one name.
type Skip<'s> = dyn FnMut(&Path, &[u8], &[u8], Kind, bool) -> bool + 's;

/// Walks `dir` (the root, or the directory at `prefix` under it) depth
/// first, in name order, never following a link and never looking at an
/// entry `skip` names (a rebuildable directory, or one the seal leaves out),
/// whose path goes into `excluded`. `visit` says whether to enter a directory.
fn walk(
    root: &Path,
    dir: OwnedFd,
    prefix: &[u8],
    visit: &mut Visit<'_>,
    skip: &mut Skip<'_>,
    excluded: &mut HashSet<Vec<u8>>,
) -> Result<()> {
    let parent_path = root.join(at::name(prefix));
    for name in list(&dir)? {
        let mut path = prefix.to_vec();
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(&name);
        let Some(stat) =
            at::stat(dir.as_fd(), &name).map_err(unavailable("cannot read a writable root"))?
        else {
            continue;
        };
        let kind = at::kind(&stat);
        if skip(&parent_path, &name, &path, kind, stat.st_nlink > 1) {
            excluded.insert(path);
            continue;
        }
        if visit(dir.as_fd(), &path, &stat, kind)? {
            match at::open_dir(dir.as_fd(), &name) {
                Ok(child) => walk(root, child, &path, visit, skip, excluded)?,
                Err(_) => return Err(JournalError::Unavailable("cannot read a writable root")),
            }
        }
    }
    Ok(())
}

/// The old record may survive a failed directory sync after a rename. Keep
/// the old copies in that case; expiry can reclaim them with the call. The
/// record's atomic logical replacement has already succeeded.
fn remove_trimmed_blobs(
    blobs: &Path,
    names: &[String],
    sync_record_dir: impl FnOnce(&Path) -> std::io::Result<()>,
) -> bool {
    let Some(dir) = blobs.parent() else {
        return false;
    };
    if sync_record_dir(dir).is_err() {
        return false;
    }
    for name in names {
        let _ = trees::prune_file(blobs, name);
    }
    true
}

#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "snapshot_seal_tests.rs"]
mod seal_tests;
