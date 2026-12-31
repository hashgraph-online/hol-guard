//! Applying a run's changes to the live roots, each kept in the journal
//! before the first is written.
use super::change_set::{changes, Change};
use super::live::{apply, Seen, View, Weight, FILE_LIMIT};
use super::streams::carries_more;
use super::{Hold, Layer, Result, Withhold};
use crate::bound_fs::{identity, Directory};
use guard_undo_journal::catalog::Catalog;
use guard_undo_journal::record::{encode, Origin};
use guard_undo_journal::write_ahead::{Roots, State, Step, WriteAhead};
use guard_undo_journal::{Budget, JournalError, Limit};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

/// A copy-back that applied everything it had to.
#[derive(Debug, Default)]
pub struct CopiedBack {
    /// The journal record, absent when there was nothing to write.
    pub call: Option<String>,
    pub applied: usize,
    /// Live directories the run removed that still hold a name Guard
    /// withheld from it. They stay.
    pub kept_directories: Vec<PathBuf>,
}

/// A copy-back that did not finish.
#[derive(Debug)]
pub struct Stopped {
    pub hold: Hold,
    /// The journal record, once one was written. Without it no live path was
    /// touched.
    pub call: Option<String>,
    /// Steps known to have landed. The record can take them back.
    pub applied: usize,
}

impl From<Hold> for Stopped {
    fn from(hold: Hold) -> Self {
        Self {
            hold,
            call: None,
            applied: 0,
        }
    }
}

/// Where a write is about to be made or has just been made. Tests stop or
/// interfere there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Moment {
    /// Everything is weighed and nothing is kept yet.
    Weighed,
    Before(usize),
    /// On disk, before the write's own last checks. An error here is one the
    /// write itself ends with.
    Written(usize),
    /// On disk, not marked yet.
    Landed(usize),
}

pub(super) type Watch<'a> = &'a mut dyn FnMut(Moment) -> Result<()>;

/// A weighed change and the root it belongs to.
pub(super) struct Planned {
    pub(super) root: usize,
    pub(super) change: Change,
    pub(super) rebuildable: bool,
}

impl Layer {
    /// Copies back what the run changed. Every process of the run must have
    /// ended: a copy that still changes stops this halfway. `journal` is an owner-only
    /// directory. Either every change passes or no live path is written; a
    /// live file changed in the moment between that check and its own write
    /// stops the copy-back there, with the record of what had landed.
    pub fn copy_back(
        &self,
        journal: &Path,
        withhold: Withhold<'_>,
    ) -> std::result::Result<CopiedBack, Stopped> {
        self.copy_back_watched(journal, withhold, &mut |_| Ok(()))
    }

    pub(super) fn copy_back_watched(
        &self,
        journal: &Path,
        withhold: Withhold<'_>,
        watch: Watch<'_>,
    ) -> std::result::Result<CopiedBack, Stopped> {
        let mut live = Vec::new();
        let mut copies = Vec::new();
        let mut planned = Vec::new();
        let mut result = CopiedBack::default();
        // One budget covers what all the copies hold after the run.
        let mut meter = self.meter();
        for (index, root) in self.roots.iter().enumerate() {
            let after = self.after(root, &mut meter)?;
            let directory = Directory::open(&root.live).map_err(Hold::from)?;
            if !identity(directory.handle())
                .map_err(Hold::from)?
                .same_object(&root.identity)
            {
                return Err(Hold::LiveChanged(root.live.clone()).into());
            }
            // A name the copy was made without is not the run's to change.
            let unseen = |path: &Path| withhold(path) || root.left_out(path);
            let mut view = View::without(&directory, &unseen);
            for change in changes(&root.before, &after, &unseen)? {
                // Found here, not halfway through the writes.
                if (self.protected)(&change.path) {
                    return Err(Hold::ProtectedName(change.path).into());
                }
                if [&change.before, &change.after]
                    .iter()
                    .any(|state| matches!(state, State::File { len, .. } if *len > FILE_LIMIT))
                {
                    return Err(Hold::OverBudget(Limit::Bytes).into());
                }
                match view.weigh(&change) {
                    Weight::Apply => {
                        if change.before != State::Absent
                            && carries_more(&directory, &change).map_err(Hold::from)?
                        {
                            return Err(Hold::MoreThanContent(root.live.join(&change.path)).into());
                        }
                        planned.push(Planned {
                            root: index,
                            rebuildable: rebuildable(&root.live, &change),
                            change,
                        });
                    }
                    Weight::Done => {}
                    Weight::Keep => result.kept_directories.push(root.live.join(&change.path)),
                    Weight::Conflict => {
                        return Err(Hold::LiveChanged(root.live.join(&change.path)).into());
                    }
                }
            }
            live.push((root.live.clone(), directory));
            copies.push(Directory::open(&root.copy).map_err(Hold::from)?);
        }
        let performed = perform(
            Origin::Run,
            &live,
            &planned,
            journal,
            &self.budget,
            &|index| {
                let step = &planned[index];
                Ok(copies[step.root]
                    .read(&step.change.path, FILE_LIMIT as usize)?
                    .bytes)
            },
            watch,
        )?;
        if let Some(call) = performed {
            result.call = Some(call);
            result.applied = planned.len();
        }
        Ok(result)
    }
}

/// Whether a changed path lies in a directory a build recreates. Judged on
/// the live tree, so nothing the run wrote can make a path look rebuildable.
fn rebuildable(live: &Path, change: &Change) -> bool {
    let mut parent = live.to_path_buf();
    let parts: Vec<_> = change.path.components().collect();
    parts.iter().enumerate().any(|(index, part)| {
        let Component::Normal(name) = part else {
            return false;
        };
        // The last name counts only as a directory itself.
        let directory = index + 1 < parts.len()
            || change.before == State::Directory
            || change.after == State::Directory;
        let matched = directory && Catalog::shipped().rebuildable(&parent, name);
        parent.push(name);
        matched
    })
}

fn text(path: &Path) -> Result<String> {
    path.to_str()
        .map(|text| encode(text.as_bytes()))
        .ok_or(Hold::Journal(JournalError::Unavailable(
            "a path is not Unicode",
        )))
}

fn step(planned: &Planned) -> Result<Step> {
    let mut path = String::new();
    for part in planned.change.path.components() {
        if !path.is_empty() {
            path.push('/');
        }
        path.push_str(part.as_os_str().to_str().ok_or(Hold::Journal(
            JournalError::Unavailable("a path is not Unicode"),
        ))?);
    }
    Ok(Step {
        root: planned.root,
        path: encode(path.as_bytes()),
        before: planned.change.before.clone(),
        after: planned.change.after.clone(),
        rebuildable: planned.rebuildable,
    })
}

/// Records every change, then applies them in order and marks each as it
/// lands. `content` returns a new file's bytes, checked against the change
/// before they are written. Returns the record's name, or `None` when there
/// is nothing to do.
pub(super) fn perform(
    origin: Origin,
    live: &[(PathBuf, Directory)],
    planned: &[Planned],
    journal: &Path,
    budget: &Budget,
    content: &dyn Fn(usize) -> Result<Vec<u8>>,
    watch: Watch<'_>,
) -> std::result::Result<Option<String>, Stopped> {
    watch(Moment::Weighed)?;
    if planned.is_empty() {
        return Ok(None);
    }
    let mut roots = Roots::default();
    for (path, directory) in live {
        roots.paths.push(text(path)?);
        roots.identities.push(folder_identity(directory)?);
    }
    let steps = planned.iter().map(step).collect::<Result<Vec<_>>>()?;
    let mut log = WriteAhead::begin(
        journal,
        origin,
        roots,
        steps,
        budget,
        free_space(journal).map_err(Hold::from)?,
        &mut |index, _| {
            let step = &planned[index];
            live[step.root]
                .1
                .read(&step.change.path, FILE_LIMIT as usize)
                .map(|file| file.bytes)
                .map_err(|_| JournalError::Unavailable("a live file changed"))
        },
    )
    .map_err(Hold::from)?;
    let call = log.call().to_owned();
    let stopped = |hold, applied| Stopped {
        hold,
        call: Some(call.clone()),
        applied,
    };
    for (index, step) in planned.iter().enumerate() {
        watch(Moment::Before(index)).map_err(|hold| stopped(hold, index))?;
        let root = &live[step.root].1;
        let bytes = match new_content(&step.change, index, content) {
            Ok(bytes) => bytes,
            Err(hold) => {
                let _ = log.end();
                return Err(stopped(hold, index));
            }
        };
        let written = apply(root, &step.change, bytes.as_deref())
            .and_then(|()| watch(Moment::Written(index)));
        if let Err(hold) = written {
            // A write can fail after it changed the path. The last mark says
            // it did not, so it is made only while the path still holds what
            // it held before. Without it a restore compares this one path.
            let seen = View::new(root).state(&step.change.path);
            let unchanged = seen == Seen::Known(step.change.before.clone());
            if unchanged {
                let _ = log.end();
            }
            let landed = seen == Seen::Known(step.change.after.clone());
            return Err(stopped(hold, index + usize::from(landed)));
        }
        watch(Moment::Landed(index)).map_err(|hold| stopped(hold, index + 1))?;
        log.applied(index)
            .map_err(|error| stopped(error.into(), index + 1))?;
    }
    let _ = log.end();
    Ok(Some(call))
}

/// Which folder a root is, whatever path leads to it.
pub(super) fn folder_identity(root: &Directory) -> Result<String> {
    Ok(guard_runtime_windows_process::handle_file_id(root.handle())?.to_hex())
}

fn new_content(
    change: &Change,
    index: usize,
    content: &dyn Fn(usize) -> Result<Vec<u8>>,
) -> Result<Option<Vec<u8>>> {
    let State::File { digest, len } = &change.after else {
        return Ok(None);
    };
    use sha2::{Digest, Sha256};
    let bytes = content(index)?;
    if bytes.len() as u64 != *len || hex::encode(Sha256::digest(&bytes)) != *digest {
        return Err(Hold::UnsafeEntry(change.path.clone()));
    }
    Ok(Some(bytes))
}

/// The bytes this user may still write on the volume `directory` is on.
fn free_space(directory: &Path) -> io::Result<u64> {
    let mut wide: Vec<u16> = directory.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    wide.push(0);
    let mut free = unsafe { std::mem::zeroed::<winapi::um::winnt::ULARGE_INTEGER>() };
    let read = unsafe {
        winapi::um::fileapi::GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if read == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { *free.QuadPart() })
}
