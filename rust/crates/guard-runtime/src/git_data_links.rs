//! Links that arrive in Git's data while a macOS box runs, and repositories
//! that arrive in a workspace a pytest box may write.
//!
//! The box refuses creating or moving a link into Git's data, but Seatbelt
//! cannot tell a folder being renamed there from a folder being made there. So
//! the links Git's data holds are written down before the box starts, and once
//! every process of the box has ended, any link that is new is moved out to
//! the Guard home. Nothing is deleted and no link is ever followed.
//!
//! The note of what was there lives in the Guard home, which the box cannot
//! write. It outlasts a launcher that was killed: the next boxed run in that
//! repository, or the next Git that Guard itself starts there, settles it.

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

#[path = "git_data_links_move.rs"]
mod quarantine;
#[path = "git_data_links_reach.rs"]
mod reach;
#[path = "git_data_links_record.rs"]
mod record;
#[path = "git_data_links_startup.rs"]
mod startup;
#[path = "git_data_links_walk.rs"]
mod walk;

use record::Record;
use walk::Budget;

const RECORDS: &str = "contained-git-links";
/// The entry limit of the launch's own link search, so a folder that search
/// takes is not refused here.
const LAUNCH: (usize, Duration) = (600_000, Duration::from_secs(8));
/// Room for what the run added.
const SETTLE: (usize, Duration) = (1_200_000, Duration::from_secs(30));
/// Before Guard's own Git, which may start while an agent's hook waits.
const HOOK: (usize, Duration) = (1_200_000, Duration::from_secs(2));
/// Longer than any run lasts, so a note this old belongs to no run, even when
/// its process number has been taken by another.
const LONGEST_RUN: Duration = Duration::from_secs(2 * 60 * 60);

/// A check that could not finish, so nothing may be said about Git's data.
#[derive(Debug)]
pub(crate) struct Unchecked {
    /// The launch walk ran past its bounds: review the folder instead.
    pub(crate) too_large: bool,
    pub(crate) detail: String,
}

impl Unchecked {
    fn new(detail: impl Into<String>) -> Self {
        Self {
            too_large: false,
            detail: detail.into(),
        }
    }
}

/// What one box may write.
pub(crate) struct Roots<'a> {
    /// Searched at launch: the workspace and a linked worktree's shared `.git`.
    pub(crate) searched: &'a [PathBuf],
    /// Searched only once the run has ended: a Git folder may be moved there.
    pub(crate) later: &'a [PathBuf],
    /// The box may leave a whole new repository in what is searched.
    pub(crate) new_repositories: bool,
}

/// Written down before one box starts.
pub(crate) struct Begun {
    /// `None` when there is no Git data to watch.
    pub(crate) record: Option<PathBuf>,
    /// What settling earlier runs moved.
    pub(crate) notes: Vec<String>,
}

/// Settle what earlier runs left, then write down the links Git's data holds.
pub(crate) fn begin(
    guard_home: &Path,
    roots: &Roots<'_>,
    marks: Option<(&Path, &Path)>,
    owner: u32,
) -> Result<Begun, Unchecked> {
    let caller = if roots.new_repositories {
        Caller::Pytest
    } else {
        Caller::Workspace
    };
    let mut notes = settle_earlier(guard_home, roots.searched, caller)?;
    notes.extend(record::take_notices(&guard_home.join(RECORDS)));
    let reach::Before {
        folders,
        links,
        missed,
        started,
    } = if roots.new_repositories {
        reach::before(roots.searched)
    } else {
        reach::before_or_none(roots.searched)?
    };
    if folders.is_empty() && links.is_empty() && !roots.new_repositories {
        return Ok(Begun {
            record: None,
            notes,
        });
    }
    let bytes = |paths: &[PathBuf]| {
        paths
            .iter()
            .map(|path| path.as_os_str().as_bytes().to_vec())
            .collect()
    };
    let written = Record {
        version: record::VERSION,
        owner,
        roots: bytes(roots.searched),
        later: bytes(roots.later),
        folders,
        links,
        marks: marks.map(|(marker, sentinel)| {
            [marker, sentinel].map(|path| path.as_os_str().as_bytes().to_vec())
        }),
        new_repositories: roots.new_repositories,
        missed,
        started,
    };
    let directory = guard_home.join(RECORDS);
    let path = private_directory(&directory)
        .and_then(|()| record::write(&directory, &written))
        .map_err(|error| Unchecked::new(format!("its note could not be written ({error})")))?;
    Ok(Begun {
        record: Some(path),
        notes,
    })
}

/// Check one finished run, whose processes have ended. The note stays when the
/// check fails. A search for new repositories that ran out of time says where
/// instead: a later one could move a repository its owner made since.
pub(crate) fn finish(guard_home: &Path, record: &Path) -> Result<Vec<String>, Unchecked> {
    let written = match record::read(guard_home, record) {
        Ok(Some(written)) => written,
        // Another run already settled it and removed it.
        Ok(None) => return Ok(Vec::new()),
        Err(()) => return Err(Unchecked::new("its note of this run is not readable")),
    };
    let notes = if written.new_repositories {
        reach::settle(guard_home, &written, None)?.notes
    } else {
        settle(guard_home, &written, SETTLE)?
    };
    let _ = std::fs::remove_file(record);
    Ok(notes)
}

/// Who asks for what earlier runs left to be settled.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Caller {
    Workspace,
    Pytest,
    /// Guard's own Git, which may start while an agent's hook waits.
    HostGit,
}

/// Settle the notes of this repository that earlier runs left. A note whose
/// run is still going is checked and kept, since a link that is new against it
/// is new for every later run too; Guard's own Git leaves it alone.
pub(crate) fn settle_earlier(
    guard_home: &Path,
    roots: &[PathBuf],
    caller: Caller,
) -> Result<Vec<String>, Unchecked> {
    let mut notes = Vec::new();
    for path in record::list(&guard_home.join(RECORDS)) {
        let written = match record::read(guard_home, &path) {
            Ok(Some(written)) => written,
            Ok(None) => continue,
            Err(()) => {
                notes.push(format!(
                    "HOL Guard could not read a note an earlier sandboxed run left, so it moved \
                     nothing for it and set it aside as {}.rejected. Check Git's data for \
                     unexpected links.",
                    shown(&path)
                ));
                record::reject(&path);
                continue;
            }
        };
        if !written.concerns(roots) {
            continue;
        }
        let running = running(written.owner) && recent(&path);
        if running && caller == Caller::HostGit {
            continue;
        }
        if !running {
            end_marked(&written);
        }
        let settled = if written.new_repositories {
            let limit = match caller {
                Caller::Workspace => None,
                Caller::Pytest => Some(reach::EARLIER),
                Caller::HostGit => Some(HOOK),
            };
            reach::settle(guard_home, &written, limit)
        } else {
            let bound = match caller {
                Caller::Workspace => SETTLE,
                Caller::Pytest => reach::EARLIER,
                Caller::HostGit => HOOK,
            };
            settle(guard_home, &written, bound).map(|notes| reach::Settled {
                notes,
                finished: true,
            })
        };
        let mut settled = match settled {
            Ok(settled) => settled,
            // Tests run no Git outside the box, so they need not wait for it.
            Err(_) if caller == Caller::Pytest => continue,
            // Kept, so a folder too large to check is reviewed next time.
            Err(unchecked) => {
                return Err(Unchecked {
                    too_large: unchecked.too_large,
                    detail: format!(
                        "{} (from an earlier run; its note is {})",
                        unchecked.detail,
                        shown(&path)
                    ),
                })
            }
        };
        if !settled.finished && caller == Caller::HostGit {
            // Looked at again after the next run, which says what is unseen.
            settled.notes.pop();
            notes.extend(settled.notes);
            continue;
        }
        notes.extend(settled.notes);
        if !running {
            let _ = std::fs::remove_file(&path);
            remove_marks(&written);
        }
    }
    Ok(notes)
}

/// Before Guard starts its own Git in `cwd`: settle what killed runs left.
pub(crate) fn settle_before_host_git(cwd: &Path) {
    let Some(guard_home) = guard_command::browser_guard_origin::answering_guard_home() else {
        return;
    };
    let directory = guard_home.join(RECORDS);
    if record::list(&directory).is_empty() {
        return;
    }
    let notes = match settle_earlier(&guard_home, &[cwd.to_path_buf()], Caller::HostGit) {
        Ok(notes) => notes,
        // The note stays, and the next boxed run refuses until it is settled.
        Err(_) => return,
    };
    record::keep_notices(&directory, &notes);
}

/// Move every link that is new against `written` out of Git's data.
fn settle(
    guard_home: &Path,
    written: &Record,
    bound: (usize, Duration),
) -> Result<Vec<String>, Unchecked> {
    let mut budget = Budget::new(bound);
    let path = |bytes: &Vec<u8>| PathBuf::from(OsString::from_vec(bytes.clone()));
    let mut quarantine = quarantine::Quarantine::new(guard_home);
    // The whole tree again, since a run can move a Git folder or make one.
    let mut folders = Vec::new();
    for root in written.roots.iter().chain(&written.later).map(path) {
        folders.extend(walk::git_folders(&root, &mut budget, true)?);
    }
    // A folder that was one before is one still, whatever its `HEAD` is now.
    folders.extend(written.folders.iter().filter_map(|folder| {
        let at = path(&folder.path);
        (walk::identity(&at) == Some((folder.dev, folder.ino))).then_some(at)
    }));
    folders.sort();
    folders.dedup();
    let known: std::collections::HashSet<(u64, u64, &[u8])> = written
        .links
        .iter()
        .map(|link| (link.dev, link.ino, link.at.as_slice()))
        .collect();
    for folder in folders {
        let Some(found) = walk::links(&folder, &mut budget, true)? else {
            continue;
        };
        for link in &found.links {
            if !known.contains(&(link.dev, link.ino, link.at.as_slice())) {
                quarantine.take(&folder, &found.descriptor, &link.at)?;
            }
        }
    }
    Ok(quarantine.report())
}

fn private_directory(directory: &Path) -> std::io::Result<()> {
    match std::fs::DirBuilder::new().mode(0o700).create(directory) {
        Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => return Err(error),
        _ => {}
    }
    if std::fs::symlink_metadata(directory)?.is_dir() {
        Ok(())
    } else {
        Err(std::io::ErrorKind::NotADirectory.into())
    }
}

/// `path` as shown to the reader, with control characters escaped.
fn shown(path: &Path) -> String {
    path.to_string_lossy()
        .chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect()
            } else {
                vec![c]
            }
        })
        .collect()
}

fn running(owner: u32) -> bool {
    let Some(pid) = i32::try_from(owner).ok().filter(|pid| *pid > 0) else {
        return false;
    };
    !matches!(
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None),
        Err(nix::errno::Errno::ESRCH)
    )
}

/// End what a killed run's box still holds, so it cannot move anything later.
fn end_marked(written: &Record) {
    if let Some([marker, sentinel]) = marks_of(written) {
        end_box(&marker, &sentinel);
    }
}

fn remove_marks(written: &Record) {
    for mark in marks_of(written).iter().flatten() {
        let _ = std::fs::remove_file(mark);
    }
}

fn marks_of(written: &Record) -> Option<[PathBuf; 2]> {
    let path = |bytes: &Vec<u8>| PathBuf::from(OsString::from_vec(bytes.clone()));
    written
        .marks
        .as_ref()
        .map(|[marker, sentinel]| [path(marker), path(sentinel)])
}

fn recent(record: &Path) -> bool {
    std::fs::symlink_metadata(record)
        .and_then(|metadata| metadata.modified())
        .is_ok_and(|written| written.elapsed().map_or(true, |age| age < LONGEST_RUN))
}

#[cfg(target_os = "macos")]
fn end_box(marker: &Path, sentinel: &Path) {
    if let Some(marks) = guard_seatbelt::BoxMarks::new(marker, sentinel) {
        marks.end_all();
    }
}

#[cfg(not(target_os = "macos"))]
fn end_box(_marker: &Path, _sentinel: &Path) {}

/// Box marks for a launcher outside this runtime; no other host has any.
fn open_marks(guard_home: &Path) -> Result<Option<(PathBuf, PathBuf)>, ()> {
    #[cfg(target_os = "macos")]
    return crate::contained_workspace_sink::open_for_launcher(guard_home).map(Some);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = guard_home;
        Ok(None)
    }
}

fn close_marks(guard_home: &Path, marker: &Path, sentinel: &Path) {
    #[cfg(target_os = "macos")]
    crate::contained_workspace_sink::close_for_launcher(guard_home, marker, sentinel);
    #[cfg(not(target_os = "macos"))]
    let _ = (guard_home, marker, sentinel);
}

const UNAVAILABLE: &str = "pytest_restricted_sandbox_unavailable";

/// The check as operations, for the launcher that is not this runtime.
pub(crate) fn evaluate(operation: &str, input: &Value) -> Option<Value> {
    let result = match operation {
        "git_data_links_begin" => begin_operation(input),
        "git_data_links_settle" => settle_operation(input),
        _ => return None,
    };
    Some(match result {
        Ok(value) => json!({ "value": value }),
        Err(message) => json!({"reason_code": UNAVAILABLE, "message": message}),
    })
}

fn field(input: &Value, name: &str) -> Result<PathBuf, String> {
    input
        .get(name)
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| "Invalid Git link check request.".to_owned())
}

fn begin_operation(input: &Value) -> Result<Value, String> {
    let guard_home = field(input, "guard_home")?;
    let canonical = |path: PathBuf| std::fs::canonicalize(&path).unwrap_or(path);
    let mut searched = vec![canonical(field(input, "workspace")?)];
    if let Some((common, _)) = input
        .get("linked_git")
        .and_then(guard_command::restricted_pytest::linked_git_journal_scope)
    {
        searched.push(common);
    }
    let owner = input
        .get("owner")
        .and_then(Value::as_u64)
        .and_then(|owner| u32::try_from(owner).ok())
        .ok_or_else(|| "Invalid Git link check request.".to_owned())?;
    let marks = open_marks(&guard_home)
        .map_err(|()| "The workspace sandbox directory is unavailable.".to_owned())?;
    let pair = marks
        .as_ref()
        .map(|(marker, sentinel)| (marker.as_path(), sentinel.as_path()));
    let roots = Roots {
        searched: &searched,
        later: &[],
        new_repositories: input.get("new_repositories") == Some(&Value::Bool(true)),
    };
    let begun = begin(&guard_home, &roots, pair, owner).map_err(|unchecked| {
        if let Some((marker, sentinel)) = pair {
            close_marks(&guard_home, marker, sentinel);
        }
        if unchecked.too_large {
            // The next hook asks about this folder instead of refusing it.
            guard_command::contained_box_fit::record_too_large(&guard_home, &searched[0]);
        }
        format!(
            "HOL Guard did not run this command: it could not check Git's data first: {}.",
            unchecked.detail
        )
    })?;
    let text = |path: Option<&PathBuf>| path.map(|path| path.to_string_lossy().into_owned());
    Ok(json!({
        "record": text(begun.record.as_ref()),
        "marker": text(marks.as_ref().map(|marks| &marks.0)),
        "sentinel": text(marks.as_ref().map(|marks| &marks.1)),
        "notes": begun.notes,
    }))
}

fn settle_operation(input: &Value) -> Result<Value, String> {
    let guard_home = field(input, "guard_home")?;
    if let (Ok(marker), Ok(sentinel)) = (field(input, "marker"), field(input, "sentinel")) {
        close_marks(&guard_home, &marker, &sentinel);
    }
    let notes = match field(input, "record") {
        Ok(record) => finish(&guard_home, &record)
            .map_err(|unchecked| unchecked_message(&unchecked.detail))?,
        Err(_) => Vec::new(),
    };
    Ok(json!({ "notes": notes }))
}

/// What the reader is told when a run's result could not be checked.
pub(crate) fn unchecked_message(detail: &str) -> String {
    format!(
        "HOL Guard could not finish checking Git's data for links this command may have left \
         there: {detail}. The command's own result is unchanged. The next sandboxed command in \
         this repository checks again; until then, check Git's data before running Git here."
    )
}

#[cfg(test)]
#[path = "git_data_links_tests.rs"]
mod tests;

#[cfg(all(test, target_os = "macos"))]
#[path = "git_data_links_mac_tests.rs"]
mod mac_tests;
