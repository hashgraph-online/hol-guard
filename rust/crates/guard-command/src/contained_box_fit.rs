//! Whether the workspace sandbox can take a folder, known before the command
//! is routed to it.
//!
//! The sandbox searches the whole workspace at launch and refuses one it cannot
//! search in full. A refusal there has no approval buttons, so contained entry
//! takes a folder only when the same search has already finished for it, with
//! room to spare. The search runs in the background of the resident process and
//! its answer is kept in memory. The answer only chooses between the review and
//! the sandbox: the launch still runs the full search every time.
//!
//! A launch that refuses anyway leaves a note in the Guard home, which the
//! hook reads so the same command is reviewed instead. The note can only turn
//! the sandbox off for a folder, never on.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

/// How long a folder's answer is used.
const ANSWER_AGE: Duration = Duration::from_secs(600);
/// An answer this old is searched for again while it is still used.
const REFRESH_AGE: Duration = Duration::from_secs(300);
/// How long a hook waits for a search of a folder it has no answer for. A
/// small folder finishes inside it, so its first command already uses the box.
const WAIT: Duration = Duration::from_millis(if cfg!(test) { 10_000 } else { 150 });
/// The folders remembered.
const MAX_FOLDERS: usize = 64;
/// The searches running at once. A folder past that keeps its review.
/// Tests run many folders side by side, so they are not held to two.
const MAX_SEARCHES: usize = if cfg!(test) { MAX_FOLDERS } else { 2 };
/// How long a launch's refusal keeps a folder out of the box, and how long one
/// over its size stands before the folder is searched again.
const REFUSAL_AGE: Duration = Duration::from_secs(3600);
const REFUSALS: &str = "contained-box-refused-v1";
/// What the note holds when the folder was too large to search. Such a note
/// stands until a search in the background finds the folder small enough.
const TOO_LARGE: &[u8] = b"too large\n";

/// A folder by its real path and the directory behind it.
type Folder = (PathBuf, u64, u64);

#[derive(Default)]
struct Slot {
    answer: Option<(bool, Instant)>,
    searching: bool,
}

#[derive(Default)]
struct Memory {
    folders: Mutex<HashMap<Folder, Slot>>,
    answered: Condvar,
}

type Search = Box<dyn FnOnce() -> bool + Send>;

fn memory() -> &'static Arc<Memory> {
    static MEMORY: OnceLock<Arc<Memory>> = OnceLock::new();
    MEMORY.get_or_init(Arc::default)
}

fn folder(workspace: &Path) -> Option<Folder> {
    let real = workspace.canonicalize().ok()?;
    let metadata = std::fs::metadata(&real).ok()?;
    Some((real, metadata.dev(), metadata.ino()))
}

/// The folder the box for `command`, run in `workspace`, is rooted in: the
/// sibling repository the call is anchored in, else the workspace. The hook
/// and the launch both ask here, so they search and note the same folder.
pub fn box_root(command: &str, workspace: &Path, home: &Path) -> PathBuf {
    let (Some(at), Some(home)) = (workspace.to_str(), home.to_str()) else {
        return workspace.to_path_buf();
    };
    let plan = crate::pretool::contained_wrapper_plan(command, at, None, Some(home), None);
    // The launch asks again from the one project a peeled `cd` enters.
    let peeled_into = plan.plan.as_ref().and(plan.nested_project.as_ref());
    whole_text_root(&plan, at, home)
        .or_else(|| peeled_into.filter(|root| root.is_dir()).cloned())
        .unwrap_or_else(|| workspace.to_path_buf())
}

/// The sibling repository the launch runs `command` in as it was written, any
/// `cd` included. A `cd` to the root itself is peeled instead, and the launch
/// asks about the rest from there.
pub fn whole_text_folder(command: &str, workspace: &Path, home: &Path) -> Option<PathBuf> {
    let (at, home) = (workspace.to_str()?, home.to_str()?);
    let plan = crate::pretool::contained_wrapper_plan(command, at, None, Some(home), None);
    whole_text_root(&plan, at, home)
}

fn whole_text_root(
    plan: &crate::pretool::ContainedWrapperPlan,
    workspace: &str,
    home: &str,
) -> Option<PathBuf> {
    plan.anchored_sibling_root
        .clone()
        .or_else(|| entered_sibling(plan, workspace, home))
        .filter(|root| root.is_dir())
}

/// The folder the launch runs `command` from, for judging it in the hook: the
/// workspace, or the root of the sibling repository the command enters. Unlike
/// [`box_root`] it also names a sibling root entered at the root itself, where
/// the launch asks about the rest of the command again. `None` when the folder
/// cannot be told, which keeps the review.
pub(crate) fn launch_root(command: &str, workspace: &Path, home: &Path) -> Option<PathBuf> {
    let (at, home) = (workspace.to_str()?, home.to_str()?);
    let plan = crate::pretool::contained_wrapper_plan(command, at, None, Some(home), None);
    if let Some(root) = plan.anchored_sibling_root {
        return std::fs::canonicalize(root).ok();
    }
    let Some(peeled) = plan.plan else {
        return Some(workspace.to_path_buf());
    };
    let directory = std::fs::canonicalize(&peeled.directory).ok()?;
    if directory.starts_with(std::fs::canonicalize(workspace).ok()?)
        && plan.nested_project.is_none()
    {
        return Some(workspace.to_path_buf());
    }
    let query = directory.to_str()?;
    let sibling = crate::pretool::contained_wrapper_plan("", at, None, Some(home), Some(query));
    let Some(root) = sibling.project_root else {
        // In no repository: the launch runs the whole text in the workspace.
        return Some(workspace.to_path_buf());
    };
    let root = std::fs::canonicalize(root).ok()?;
    // Below the root the launch runs the text as issued from the root, where a
    // relative `cd` could name another folder than it did from the session.
    let absolute = || crate::pretool::leading_cd_target(command, home).is_some();
    (root == directory || absolute()).then_some(root)
}

/// The sibling repository a peeled `cd` enters, when the directory lies
/// below that repository's root. A `cd` to the root itself is authorized
/// again for the command after it, which only Guard's sink does, so it has
/// none here, as does a directory inside the workspace or in no repository.
pub fn entered_sibling(
    plan: &crate::pretool::ContainedWrapperPlan,
    workspace: &str,
    home: &str,
) -> Option<PathBuf> {
    let directory = std::fs::canonicalize(&plan.plan.as_ref()?.directory).ok()?;
    if directory.starts_with(std::fs::canonicalize(workspace).ok()?)
        && plan.nested_project.is_none()
    {
        return None;
    }
    let query = directory.to_str()?;
    let root = crate::pretool::contained_wrapper_plan("", workspace, None, Some(home), Some(query))
        .project_root?;
    let root = std::fs::canonicalize(root).ok()?;
    (root != directory && directory.starts_with(&root)).then_some(root)
}

/// Start early the search of the folder a session is open on, unless the
/// folder is known not to fit. That one is searched again only for a command
/// that needs it, not for every hook.
pub(crate) fn prime_session(guard_home: Option<&Path>, workspace: &Path, home: Option<&Path>) {
    if !refused(guard_home, workspace) && !known_not_to_fit(memory(), workspace) {
        prime(workspace, home);
    }
}

/// Whether the last search of `workspace`, however old, said no.
fn known_not_to_fit(memory: &Memory, workspace: &Path) -> bool {
    folder(workspace).is_some_and(|folder| {
        memory.folders.lock().is_ok_and(|folders| {
            folders
                .get(&folder)
                .and_then(|slot| slot.answer)
                .is_some_and(|(fits, _)| !fits)
        })
    })
}

/// Start the search for `workspace` if it has no current answer, without
/// waiting for it.
pub(crate) fn prime(workspace: &Path, home: Option<&Path>) {
    if let Some(folder) = folder(workspace) {
        let search = search(&folder.0, home, crate::restricted_pytest::fit_bounds());
        answer(memory(), folder, search, Duration::ZERO);
    }
}

/// Whether the box takes `workspace`. No answer, an unfinished search, a
/// failed one and a refused folder all say no, which keeps the review.
pub(crate) fn fits(guard_home: Option<&Path>, workspace: &Path, home: Option<&Path>) -> bool {
    if refused(guard_home, workspace) {
        recheck(guard_home, workspace, home);
        return false;
    }
    folder(workspace).is_some_and(|folder| {
        let search = search(&folder.0, home, crate::restricted_pytest::fit_bounds());
        answer(memory(), folder, search, WAIT)
    })
}

/// The remembered answer for `folder`, starting `search` when it is missing or
/// aging and waiting up to `wait` for a missing one.
fn answer(memory: &Arc<Memory>, folder: Folder, search: Search, wait: Duration) -> bool {
    let current = |slot: &Slot| slot.answer.filter(|(_, at)| at.elapsed() < ANSWER_AGE);
    let Ok(mut folders) = memory.folders.lock() else {
        return false;
    };
    if folders.len() >= MAX_FOLDERS && !folders.contains_key(&folder) {
        folders.retain(|_, slot| slot.searching);
    }
    let searching = folders.values().filter(|slot| slot.searching).count();
    let slot = folders.entry(folder.clone()).or_default();
    let known = current(slot);
    let due = known.is_none_or(|(_, at)| at.elapsed() >= REFRESH_AGE);
    if due && !slot.searching && searching < MAX_SEARCHES {
        slot.searching = start(Arc::clone(memory), folder.clone(), search);
    }
    if let Some((fits, _)) = known {
        return fits;
    }
    if !slot.searching {
        return false;
    }
    let Ok((folders, _)) = memory
        .answered
        .wait_timeout_while(folders, wait, |folders| {
            folders.get(&folder).is_some_and(|slot| slot.searching)
        })
    else {
        return false;
    };
    folders
        .get(&folder)
        .and_then(current)
        .is_some_and(|(fits, _)| fits)
}

/// Run `search` on its own low-priority thread, which ends with the process.
fn start(memory: Arc<Memory>, folder: Folder, search: Search) -> bool {
    std::thread::Builder::new()
        .name("guard-box-fit".to_owned())
        .spawn(move || {
            // On Linux niceness belongs to the thread. Elsewhere it would slow
            // the whole resident, so the search keeps the normal priority.
            #[cfg(target_os = "linux")]
            let _ = rustix::process::nice(10);
            let fits = std::panic::catch_unwind(std::panic::AssertUnwindSafe(search));
            if let Ok(mut folders) = memory.folders.lock() {
                let slot = folders.entry(folder).or_default();
                slot.searching = false;
                slot.answer = fits.ok().map(|fits| (fits, Instant::now()));
            }
            memory.answered.notify_all();
        })
        .is_ok()
}

/// The launch's own search of `workspace`, within `bounds`.
fn search(
    workspace: &Path,
    home: Option<&Path>,
    bounds: crate::restricted_pytest::Bounds,
) -> Search {
    let (workspace, home) = (workspace.to_path_buf(), home.map(Path::to_path_buf));
    Box::new(move || crate::restricted_pytest::workspace_fits(&workspace, home.as_deref(), bounds))
}

fn refusal_note(guard_home: &Path, workspace: &Path) -> Option<PathBuf> {
    let (path, device, inode) = folder(workspace)?;
    let mut digest = Sha256::new();
    digest.update(path.as_os_str().as_encoded_bytes());
    digest.update(device.to_le_bytes());
    digest.update(inode.to_le_bytes());
    Some(
        guard_home
            .join(REFUSALS)
            .join(format!("{:x}", digest.finalize())),
    )
}

/// Note that a launch refused `workspace`, so the next hook reviews instead.
/// `false` when the note could not be written.
pub fn record_refusal(guard_home: &Path, workspace: &Path) -> bool {
    // A folder noted as too large is still too large after another refusal.
    let too_large = refusal_note(guard_home, workspace).is_some_and(|note| says_too_large(&note));
    write_note(guard_home, workspace, too_large)
}

/// Note that `workspace` was too large for the launch to search. The note
/// stands for as long as that is so, so no later command is refused for it.
pub fn record_too_large(guard_home: &Path, workspace: &Path) -> bool {
    write_note(guard_home, workspace, true)
}

fn write_note(guard_home: &Path, workspace: &Path, too_large: bool) -> bool {
    let Some(note) = refusal_note(guard_home, workspace) else {
        return false;
    };
    if let Ok(mut folders) = memory().folders.lock() {
        folders.retain(|_, slot| slot.searching);
    }
    let text = if too_large { TOO_LARGE } else { b"refused\n" };
    note.parent()
        .is_some_and(|parent| std::fs::create_dir_all(parent).is_ok())
        && std::fs::write(&note, text).is_ok()
}

fn says_too_large(note: &Path) -> bool {
    std::fs::symlink_metadata(note)
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() == TOO_LARGE.len() as u64)
        && std::fs::read(note).is_ok_and(|text| text == TOO_LARGE)
}

fn written(note: &Path) -> Option<SystemTime> {
    std::fs::symlink_metadata(note).ok()?.modified().ok()
}

/// A note dated in the future counts as recent.
fn recent(written: SystemTime) -> bool {
    SystemTime::now()
        .duration_since(written)
        .map_or(true, |age| age < REFUSAL_AGE)
}

/// Whether a launch refused `workspace` recently, or refused it for its size
/// and no search since has found it small enough.
pub(crate) fn refused(guard_home: Option<&Path>, workspace: &Path) -> bool {
    guard_home
        .and_then(|guard_home| refusal_note(guard_home, workspace))
        .is_some_and(|note| {
            written(&note).is_some_and(|written| recent(written) || says_too_large(&note))
        })
}

/// Search a folder refused for its size again in the background once its note
/// has aged. The note goes when the folder fits with half the limits to spare,
/// and is renewed when it does not. The command that asks is not affected.
pub(crate) fn recheck(guard_home: Option<&Path>, workspace: &Path, home: Option<&Path>) {
    if let Some(guard_home) = guard_home {
        let bounds = crate::restricted_pytest::shrunk_bounds();
        recheck_with(
            memory(),
            guard_home,
            workspace,
            search(workspace, home, bounds),
        );
    }
}

fn recheck_with(memory: &Arc<Memory>, guard_home: &Path, workspace: &Path, search: Search) {
    let (Some(note), Some(folder)) = (refusal_note(guard_home, workspace), folder(workspace))
    else {
        return;
    };
    let Some(noted) = written(&note).filter(|at| !recent(*at) && says_too_large(&note)) else {
        return;
    };
    let settle: Search = Box::new(move || {
        let fits = search();
        // A launch that refused the folder meanwhile knows better.
        if written(&note) == Some(noted) {
            let _ = if fits {
                std::fs::remove_file(&note)
            } else {
                std::fs::write(&note, TOO_LARGE)
            };
        }
        fits
    });
    answer(memory, folder, settle, Duration::ZERO);
}

#[cfg(test)]
#[path = "contained_box_fit_tests.rs"]
mod tests;
