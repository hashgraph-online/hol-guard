//! The folder the hook itself reported for the call being evaluated.
//!
//! A chain such as `cd src && ls; cd .. && git log` is also judged for the
//! case where `cd src` failed, so the Git read is judged one folder above the
//! session. When that folder is home, every library folder below home sits
//! "inside the current folder", and an ordinary `~/.local/lib` on the
//! library search path stops the read. A session that works elsewhere does
//! not own that folder, so [`trusted_library_path`] measures such an entry
//! against the session's own folder instead. Every other test of the entry
//! stays.
//!
//! Only the hook's own report counts. A folder the call names for itself is
//! the agent's choice, so with one present the session's folder is unknown,
//! and an unknown folder keeps the answer the judged folder gives.

use super::generic::call_directory::names_call_directory;
use super::trusted_location::trusted_library_search_path;
use serde_json::Value;
use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};

/// Set on a payload whose `cwd` is the folder the command runs in rather than
/// the one the hook reported. It can only withhold the session's folder.
pub const COMMAND_DIRECTORY_FIELD: &str = "guard_command_directory";

thread_local! {
    /// The outer `None` is no evaluation, the inner one an unknown folder.
    static SESSION: RefCell<Option<Option<PathBuf>>> = const { RefCell::new(None) };
}

/// Puts back what was recorded before, when this evaluation changed it.
pub(super) struct Scope(Option<Option<Option<PathBuf>>>);

impl Drop for Scope {
    fn drop(&mut self) {
        if let Some(before) = self.0.take() {
            SESSION.with(|session| *session.borrow_mut() = before);
        }
    }
}

/// Record the session's folder for one evaluation. An evaluation inside
/// another judges a part of the same call, perhaps in a folder the command
/// moved to, so the outer record stays. A call bridged from inside a program
/// may name a folder the outer payload does not show, and withholds the
/// session's folder while it is judged.
#[must_use]
pub(super) fn scope(payload: &Value, cwd: Option<&str>) -> Scope {
    SESSION.with(|session| {
        let mut session = session.borrow_mut();
        if session.is_none() {
            return Scope(Some(session.replace(reported(payload, cwd))));
        }
        Scope(names_a_folder(payload).then(|| session.replace(None)))
    })
}

fn names_a_folder(payload: &Value) -> bool {
    payload.get(COMMAND_DIRECTORY_FIELD).is_some() || names_call_directory(payload)
}

fn reported(payload: &Value, cwd: Option<&str>) -> Option<PathBuf> {
    if names_a_folder(payload) {
        return None;
    }
    let hook = Path::new(payload.get("cwd")?.as_str()?);
    let cwd = Path::new(cwd?);
    if !hook.is_absolute() || !cwd.is_absolute() {
        return None;
    }
    (fs::canonicalize(hook).ok()? == fs::canonicalize(cwd).ok()?).then(|| hook.to_path_buf())
}

/// Whether every entry of a library search path Git would inherit is trusted
/// from the judged folder, or, when that folder is home itself, from the
/// folder of a session that works elsewhere.
pub(super) fn trusted_library_path(value: &str, home: &Path, cwd: &Path) -> bool {
    trusted_library_search_path(value, home, cwd)
        || session_outside_home(home, cwd)
            .is_some_and(|session| trusted_from_session(value, home, &session))
}

/// The session's folder when `cwd` is home itself and the session is not.
fn session_outside_home(home: &Path, cwd: &Path) -> Option<PathBuf> {
    let session = SESSION.with(|session| session.borrow().clone().flatten())?;
    let home = fs::canonicalize(home).ok()?;
    (fs::canonicalize(cwd).ok()? == home && fs::canonicalize(&session).ok()? != home)
        .then_some(session)
}

/// Whether each entry is trusted from the session's folder and from the
/// outermost checkout around it, which a session in a subfolder also owns.
/// Both are compared as written and resolved.
fn trusted_from_session(value: &str, home: &Path, session: &Path) -> bool {
    let Ok(resolved) = fs::canonicalize(session) else {
        return false;
    };
    let outermost_checkout = |folder: &Path| {
        folder
            .ancestors()
            .filter(|ancestor| fs::symlink_metadata(ancestor.join(".git")).is_ok())
            .last()
            .map(Path::to_path_buf)
    };
    let mut owned = vec![session.to_path_buf()];
    owned.extend(outermost_checkout(session));
    owned.extend(outermost_checkout(&resolved));
    owned
        .iter()
        .all(|folder| trusted_library_search_path(value, home, folder))
}

#[cfg(all(test, unix))]
#[path = "git_session_directory_tests.rs"]
mod tests;
