//! What the box of the call in hand can see beyond its workspace, so a `cd`
//! the box can follow is not mistaken for one it cannot.
//!
//! The hook and the sink open a [`Scope`] around their checks. With none open
//! no session is named: nothing the user's prompt granted is visible and every
//! session's scratch folder is another session's.

use std::cell::RefCell;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

#[derive(Clone, Default)]
struct View {
    session: Option<String>,
    granted: Vec<PathBuf>,
    lent: Vec<PathBuf>,
}

thread_local! {
    static VIEW: RefCell<View> = RefCell::new(View::default());
}

/// The view of one call, closed when dropped.
pub struct Scope(View);

impl Drop for Scope {
    fn drop(&mut self) {
        VIEW.with(|view| *view.borrow_mut() = std::mem::take(&mut self.0));
    }
}

/// The payload keys that name a harness's session, in the order they are read.
///
/// Cursor spells the session `conversation_id`, the key its Python path keys
/// pending and allow state by, and stamps every attempt with a fresh
/// `generation_id`. Reading only `session_id` left the Cursor retry guard
/// unreachable, so a Cursor retry kept its moving `generation_id` and could
/// never reach the approval the user had just given.
pub fn session_identity_keys(harness: &str) -> &'static [&'static str] {
    match harness {
        "cursor" => &["session_id", "conversation_id", "conversationId"],
        _ => &["session_id"],
    }
}

/// The session `payload` belongs to. The hook, the sink and the prompt grants
/// all read it here, so none of them sees another session than the rest.
pub fn session_of<'a>(harness: &str, payload: &'a Value) -> Option<&'a str> {
    session_identity_keys(harness)
        .iter()
        .find_map(|key| payload.get(*key).and_then(Value::as_str))
        .filter(|session| !session.is_empty())
}

/// Open the view of `session` in `harness`: the paths its prompts named and
/// its temporary directory, where each still passes the box's own checks.
#[cfg(unix)]
pub fn open(
    guard_home: Option<&Path>,
    harness: &str,
    session: Option<&str>,
    workspace: &Path,
    home: Option<&Path>,
) -> Scope {
    let granted = session
        .zip(guard_home)
        .map(|(session, guard)| {
            let named = crate::contained_prompt_reads::granted(guard, harness, session);
            let mut granted =
                crate::contained_prompt_reads::rechecked(&named, workspace, home, Some(guard));
            granted.extend(crate::contained_session_tmp::existing(harness, session));
            granted
        })
        .unwrap_or_default();
    set(session, granted)
}

/// [`open`], and lend the run the paths in other projects and temporary
/// folders that `command` names (`workspace_contained_lent`).
pub fn open_lending(
    command: &str,
    guard_home: Option<&Path>,
    harness: &str,
    session: Option<&str>,
    workspace: &Path,
    home: Option<&Path>,
) -> Scope {
    let scope = open(guard_home, harness, session, workspace, home);
    #[cfg(unix)]
    if crate::contained_entry::enabled(guard_home, harness) {
        let lent =
            crate::pretool::workspace_contained::lent::lent(command, workspace, home, guard_home);
        VIEW.with(|view| view.borrow_mut().lent = lent);
    }
    #[cfg(not(unix))]
    let _ = command;
    scope
}

/// The paths the run in hand is lent, for the launch to hand to its box.
pub fn lent() -> Vec<PathBuf> {
    VIEW.with(|view| view.borrow().lent.clone())
}

/// Whether the run in hand is lent the full path `written`, to read.
#[cfg(unix)]
pub(crate) fn lends(written: &str) -> bool {
    VIEW.with(|view| {
        let view = view.borrow();
        !view.lent.is_empty()
            && crate::pretool::workspace_contained::lent::covers(&view.lent, written)
    })
}

/// Off Unix nothing is lent.
#[cfg(not(unix))]
pub(crate) fn lends(_written: &str) -> bool {
    false
}

/// Off Unix the workspace sandbox does not run, so only the session is kept.
#[cfg(not(unix))]
pub fn open(
    _guard_home: Option<&Path>,
    _harness: &str,
    session: Option<&str>,
    _workspace: &Path,
    _home: Option<&Path>,
) -> Scope {
    set(session, Vec::new())
}

fn set(session: Option<&str>, granted: Vec<PathBuf>) -> Scope {
    let next = View {
        session: session.map(str::to_owned),
        granted,
        lent: Vec::new(),
    };
    Scope(VIEW.with(|view| view.replace(next)))
}

/// Whether the box is given `path`, resolved, without the command asking: a
/// path the session was granted, a dependency the workspace declares, or the
/// main checkout of a linked worktree.
pub(crate) fn sees(path: &Path, workspace: &Path, home: Option<&Path>) -> bool {
    VIEW.with(|view| {
        view.borrow()
            .granted
            .iter()
            .any(|root| path.starts_with(root))
    }) || declared(workspace, home)
        .iter()
        .any(|root| path.starts_with(root))
}

#[cfg(unix)]
fn declared(workspace: &Path, home: Option<&Path>) -> Vec<PathBuf> {
    let mut roots = crate::restricted_pytest::declared_roots(workspace, home, None);
    roots.extend(crate::restricted_pytest::linked_checkout(workspace, home));
    roots
}

#[cfg(not(unix))]
fn declared(_workspace: &Path, _home: Option<&Path>) -> Vec<PathBuf> {
    Vec::new()
}

/// Whether `path` lies in an agent's per-session scratch tree,
/// `claude-<uid>/<project>/<session>`, and not in this session's own.
pub(crate) fn another_sessions(path: &Path) -> bool {
    let names: Vec<&str> = path
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => name.to_str(),
            _ => None,
        })
        .collect();
    let Some(tree) = names.iter().position(|name| {
        name.strip_prefix("claude-")
            .is_some_and(|uid| !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit()))
    }) else {
        return false;
    };
    VIEW.with(|view| {
        let view = view.borrow();
        view.session.is_none() || names.get(tree + 2).copied() != view.session.as_deref()
    })
}
