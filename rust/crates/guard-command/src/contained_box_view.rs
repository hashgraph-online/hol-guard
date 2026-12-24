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
    let lent = loan(command, guard_home, harness, session, workspace, home);
    VIEW.with(|view| view.borrow_mut().lent = lent);
    scope
}

/// Whether the loan in hand would be given again as it is. The launch asks
/// once it has noted which files the lent paths lead to, so what it hands to
/// the box is what passed the screens, and not a folder put there since.
pub fn lends_again(
    command: &str,
    guard_home: Option<&Path>,
    harness: &str,
    session: Option<&str>,
    workspace: &Path,
    home: Option<&Path>,
) -> bool {
    let given = lent();
    given.is_empty() || given == loan(command, guard_home, harness, session, workspace, home)
}

#[cfg(unix)]
fn loan(
    command: &str,
    guard_home: Option<&Path>,
    harness: &str,
    session: Option<&str>,
    workspace: &Path,
    home: Option<&Path>,
) -> Vec<PathBuf> {
    if !crate::contained_entry::enabled(guard_home, harness) {
        return Vec::new();
    }
    let lent =
        crate::pretool::workspace_contained::lent::lent(command, workspace, home, guard_home);
    let named = session.zip(guard_home).map_or(0, |(session, guard)| {
        crate::contained_prompt_reads::granted(guard, harness, session).len()
    });
    with_room(lent, named)
}

/// Off Unix nothing is lent.
#[cfg(not(unix))]
fn loan(
    _command: &str,
    _guard_home: Option<&Path>,
    _harness: &str,
    _session: Option<&str>,
    _workspace: &Path,
    _home: Option<&Path>,
) -> Vec<PathBuf> {
    Vec::new()
}

/// `lent`, or nothing when the box may have no room for all of it: a run is
/// given what the user approved, then the `named` paths of their prompts, and
/// a loan only what is left. The checks then never count on a path the box
/// would leave out.
#[cfg(unix)]
fn with_room(lent: Vec<PathBuf>, named: usize) -> Vec<PathBuf> {
    use crate::contained_prompt_reads::{MAX_APPROVED_ROOTS, MAX_ROOTS};
    if MAX_APPROVED_ROOTS + named + lent.len() > MAX_ROOTS {
        return Vec::new();
    }
    lent
}

/// The paths the run in hand is lent, for the launch to hand to its box.
pub fn lent() -> Vec<PathBuf> {
    VIEW.with(|view| view.borrow().lent.clone())
}

/// No external roots were visible to this reading. An absent scope proves
/// no visible grants, not that the session has no persisted grants.
#[cfg(unix)]
pub(crate) fn no_external_view_for(session: Option<&str>) -> bool {
    VIEW.with(|view| {
        let view = view.borrow();
        view.session.as_deref().is_none_or(|active| Some(active) == session)
            && view.granted.is_empty()
            && view.lent.is_empty()
    })
}

/// Check the exact session while the caller holds its actual opened view.
#[cfg(unix)]
pub(crate) fn active_ungranted_view_for(session: Option<&str>) -> bool {
    VIEW.with(|view| {
        let view = view.borrow();
        view.session.as_deref() == session && view.granted.is_empty() && view.lent.is_empty()
    })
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

#[cfg(all(test, unix))]
mod tests {
    use super::with_room;
    use std::path::PathBuf;

    #[test]
    fn local_review_sees_no_grants_in_default_or_matching_empty_scope() {
        let _default = super::set(None, Vec::new());
        assert!(super::no_external_view_for(Some("synthetic-session")));
        assert!(super::no_external_view_for(None));
        assert!(!super::active_ungranted_view_for(Some("synthetic-session")));
        let _session = super::set(Some("synthetic-session"), Vec::new());
        assert!(super::no_external_view_for(Some("synthetic-session")));
        assert!(super::active_ungranted_view_for(Some("synthetic-session")));
        assert!(!super::active_ungranted_view_for(Some("other-session")));
        assert!(!super::no_external_view_for(Some("other-session")));
        assert!(!super::no_external_view_for(None));
    }

    #[test]
    fn local_review_refuses_any_visible_prompt_or_loan_root() {
        let root = PathBuf::from("/synthetic/granted");
        let _granted = super::set(Some("synthetic-session"), vec![root.clone()]);
        assert!(!super::no_external_view_for(Some("synthetic-session")));
        assert!(!super::active_ungranted_view_for(Some("synthetic-session")));
        let _empty = super::set(Some("synthetic-session"), Vec::new());
        super::VIEW.with(|view| view.borrow_mut().lent.push(root));
        assert!(!super::no_external_view_for(Some("synthetic-session")));
        assert!(!super::active_ungranted_view_for(Some("synthetic-session")));
    }

    #[test]
    fn a_loan_is_made_only_when_the_box_has_room_for_all_of_it() {
        let paths = |count: usize| -> Vec<PathBuf> {
            (0..count)
                .map(|at| PathBuf::from(format!("/data/{at}")))
                .collect()
        };
        assert_eq!(with_room(paths(8), 0), paths(8));
        assert_eq!(with_room(paths(3), 5), paths(3));
        for (lent, named) in [(9, 0), (4, 5), (1, 8), (1, 16)] {
            assert!(with_room(paths(lent), named).is_empty(), "{lent} {named}");
        }
    }
}
