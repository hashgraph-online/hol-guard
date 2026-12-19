//! When a tool result is too large to return inline, Claude Code saves the
//! whole output under
//! `~/.claude/projects/<project>/<session id>/tool-results/<name>.txt`,
//! shows the model a short preview and tells it to read the file for the
//! rest. A review there stalls the session on output it produced moments ago:
//! the agent loses the end of its own test or build log and plans the run
//! again.
//!
//! While a Claude Code call is evaluated, a read of one of those files is
//! admitted only inside the directory named after the calling session's own
//! id, taken from the hook payload. Another session's saved output, the
//! session transcripts beside it, hidden or linked entries, and the same
//! files read by any other harness keep their review: the files echo command
//! output, which can hold secrets, and only the session that ran the command
//! has already seen it.
//!
//! Grok does the same with a command's output, in
//! `~/.grok/sessions/<folder>/<session id>/terminal/<call>.log`, and the same
//! rule admits it during a Grok call. The chat history and prompts beside the
//! `terminal` folder keep their review.
//!
//! Qoder spills the same kind of output to
//! `~/.qoder/tmp/<project>/tool-outputs/session-<session id>/<call>.output`,
//! with the folder above the session, and the rule admits it during a Qoder
//! call.

use std::cell::RefCell;
use std::path::{Component, Path};

thread_local! {
    /// The calling session while a call from a harness that saves output is
    /// evaluated, `None` otherwise.
    static SESSION: RefCell<Option<Session>> = const { RefCell::new(None) };
}

/// Where a harness saves the output of its own calls: below
/// `~/<home>/<tree>/<project>/<session id>/<folder>`, under one of
/// `extensions`.
struct Store {
    harness: &'static str,
    /// The payload fields the harness names its session in.
    session_fields: &'static [&'static str],
    home: &'static str,
    tree: &'static str,
    folder: &'static str,
    extensions: &'static [&'static str],
    /// Whether the folder holds one directory per session, named
    /// `session-<id>`, rather than sitting inside the session's directory.
    folder_first: bool,
}

static STORES: [Store; 3] = [
    Store {
        harness: "claude-code",
        session_fields: &["session_id"],
        home: ".claude",
        tree: "projects",
        folder: "tool-results",
        extensions: &["txt", "json"],
        folder_first: false,
    },
    Store {
        harness: "grok",
        session_fields: &["sessionId", "session_id"],
        home: ".grok",
        tree: "sessions",
        folder: "terminal",
        extensions: &["log"],
        folder_first: false,
    },
    Store {
        harness: "qoder",
        session_fields: &["session_id"],
        home: ".qoder",
        tree: "tmp",
        folder: "tool-outputs",
        extensions: &["output"],
        folder_first: true,
    },
];

#[derive(Clone)]
struct Session {
    store: &'static Store,
    id: String,
}

/// Marks the evaluation on this thread as a call from the session the payload
/// names, when its harness saves output this way, until the guard drops. A nested scope restores the
/// outer one.
pub(in crate::pretool) fn scope(harness: &str, payload: &serde_json::Value) -> Scope {
    let session = STORES
        .iter()
        .find(|store| store.harness == harness)
        .and_then(|store| {
            // Two fields that name different sessions name none.
            let mut named = store
                .session_fields
                .iter()
                .filter_map(|field| payload.get(*field));
            let id = named.next()?;
            let agree = named.all(|other| other == id);
            let id = id.as_str()?;
            (agree && plain_session_id(id)).then(|| Session {
                store,
                id: id.to_owned(),
            })
        });
    Scope(SESSION.with(|current| current.replace(session)))
}

#[must_use]
pub(in crate::pretool) struct Scope(Option<Session>);

impl Drop for Scope {
    fn drop(&mut self) {
        let outer = self.0.take();
        let _ = SESSION.try_with(|current| current.replace(outer));
    }
}

/// A session id a harness uses as a directory name: letters, digits, `-`
/// and `_` only, so it can never spell a parent, a hidden entry or a
/// separator.
fn plain_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('-')
        && id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
}

/// Whether `canonical`, a resolved path, is a regular file holding output that
/// the calling harness saved for the calling session.
pub(in crate::pretool) fn own_output(canonical: &Path, home_dir: Option<&str>) -> bool {
    let Some(session) = SESSION.with(|current| current.borrow().clone()) else {
        return false;
    };
    canonical.is_file()
        && canonical.parent().is_some_and(|folder| {
            own_folder(&session, folder, home_dir)
                && canonical
                    .file_name()
                    .and_then(|leaf| leaf.to_str())
                    .is_some_and(|leaf| saved_leaf(session.store, leaf))
        })
}

/// Whether `target`, the root a content search names, is the folder where the
/// calling harness saved the calling session's output, holding nothing but
/// such output: the search then prints only what the session already saw.
pub(in crate::pretool) fn own_output_folder(target: &str, home_dir: Option<&str>) -> bool {
    let Some(session) = SESSION.with(|current| current.borrow().clone()) else {
        return false;
    };
    // The spelling must already be the folder's own: no link, no `..`, no
    // expansion left to the shell. Only letters, digits and plain path
    // punctuation pass, so no brace list, glob, quote, escape, substitution
    // or word split can turn the shell's root into another folder. The same
    // check serves the Grep tool, whose root no shell expands, so a folder
    // under a path with a space, `~` or `%` keeps its review on both routes.
    let folder = Path::new(target.strip_suffix('/').unwrap_or(target));
    if !folder.is_absolute()
        || !target.chars().all(|c| {
            c.is_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | '@' | ',' | ':' | '=')
        })
        || std::fs::canonicalize(folder).ok().as_deref() != Some(folder)
        || !own_folder(&session, folder, home_dir)
    {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(folder) else {
        return false;
    };
    let entries = entries.take(MAX_FOLDER_ENTRIES + 1).collect::<Vec<_>>();
    entries.len() <= MAX_FOLDER_ENTRIES
        && entries.into_iter().all(|entry| {
            entry.is_ok_and(|entry| {
                entry.file_type().is_ok_and(|kind| kind.is_file())
                    && entry
                        .file_name()
                        .to_str()
                        .is_some_and(|leaf| saved_leaf(session.store, leaf))
            })
        })
}

/// The root a recursive shell search may walk: a bounded read target, or the
/// session's own output folder.
pub(in crate::pretool) fn walk_root(
    target: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    super::safe_reads::bounded_read_target(target, home_dir, cwd, true)
        || own_output_folder(target, home_dir)
}

/// Saved outputs one search over a session's folder may cover.
const MAX_FOLDER_ENTRIES: usize = 4096;

fn saved_leaf(store: &Store, leaf: &str) -> bool {
    !leaf.starts_with('.')
        && Path::new(leaf)
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| store.extensions.contains(&extension))
}

/// Whether `folder`, a resolved path, is the folder the session's harness
/// saves the session's output in.
fn own_folder(Session { store, id }: &Session, folder: &Path, home_dir: Option<&str>) -> bool {
    let Some(home) = home_dir.and_then(|home| std::fs::canonicalize(home).ok()) else {
        return false;
    };
    // A linked harness home or session tree could dress another tree as the
    // harness's own, so both must resolve to themselves.
    let harness_home = home.join(store.home);
    let tree = harness_home.join(store.tree);
    if [&harness_home, &tree]
        .iter()
        .any(|root| std::fs::canonicalize(root).ok().as_ref() != Some(*root))
    {
        return false;
    }
    let Ok(relative) = folder.strip_prefix(&tree) else {
        return false;
    };
    let parts = relative
        .components()
        .map(|component| match component {
            Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect::<Option<Vec<_>>>();
    let Some([project, mut session, mut named]) = parts.as_deref() else {
        return false;
    };
    if store.folder_first {
        std::mem::swap(&mut session, &mut named);
        let Some(bare) = session.strip_prefix("session-") else {
            return false;
        };
        session = bare;
    }
    !project.starts_with('.') && session == id && named == store.folder
}
