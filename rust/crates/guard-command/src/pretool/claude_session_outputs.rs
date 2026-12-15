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

use std::cell::RefCell;
use std::path::{Component, Path};

thread_local! {
    /// The calling session's id while a Claude Code call is evaluated,
    /// `None` otherwise.
    static SESSION: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Marks the evaluation on this thread as a Claude Code call from the session
/// the payload names, until the guard drops. A nested scope restores the
/// outer one.
pub(in crate::pretool) fn scope(harness: &str, payload: &serde_json::Value) -> Scope {
    let session = (harness == "claude-code")
        .then(|| {
            payload
                .get("session_id")
                .and_then(serde_json::Value::as_str)
        })
        .flatten()
        .filter(|id| plain_session_id(id))
        .map(str::to_owned);
    Scope(SESSION.with(|current| current.replace(session)))
}

#[must_use]
pub(in crate::pretool) struct Scope(Option<String>);

impl Drop for Scope {
    fn drop(&mut self) {
        let outer = self.0.take();
        let _ = SESSION.try_with(|current| current.replace(outer));
    }
}

/// A session id Claude Code uses as a directory name: letters, digits, `-`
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
/// Claude Code saved for the calling session, read during a Claude Code call.
pub(in crate::pretool) fn own_output(canonical: &Path, home_dir: Option<&str>) -> bool {
    let Some(own) = SESSION.with(|current| current.borrow().clone()) else {
        return false;
    };
    if !canonical.is_file() {
        return false;
    }
    let Some(home) = home_dir.and_then(|home| std::fs::canonicalize(home).ok()) else {
        return false;
    };
    // A linked `~/.claude` or `projects` could dress another tree as
    // Claude Code's own, so both must resolve to themselves.
    let projects = home.join(".claude").join("projects");
    if [home.join(".claude"), projects.clone()]
        .iter()
        .any(|root| std::fs::canonicalize(root).ok().as_ref() != Some(root))
    {
        return false;
    }
    let Ok(relative) = canonical.strip_prefix(&projects) else {
        return false;
    };
    let parts = relative
        .components()
        .map(|component| match component {
            Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect::<Option<Vec<_>>>();
    let Some([project, session, "tool-results", leaf]) = parts.as_deref() else {
        return false;
    };
    !project.starts_with('.')
        && *session == own
        && !leaf.starts_with('.')
        && (leaf.ends_with(".txt") || leaf.ends_with(".json"))
}
