//! The excerpts CIGAR already added to a session. A later prompt in the same
//! session names an excerpt it already has instead of sending it again, so
//! a long session does not carry the same code once per prompt. An excerpt
//! counts as the same only when its file, lines and text all match, so code
//! edited since it was shown is sent again.
//!
//! Only this process remembers, for a bounded number of sessions; a
//! restart, or a session it no longer holds, gets every excerpt again. So
//! does a session the app compacted or cleared: its agent no longer holds
//! what earlier prompts were shown.
use std::cell::RefCell;
use std::collections::VecDeque;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

thread_local! {
    static CAPTURE: RefCell<Option<Vec<Span>>> = const { RefCell::new(None) };
}

struct CaptureGuard;

impl Drop for CaptureGuard {
    fn drop(&mut self) {
        CAPTURE.with(|cell| {
            let _ = cell.borrow_mut().take();
        });
    }
}

/// Runs `f` while diverting `remember` and `forget` into a request-local buffer
/// so staging a note for later delivery never mutates or evicts the shared seen
/// cache until the note is actually delivered.
pub(super) fn capture_for_delivery<R>(f: impl FnOnce() -> R) -> (R, Vec<Span>) {
    CAPTURE.with(|cell| {
        *cell.borrow_mut() = Some(Vec::new());
    });
    let _guard = CaptureGuard;
    let out = f();
    let captured = CAPTURE.with(|cell| cell.borrow_mut().take().unwrap_or_default());
    (out, captured)
}

const MAX_SESSIONS: usize = 64;
const MAX_SPANS: usize = 128;

/// Lines of one project file that a prompt's context showed, with a digest
/// of the text they held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Span {
    pub(super) path: String,
    pub(super) start: u64,
    pub(super) end: u64,
    digest: u64,
}

impl Span {
    pub(super) fn new(path: &str, start: u64, end: u64, text: &str) -> Self {
        let mut hasher = DefaultHasher::new();
        text.hash(&mut hasher);
        Self {
            path: path.to_owned(),
            start,
            end,
            digest: hasher.finish(),
        }
    }
}

/// Stands for the hint that ends a note, recorded beside the excerpts once
/// a note of the session carried it. No project file has an empty path, so
/// it never matches an excerpt.
pub(super) fn hint() -> Span {
    Span::new("", 0, 0, "hint")
}

/// One session of one app in one project.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Session {
    pub(super) root: PathBuf,
    pub(super) app: String,
    pub(super) id: String,
}

type Sessions = Mutex<VecDeque<(Session, Vec<Span>)>>;

fn sessions() -> &'static Sessions {
    static SESSIONS: OnceLock<Sessions> = OnceLock::new();
    SESSIONS.get_or_init(Default::default)
}

/// What earlier prompts of `session` were shown.
pub(super) fn earlier(session: &Session) -> Vec<Span> {
    let Ok(sessions) = sessions().lock() else {
        return Vec::new();
    };
    sessions
        .iter()
        .find(|(known, _)| known == session)
        .map(|(_, spans)| spans.clone())
        .unwrap_or_default()
}

/// Remembers what a prompt showed for its session and adds the files it
/// showed to `files`, for the savings record.
pub(super) fn keep(session: Option<&Session>, shown: &[Span], files: &mut Vec<String>) {
    if let Some(session) = session {
        remember(session, shown);
    }
    files.extend(shown.iter().map(|span| span.path.clone()));
}

/// Records what this prompt's context showed. The session moves to the back
/// of the list, and the oldest session or excerpt goes once a bound is met.
/// The once-per-session hint survives excerpt eviction within that session.
/// Pi and Oh My Pi drop the context when the agent is busy or the prompt
/// changed before it starts, so Guard cannot tell whether they showed it and
/// records nothing for them.
pub(super) fn remember(session: &Session, shown: &[Span]) {
    if shown.is_empty() || matches!(session.app.as_str(), "pi" | "omp") {
        return;
    }
    let diverted = CAPTURE.with(|cell| {
        if let Some(buf) = cell.borrow_mut().as_mut() {
            buf.extend(shown.iter().cloned());
            true
        } else {
            false
        }
    });
    if diverted {
        return;
    }
    let Ok(mut sessions) = sessions().lock() else {
        return;
    };
    let mut spans = sessions
        .iter()
        .position(|(known, _)| known == session)
        .and_then(|index| sessions.remove(index))
        .map(|(_, spans)| spans)
        .unwrap_or_default();
    spans.extend(shown.iter().cloned());
    let hint = hint();
    let has_hint = spans.contains(&hint);
    spans.retain(|span| span != &hint);
    let excerpt_limit = MAX_SPANS - usize::from(has_hint);
    let extra = spans.len().saturating_sub(excerpt_limit);
    spans.drain(..extra);
    if has_hint {
        spans.insert(0, hint);
    }
    while sessions.len() >= MAX_SESSIONS {
        sessions.pop_front();
    }
    sessions.push_back((session.clone(), spans));
}

/// Drops from `session` the excerpts `gone` matches, such as code cut from
/// a note before the agent saw it.
pub(super) fn forget(session: &Session, gone: impl Fn(&Span) -> bool) {
    let diverted = CAPTURE.with(|cell| {
        if let Some(buf) = cell.borrow_mut().as_mut() {
            buf.retain(|span| !gone(span));
            true
        } else {
            false
        }
    });
    if diverted {
        return;
    }
    let Ok(mut sessions) = sessions().lock() else {
        return;
    };
    if let Some((_, spans)) = sessions.iter_mut().find(|(known, _)| known == session) {
        spans.retain(|span| !gone(span));
    }
}

/// Forgets what `app`'s session `id` was shown, in every project. Claude Code
/// starts a session again after compacting or clearing it, and the agent then
/// holds only a summary: code shown before has to be sent again.
pub(crate) fn restarted(app: &str, id: &str) {
    super::pretool::clear(app, id);
    let Ok(mut sessions) = sessions().lock() else {
        return;
    };
    sessions.retain(|(known, _)| known.app != app || known.id != id);
}

/// Records one shown span for `app`'s session `id`, for tests outside this
/// module.
#[cfg(test)]
pub(crate) fn shown_for_test(app: &str, id: &str) {
    let session = Session {
        root: PathBuf::from("/seen-lifecycle-tests"),
        app: app.into(),
        id: id.into(),
    };
    remember(&session, &[Span::new("src/a.py", 1, 9, "text")]);
}

/// Whether `app`'s session `id` still holds what [`shown_for_test`] recorded.
#[cfg(test)]
pub(crate) fn holds_for_test(app: &str, id: &str) -> bool {
    let session = Session {
        root: PathBuf::from("/seen-lifecycle-tests"),
        app: app.into(),
        id: id.into(),
    };
    !earlier(&session).is_empty()
}

#[cfg(test)]
#[path = "context_assistance_prompt_seen_tests.rs"]
mod tests;
