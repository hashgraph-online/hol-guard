//! `$?` in an `echo` of a list the workspace sandbox runs. The runtime knows
//! the status each step ended with, so it can print it as the shell would.
use super::{operator, saved_status, Action, Chain, Token};
use std::borrow::Cow;

/// The word that stands in for `$?` while the list is read. A command that
/// already holds it is not read.
const STATUS: &str = "__hol_guard_status__";

/// `command` with each `$?` written as a plain word.
///
/// A quote the shell reads literally, an escape, a comment or a heredoc could
/// hold a `$?` that is only text, so a command with one is not read. The
/// saved status of [`saved_status`] keeps the reading it has.
pub(super) fn marked(command: &str) -> Option<Cow<'_, str>> {
    if command.contains(STATUS) {
        return None;
    }
    if !command.contains("$?") || saved_status(command).is_some() {
        return Some(Cow::Borrowed(command));
    }
    if command.contains(['\'', '\\', '#']) || command.contains("<<") {
        return None;
    }
    let read = command.replace("$?", STATUS);
    if !read.contains('\n') {
        return Some(Cow::Owned(read));
    }
    // Commands on lines of their own are the list a `;` writes. A line break
    // left over stands in a quote.
    super::lines::joined(&read)
        .filter(|list| !list.contains('\n'))
        .map(Cow::Owned)
}

/// Whether a step that is not an `echo` names a status.
pub(super) fn named(tokens: &[Token]) -> bool {
    tokens
        .iter()
        .any(|token| operator(token).is_none() && token.0.contains(STATUS))
}

/// The text around each status an `echo` prints, or `None` when it names none.
pub(super) fn parts(text: &str) -> Option<Vec<String>> {
    text.contains(STATUS)
        .then(|| text.split(STATUS).map(str::to_owned).collect())
}

/// Whether a line is printed as it stands with a status still in it.
pub(super) fn printed(chain: &Chain) -> bool {
    chain.steps.iter().any(|step| {
        matches!(&step.action, Action::Print { text } | Action::Fail { text, .. } if text.contains(STATUS))
    })
}
