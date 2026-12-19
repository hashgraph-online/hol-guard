//! An exit status a variable keeps, read in the sandbox shape.
//!
//! `make build; rc=$?; echo "rc=$rc"; exit $rc` reports the status `$?` holds
//! right after the build. The shape already takes `$?` itself, because a
//! decimal number names no path the sandbox would resolve differently. The
//! variable holds the same number, so a command that only prints, compares or
//! exits with it is read as if it were written `$?`.

use crate::command_parse_surface::{CanonicalCommandV1, CommandSegmentV1};
use std::borrow::Cow;

/// Commands that open no file and run no program named by their operands.
const REPORTERS: &[&str] = &["echo", "printf", "exit", "[", "test"];

/// The variable `segment` sets when it does nothing but keep the last exit
/// status.
pub(super) fn kept(segment: &CommandSegmentV1) -> Option<&str> {
    let text = segment.text.trim();
    (segment.executable.is_none()
        && segment.tokens.len() == 1
        && crate::command_compatibility::sets_ordinary_variables(segment)
        && crate::pretool::generic::chain_literals::shell_variable::saves_exit_status(text))
    .then(|| text.split_once('='))?
    .map(|(name, _)| name)
}

/// The segment at `index`, with each variable an earlier one keeps a status
/// in written as `$?` where the segment only reports it.
pub(super) fn spelled(model: &CanonicalCommandV1, index: usize) -> Cow<'_, CommandSegmentV1> {
    let segment = &model.segments[index];
    if !segment.text.contains('$')
        || segment.text.contains("$(")
        || !segment
            .executable
            .as_deref()
            .is_some_and(|name| REPORTERS.contains(&name))
        || super::reach::redirect_targets(&segment.text).any(|target| target.contains('$'))
    {
        return Cow::Borrowed(segment);
    }
    let mut spelled = Cow::Borrowed(segment);
    for name in model.segments[..index].iter().filter_map(kept) {
        let text = status_for(&spelled.text, name);
        if text != spelled.text {
            let segment = spelled.to_mut();
            segment.text = text;
            for argument in &mut segment.arguments {
                *argument = status_for(argument, name);
            }
        }
    }
    spelled
}

/// `text` with `$NAME` and `${NAME}` written as `$?`.
fn status_for(text: &str, name: &str) -> String {
    let text = text.replace(&format!("${{{name}}}"), "$?");
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(at) = rest.find('$') {
        let (before, from) = rest.split_at(at);
        out.push_str(before);
        out.push('$');
        rest = &from[1..];
        if let Some(after) = rest.strip_prefix(name).filter(|after| {
            !after.starts_with(|c: char| c == '_' || c == '[' || c.is_ascii_alphanumeric())
        }) {
            out.push('?');
            rest = after;
        }
    }
    out + rest
}

#[cfg(test)]
#[path = "workspace_contained_status_tests.rs"]
mod tests;
