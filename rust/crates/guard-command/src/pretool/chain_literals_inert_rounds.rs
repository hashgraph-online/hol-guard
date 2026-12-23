//! The rounds that read standalone assignments out of a chain, one at a time,
//! until what is left projects as written.

use super::{assigned, project_direct, substitution_spans, MAX_COMMAND_CHARS};

/// [`project`](super::project), reading up to `budget` standalone assignments
/// of a substitution out of the chain when the chain does not project as
/// written (see the `assigned` module).
pub(super) fn project_with(
    command: &str,
    allowed: &dyn Fn(&str) -> bool,
    budget: usize,
) -> Option<String> {
    // A number the chain keeps and computes with is read before the direct
    // stand-ins, which would write a date's text into the arithmetic.
    if budget > 0 && command.len() <= MAX_COMMAND_CHARS && command.contains("$((") {
        let settled = assigned::number::number_one(command)
            .filter(|inlined| allowed(&inlined.judged))
            .and_then(|inlined| settle(&inlined.text, allowed, budget));
        if settled.is_some() {
            return settled;
        }
    }
    if let Some(projected) = project_direct(command, allowed) {
        return Some(projected);
    }
    if budget == 0
        || command.len() > MAX_COMMAND_CHARS
        || command
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n'))
    {
        return None;
    }
    let inlined = assigned::inline_one(command)?;
    if !allowed(&inlined.judged) {
        return None;
    }
    settle(&inlined.text, allowed, budget)
}

/// `text`, once an assignment was read out of it, with what is left projected.
fn settle(text: &str, allowed: &dyn Fn(&str) -> bool, budget: usize) -> Option<String> {
    match substitution_spans(text) {
        Some((spans, _)) if spans.is_empty() => Some(text.to_owned()),
        _ => project_with(text, allowed, budget - 1),
    }
}
