//! The names a list keeps a command's output in before one of its loops.
//!
//! `b=$(git rev-parse HEAD); for f in a.md b.md; do git log -1 $b -- $f; done`
//! runs the assignment once and reads the same value on every pass. The
//! written-out list holds the assignment in front of the same reads, so it is
//! the list a person would write by hand, and the proofs that follow judge the
//! substitution and each read of its value there. This only finds those
//! assignments, so that the scan for the loop can step over them and the body
//! reader can leave a read of the name as it stands.

use super::super::super::for_loop_unroll::kept_name;
use crate::shell_structure::extract_command_substitution_spans;

/// `text` with the value of every `NAME=$( … )` step replaced by as many bytes
/// of quoted text, and each such name with the byte offset its step starts at.
///
/// The value stays in quotes, so no reader takes it for a literal it could
/// write into the loop. A substitution that is only part of a step, or a name
/// a shell or program reads for itself, is left as it stands and keeps the
/// scan closed.
pub(super) fn masked(text: &str) -> (String, Vec<(usize, String)>) {
    let mut out = text.to_owned();
    let mut names = Vec::new();
    if !text.contains("=$(") && !text.contains("=\"$(") {
        return (out, names);
    }
    let offsets: Vec<usize> = text
        .char_indices()
        .map(|(at, _)| at)
        .chain(std::iter::once(text.len()))
        .collect();
    for span in extract_command_substitution_spans(text) {
        let (Some(&start), Some(&end)) = (offsets.get(span.start), offsets.get(span.end)) else {
            continue;
        };
        if span.kind != "dollar" {
            continue;
        }
        let quoted = text[..start].ends_with('"') && text[end..].starts_with('"');
        let (start, end) = (start - usize::from(quoted), end + usize::from(quoted));
        let Some(name) = whole_step(&text[..start], &text[end..]) else {
            continue;
        };
        out.replace_range(start..end, &format!("\"{}\"", "x".repeat(end - start - 2)));
        names.push((start, name.to_owned()));
    }
    (out, names)
}

/// Whether `value` is what [`masked`] writes over a command's output.
pub(super) fn is_masked(value: &str) -> bool {
    value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .is_some_and(|inner| !inner.is_empty() && inner.bytes().all(|byte| byte == b'x'))
}

/// The name in `NAME=` when it opens a step and the value ends that step.
fn whole_step<'a>(before: &'a str, after: &str) -> Option<&'a str> {
    let step = before.strip_suffix('=')?;
    let from = step.rfind([';', '\n', '&', '|']).map_or(0, |at| at + 1);
    let name = step[from..].trim_start_matches([' ', '\t']);
    let after = after.trim_start_matches([' ', '\t']);
    let ends = after.is_empty()
        || after.starts_with([';', '\n'])
        || ["&&", "||"].iter().any(|join| after.starts_with(join));
    // A lone `&` puts the step before it in the background, and a pipe runs
    // the assignment in a shell of its own.
    let joined = &before[..from];
    let opens = !joined.ends_with(['&', '|']) || joined.ends_with("&&") || joined.ends_with("||");
    (ends && opens && kept_name(name)).then_some(name)
}

#[cfg(test)]
#[path = "control_flow_chain_kept_tests.rs"]
mod tests;
