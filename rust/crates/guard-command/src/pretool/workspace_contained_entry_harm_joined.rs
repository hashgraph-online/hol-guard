//! Which parts of a command run only because its `cd` into the temporary
//! folder succeeded.
//!
//! The box is given that folder to read. After `;`, a line break, `||` or `&`
//! a part also runs when the `cd` failed, so the folder is one outside the
//! workspace to it like any other.

use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::path::{Path, PathBuf};

/// For each segment of `model`, whether it is joined by `&&` to the `cd` that
/// enters `scratch`. A pipe after the first such part changes nothing.
pub(super) fn to_the_move(
    model: &CanonicalCommandV1,
    folders: &[PathBuf],
    scratch: Option<&Path>,
) -> Vec<bool> {
    let Some(scratch) = scratch else {
        return vec![false; model.segments.len()];
    };
    let text: Vec<char> = model.normalized_text.chars().collect();
    let connector = |from: usize, to: usize| -> String {
        let between = text.get(from..to).unwrap_or_default().iter();
        between
            .filter(|c| !matches!(c, '(' | ')' | '{' | '}') && (!c.is_whitespace() || **c == '\n'))
            .collect()
    };
    let (mut joined, mut end, mut just_moved) = (false, 0, false);
    let mut result = Vec::with_capacity(model.segments.len());
    for (index, segment) in model.segments.iter().enumerate() {
        let before = connector(end, segment.span.start);
        end = segment.span.end;
        let enters = enters(segment, folders, scratch);
        // A `cd` in a pipe moves only its own shell.
        joined = match before.trim_matches('\n') {
            "&&" => joined || enters,
            "|" | "|&" => joined && !just_moved,
            "||" => false,
            "" if index == 0 || !before.is_empty() => enters,
            other if other.ends_with([';', '&']) => enters,
            _ => false,
        };
        just_moved = enters;
        result.push(joined);
    }
    result
}

fn enters(segment: &CommandSegmentV1, folders: &[PathBuf], scratch: &Path) -> bool {
    let words = segment.executable.iter().chain(&segment.arguments);
    let mut words = words
        .map(|word| word.trim_start_matches('(').trim_end_matches(')'))
        .skip_while(|word| matches!(*word, "builtin" | "command" | "--"));
    if !matches!(words.next(), Some("cd" | "pushd")) {
        return false;
    }
    words
        .find(|word| !matches!(*word, "--" | "-L" | "-P"))
        .is_some_and(|target| {
            folders.iter().any(|folder| {
                let target = folder.join(super::paths::unquoted(target)).canonicalize();
                target.is_ok_and(|target| target.starts_with(scratch))
            })
        })
}
