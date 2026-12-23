//! The operands of a read that runs after a `cd` in a chain such as
//! `cd /tmp/a && gh api <logs> > /tmp/a/j.log; wc -l /tmp/a/j.log`.
//!
//! An absent name inside a repository is still a safe read on its own. Here
//! the directory was chosen by `cd`, so an operand has to be the file in that
//! directory: `cat one.txt` after `cd web` is not the `one.txt` that sits
//! beside `web`.

use super::super::super::PathContext;
use crate::CommandSegmentV1;
use std::path::Path;

/// Every operand of `segment` names the file it reads in the directory
/// `context` describes, or the program takes no file operand at all.
pub(super) fn named_here(segment: &CommandSegmentV1, context: PathContext<'_>) -> bool {
    if operands_are_words(segment) {
        return true;
    }
    let pattern = pattern_operand(segment);
    segment
        .arguments
        .iter()
        .enumerate()
        .all(|(position, argument)| Some(position) == pattern || names_file_here(argument, context))
}

/// The position of the pattern `grep` or `rg` takes as its first operand:
/// `grep -nE 'error|panicked' /tmp/a/j.log`. The pattern is matched, never
/// opened. A command that names its pattern with `-e` or reads it from a file
/// with `-f`, in any spelling, has no pattern operand, so every operand stays
/// a path to prove.
fn pattern_operand(segment: &CommandSegmentV1) -> Option<usize> {
    if !matches!(segment.executable.as_deref(), Some("grep" | "rg")) {
        return None;
    }
    // `--` would let a pattern start with `-`, so the first plain word would
    // be a path. Such a command keeps every operand a path to prove.
    let names_pattern = |argument: &String| {
        argument == "--"
            || argument.starts_with("--regexp")
            || argument.starts_with("--file")
            || (argument.starts_with('-')
                && !argument.starts_with("--")
                && argument.contains(['e', 'f']))
    };
    if segment.arguments.iter().any(names_pattern) {
        return None;
    }
    segment
        .arguments
        .iter()
        .position(|argument| !argument.starts_with('-'))
}

/// `gh` takes a command, an endpoint and flag values, never a file operand:
/// `gh api repos/o/r/actions/jobs/1/logs` names no path in any directory. Its
/// own segment proof refuses every flag that opens a file, so the file check
/// would only refuse the endpoint for not being a file.
fn operands_are_words(segment: &CommandSegmentV1) -> bool {
    segment.executable.as_deref() == Some("gh")
}

/// A relative operand must be the file in the directory the `cd` chose. An
/// absolute operand names the same path from every directory, so the
/// segment's own read proof, which already ran with this context, decides it
/// exactly as it does without the `cd`: an absent temporary log the chain
/// fetched into, or a file that exists.
fn names_file_here(argument: &str, context: PathContext<'_>) -> bool {
    let path = Path::new(argument);
    argument.starts_with('-')
        || path.is_absolute()
        || context
            .cwd
            .is_some_and(|cwd| Path::new(cwd).join(path).is_file())
}
