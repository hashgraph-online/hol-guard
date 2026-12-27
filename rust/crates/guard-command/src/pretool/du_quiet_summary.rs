//! A `du` size summary of a hidden directory whose errors are discarded.
//!
//! The ordinary `du` proof opens every directory below a hidden operand
//! before it admits `du -sh ~/.cache/tool`, because a directory `du` cannot
//! read prints its full path as an error, and that path can name a nested
//! entry no listing shows. The walk is capped, so a large cache keeps its
//! review even when nothing below it is private.
//!
//! With `2>/dev/null` on the segment, every such error goes to the null
//! device. A summary (`-s` without `-a`) then prints one total per operand,
//! labelled with the operand as typed, which is the name `ls -d` of the same
//! operand prints. So the hidden-directory screen alone settles it: the
//! operand must still clear every credential store and agent-state screen,
//! and the walk below it is no longer needed.
//!
//! Only plain spellings are taken. A pattern, a `--`, a depth, `-a`, `-H` or
//! `-L`, or a later redirect that sends stderr anywhere but the null device
//! keeps the ordinary proof.

use crate::pretool::read_paths::{hidden_listing, home_hidden_directory};

/// The most operands a discarded-error summary may name.
const MAX_OPERANDS: usize = 16;

/// Whether `du` in `segment` is proven, by the ordinary proof or by a summary
/// of hidden directories whose errors are discarded.
///
/// `merged` says a trailing `2>&1` was already taken off the segment. In
/// `2>/dev/null 2>&1` that later merge sends the errors back to standard
/// output, so a merged segment takes only the ordinary proof.
pub(in crate::pretool) fn safe_du(
    segment: &crate::CommandSegmentV1,
    context: crate::pretool::PathContext<'_>,
    merged: bool,
) -> bool {
    crate::pretool::metadata_reads::safe_du_arguments(&segment.arguments, context)
        || (!merged
            && stderr_discarded(&segment.text)
            && crate::pretool::directory_targets::home_targets_unquoted(segment)
            && crate::pretool::directory_targets::drive_targets_quoted(segment)
            && quiet_hidden_summary(&segment.arguments, context))
}

/// Whether the segment sends stderr to the null device and nowhere else.
///
/// The parse drops the `2>/dev/null` sink, so it is read from the text. Any
/// other descriptor duplication or redirection word keeps the ordinary proof:
/// `2>/dev/null 2>&1` would send the errors back to standard output.
fn stderr_discarded(text: &str) -> bool {
    let characters: Vec<char> = text.chars().collect();
    let sinks = (0..characters.len())
        .filter(|start| {
            crate::parser_segments::is_stderr_to_null_redirect(&characters, *start, false)
        })
        .count();
    sinks == 1 && text.matches('>').count() == 1 && !text.contains(['&', '<', '`', '$'])
}

/// Whether `arguments` are a `du` summary of plain hidden-directory operands.
fn quiet_hidden_summary(arguments: &[String], context: crate::pretool::PathContext<'_>) -> bool {
    let mut summarize = false;
    let mut operands = Vec::new();
    for argument in arguments {
        let word = argument.as_str();
        if let Some(long) = word.strip_prefix("--") {
            match long {
                "summarize" => summarize = true,
                "human-readable" | "total" | "apparent-sizes" | "si" | "one-file-system"
                | "bytes" => {}
                _ => return false,
            }
        } else if let Some(flags) = word.strip_prefix('-') {
            if flags.is_empty() || !flags.bytes().all(|flag| b"cghkmsxA".contains(&flag)) {
                return false;
            }
            summarize |= flags.contains('s');
        } else {
            operands.push(word);
        }
    }
    summarize
        && !operands.is_empty()
        && operands.len() <= MAX_OPERANDS
        && operands.iter().all(|operand| {
            // A `~` reaches the declared home only when the shell's HOME is it,
            // and `~name` is another user's home. A backslash may be dropped by
            // a POSIX shell on Windows, and the screen trims spaces, so either
            // would summarize a folder other than the one screened here.
            !operand.contains(['*', '?', '[', '{', '\\'])
                && operand.trim() == *operand
                && (!operand.starts_with('~')
                    || ((*operand == "~" || operand.starts_with("~/"))
                        && context.shell_home_matches))
                && (home_hidden_directory(operand, context.home_dir, context.cwd)
                    || hidden_listing::repository_hidden_directory(
                        operand,
                        context.home_dir,
                        context.cwd,
                    ))
        })
}
