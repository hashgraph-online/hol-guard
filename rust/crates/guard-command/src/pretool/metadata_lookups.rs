//! `stat` and `file`: lookups that report on the names they are handed.
//!
//! Neither program walks below an operand, so each operand only has to be a
//! name a reader may open, a directory a listing may name, or a glob whose
//! every match is one of those (see `metadata_globs`).

use crate::pretool::{safe_reads, search, PathContext};

const MAX_OPERANDS: usize = 16;

pub(in crate::pretool) fn safe_stat_arguments(
    arguments: &[String],
    context: PathContext<'_>,
) -> bool {
    let mut operands = Vec::new();
    // GNU stat can interpret BSD formatting flags as bare file options.
    let mut format_operands = Vec::new();
    let mut after_options = false;
    let (mut options_end, mut follows_links) = (usize::MAX, false);
    let mut values = arguments.iter();
    while let Some(argument) = values.next() {
        let option = argument.as_str();
        if after_options || !option.starts_with('-') || option == "-" {
            operands.push(option);
        } else if option == "--" {
            (after_options, options_end) = (true, operands.len());
        } else if option == "-c"
            || (matches!(option, "-f" | "-t")
                && cfg!(any(
                    target_os = "macos",
                    target_os = "freebsd",
                    target_os = "netbsd",
                    target_os = "openbsd",
                    target_os = "dragonfly"
                )))
        {
            // BSD stat takes a format operand for -f/-t, GNU stat does not.
            let Some(format) = values.next().filter(|format| stat_format(format)) else {
                return false;
            };
            if option != "-c" {
                format_operands.push(format.as_str());
            }
        } else if matches!(option, "-f" | "-t") {
            // GNU stat: -f prints filesystem data, -t is terse. The *next*
            // argument is a file operand and must pass its own path proof.
        } else if let Some(long) = option.strip_prefix("--") {
            let allowed = match long.split_once('=') {
                Some(("format" | "printf", format)) => stat_format(format),
                Some(_) => false,
                None => matches!(long, "dereference" | "terse"),
            };
            if !allowed {
                return false;
            }
            follows_links |= long == "dereference";
        } else if !option[1..].bytes().all(|flag| b"FLlnqrsx".contains(&flag)) {
            return false;
        } else {
            follows_links |= option.contains('L');
        }
    }
    !operands.is_empty()
        && operands.len() <= MAX_OPERANDS
        && operands.iter().any(|operand| !inert_format(operand))
        && operands
            .iter()
            .chain(format_operands.iter())
            .enumerate()
            .all(|(index, operand)| {
                inert_format(operand)
                    || safe_reads::bounded_read_target(operand, context.home_dir, context.cwd, true)
                    || crate::pretool::metadata_globs::metadata_glob_operand(
                        operand,
                        context,
                        index >= options_end,
                        follows_links,
                        false,
                    )
                    || search::safe_literal_bracket_metadata_target(operand, context, true)
                    || crate::pretool::home_program_metadata::home_program_metadata(operand, context)
                    || crate::pretool::chain_temporary::absent_temporary_read_target(
                        operand,
                        context.home_dir,
                        context.cwd,
                    )
                    // `stat ../next-worktree` before adding a worktree there
                    // prints only an error, as `ls -ld` of the same name
                    // does, so a missing name takes the listing rule.
                    || crate::pretool::listing_reads::absent_listing_operand(operand, context)
            })
}

/// A format such as `"%N %Sm"` that GNU stat would take as a file name. Read
/// that way it is a metadata lookup of one name in the working directory,
/// never a content read. It names no other directory, no home path and no
/// glob, and the `%` keeps it from naming an ordinary file such as `.env` or
/// a key the working directory holds.
pub(in crate::pretool) fn inert_format(value: &str) -> bool {
    stat_format(value)
        && value.contains('%')
        && !value.starts_with(['~', '-'])
        && !value.contains(['/', '\\', '*', '?', '[', '$', '`'])
}

/// An output format is printed, never run: bounded, single-line text.
fn stat_format(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.contains(['\n', '\r', '\0'])
}

pub(in crate::pretool) fn safe_file_arguments(
    arguments: &[String],
    context: PathContext<'_>,
) -> bool {
    let mut operands = Vec::new();
    let (mut after_options, mut options_end) = (false, usize::MAX);
    for argument in arguments {
        let option = argument.as_str();
        if after_options || !option.starts_with('-') {
            operands.push(option);
        } else if option == "--" {
            (after_options, options_end) = (true, operands.len());
        } else if let Some(long) = option.strip_prefix("--") {
            if !matches!(
                long,
                "brief"
                    | "mime"
                    | "mime-type"
                    | "mime-encoding"
                    | "keep-going"
                    | "dereference"
                    | "no-dereference"
                    | "no-pad"
                    | "no-buffer"
                    | "raw"
                    | "print0"
                    | "extension"
                    | "apple"
                    | "version"
            ) {
                return false;
            }
        } else if option == "-"
            || !option[1..]
                .bytes()
                .all(|flag| b"bhiIkLNnrv0E".contains(&flag))
        {
            return false;
        }
    }
    !operands.is_empty()
        && operands.len() <= MAX_OPERANDS
        && operands.iter().enumerate().all(|(index, operand)| {
            *operand != "-"
                && (safe_reads::bounded_read_target(operand, context.home_dir, context.cwd, true)
                    // Some `file` builds follow links unless told otherwise.
                    || crate::pretool::metadata_globs::metadata_glob_operand(
                        operand,
                        context,
                        index >= options_end,
                        true,
                        false,
                    )
                    || search::safe_literal_bracket_metadata_target(operand, context, true)
                    || crate::pretool::home_program_metadata::home_program_metadata(operand, context)
                    || crate::pretool::listing_reads::absent_listing_operand(operand, context))
        })
}
