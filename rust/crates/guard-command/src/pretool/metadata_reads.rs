//! Disk-usage, filesystem and file-comparison reads proven without review.
//!
//! `du` and `df` report sizes from metadata and never open a file. `df` only
//! asks which filesystem holds each operand, so a plain path is enough. `du`
//! walks its operands and prints the name of every directory below them (every
//! file too with `-a`). With `-s` or a zero depth it prints only the operands,
//! and with a depth of one only their direct children: the names a plain
//! `ls -a` of the operand prints, so both take the `ls` read proof, including
//! its proof for a hidden home directory outside every credential store
//! (`du -sh ~/.cache/pip`). That proof also opens every directory below the
//! operand, because a directory `du` cannot read prints its full path as an
//! error. A deeper
//! or unlimited walk gets the same tree screen as `ls -R`. Following
//! symbolic links (`-L`) is not admitted, and neither is any option that reads
//! operand or pattern lists from a file (`--files0-from`, `-X`).
//!
//! An operand that does not exist makes `du` print only an error, exactly as
//! `ls` does, so it gets the same absent-path proof as an `ls` operand: a
//! sibling checkout's missing `node_modules` is no more revealing than listing
//! that checkout.
//!
//! `diff` reads the content of both operands. Two files each need the
//! ordinary read proof, or the absent chain-local temporary file proof. A
//! directory operand makes `diff` read the files inside it, so both operands
//! then need the recursive content-search screen.
//!
//! `cmp` reads both file operands the same way, so each one gets the `diff`
//! file proof. It has no recursive form.
//!
//! `file` reads the first bytes of each operand and prints a type label, never
//! the content, so each operand gets the ordinary read proof (a directory is
//! just labelled `directory`) or the absent-path proof. Options that load magic
//! or name lists from another path (`-m`, `-f`), compile magic (`-C`), touch
//! access times (`-p`), open devices (`-s`), run decompressors (`-z`) or take
//! a value are not admitted.
//!
//! `stat` prints the metadata of each operand and never opens it. A format
//! option (`-f`/`-t` on BSD, `-c`/`--format`/`--printf` on GNU) only shapes
//! that text. Every operand gets the ordinary read proof, or the absent
//! chain-local temporary file proof, so a credential path stays reviewed.
use super::{safe_reads, search};

#[path = "du_flags.rs"]
mod du_flags;
use du_flags::digits;
#[path = "metadata_lookups.rs"]
mod lookups;
pub(in crate::pretool) use lookups::inert_format;
pub(super) use lookups::{safe_file_arguments, safe_stat_arguments};

const MAX_OPERANDS: usize = 16;

pub(super) fn safe_du_arguments(arguments: &[String], context: super::PathContext<'_>) -> bool {
    let mut summarize = false;
    let mut all = false;
    // -H follows operand symlinks; the pathname-only hidden-home proof is
    // not stable against a symlink replacing an inspected operand.
    let mut dereference_arguments = false;
    let mut depth: Option<u32> = None;
    let mut limit = |value: &str| match value.parse::<u32>() {
        Ok(level) => {
            // `du` applies the last -d/--max-depth option, not the minimum.
            depth = Some(level);
            true
        }
        Err(_) => false,
    };
    let mut operands = Vec::new();
    // Operands before this index were not behind a `--`.
    let mut options_end = usize::MAX;
    let mut values = arguments.iter();
    while let Some(argument) = values.next() {
        let option = argument.as_str();
        if option == "--" {
            // Every word after the end of the options is an operand.
            options_end = operands.len();
            operands.extend(values.by_ref().map(String::as_str));
        } else if option == "-d" || option == "--max-depth" {
            match values.next() {
                Some(level) if digits(level) && limit(level) => {}
                _ => return false,
            }
        } else if let Some(level) = option.strip_prefix("-d").filter(|level| digits(level)) {
            if !limit(level) {
                return false;
            }
        } else if let Some(long) = option.strip_prefix("--") {
            match long.split_once('=') {
                Some(("max-depth", level)) if digits(level) && limit(level) => {}
                Some(("exclude", pattern)) if !pattern.is_empty() => {}
                Some((name, size)) if du_flags::sized_long(name, size) => {}
                None if long == "all" => all = true,
                None if long == "summarize" => summarize = true,
                None if du_flags::inert_long(long) => {}
                _ => return false,
            }
        } else if let Some(next) = du_flags::sized_short(option) {
            if next && !values.next().is_some_and(|size| du_flags::size(size)) {
                return false;
            }
        } else if let Some(flags) = option.strip_prefix('-').filter(|flags| !flags.is_empty()) {
            if !flags
                .bytes()
                .all(|flag| du_flags::INERT_SHORT.contains(&flag))
            {
                return false;
            }
            summarize |= flags.contains('s');
            all |= flags.contains('a');
            dereference_arguments |= flags.contains('H');
        } else if option == "-" {
            return false;
        } else {
            operands.push(option);
        }
    }
    if operands.is_empty() {
        operands.push(".");
    }
    // `-s` beside `-a` is an error for GNU `du` and a full walk for some BSD
    // builds, so only a summary without `-a` counts as listing nothing below.
    let walks_tree = if summarize && !all {
        false
    } else {
        depth.is_none_or(|level| level > 1)
    };
    let options_end = options_end.min(operands.len());
    operands.len() <= MAX_OPERANDS
        && operands.iter().enumerate().all(|(index, operand)| {
            // A pattern such as `du -sh *` sizes the names the shell expands
            // it to, which are the names `ls` of the same pattern prints. Each
            // match takes that listing's proof, and a walk below a match takes
            // the recursive one. A pattern that matches nothing stays
            // reviewed, because the shell may hand over its literal spelling.
            // Before a `--`, a match named like an option would be read as
            // one, so such a match keeps the review. A summary that walks
            // nothing below its operands takes the metadata glob proof, as
            // `stat` of the same pattern does (see `metadata_globs`).
            // A quoted route path such as `"app/(group)/items/[slug]"` is
            // handed over as typed, so it names one entry, screened as the
            // same path without brackets would be. Only a quoted spelling
            // takes this proof: unquoted, a bracket that matches nothing
            // vanishes under `nullglob` and `du` sizes the working directory.
            if operand.contains('[')
                && !operand.starts_with('-')
                && context.literal_words.iter().any(|word| word == operand)
                && (if walks_tree {
                    search::safe_literal_bracket_search_target(operand, context)
                } else {
                    search::safe_literal_bracket_metadata_target(operand, context, true)
                })
            {
                return true;
            }
            if operand.contains(['*', '?', '[']) && !walks_tree {
                return super::metadata_globs::metadata_glob_operand(
                    operand,
                    context,
                    index >= options_end,
                    dereference_arguments,
                    true,
                );
            }
            if operand.contains(['*', '?', '[']) {
                return (index >= options_end
                    || !search::glob_matches_option_word(operand, context))
                    && search::safe_glob_operand(operand, context, true)
                    && search::listable_spelling(operand, context, true, false);
            }
            let present = if walks_tree {
                search::safe_recursive_target(operand, context)
            } else {
                safe_reads::bounded_read_target(operand, context.home_dir, context.cwd, true)
                    || (!dereference_arguments
                        && (super::read_paths::home_hidden_size_summary(
                            operand,
                            context.home_dir,
                            context.cwd,
                        ) || super::read_paths::hidden_listing::repository_hidden_size_summary(
                            operand,
                            context.home_dir,
                            context.cwd,
                        )))
            };
            present || super::listing_reads::absent_listing_operand(operand, context)
        })
}

/// `df` with display flags and plain path operands. Besides the shared
/// flags, macOS `df` takes `-g` (1 GiB blocks), `-c` (a grand total) and
/// `-I` (no inode columns); each only changes what is printed. Flags that
/// take a value, such as `-t`, keep the review.
pub(super) fn safe_df_arguments(arguments: &[String]) -> bool {
    let mut operands = 0_usize;
    for argument in arguments {
        let option = argument.as_str();
        if let Some(long) = option.strip_prefix("--") {
            if !matches!(
                long,
                "human-readable" | "si" | "portability" | "local" | "inodes" | "total" | "all"
            ) {
                return false;
            }
        } else if let Some(flags) = option.strip_prefix('-') {
            if flags.is_empty() || !flags.bytes().all(|flag| b"acgHhIiklmP".contains(&flag)) {
                return false;
            }
        } else if plain_path(option) {
            operands += 1;
        } else {
            return false;
        }
    }
    operands <= MAX_OPERANDS
}

/// `diff` of two readable files, or of two directories that pass the
/// recursive search screen.
///
/// After a pipe one operand may be `-`, which compares what the proven
/// producer printed against a file: `git show HEAD:a.rs | diff - a.rs`. The
/// dash reads only that output, the way `sed` and `comm` read it, so the
/// other operand takes the ordinary file proof. Both operands as `-`, or a
/// dash with nothing piped into the segment, keeps the review.
pub(super) fn safe_diff_arguments(
    segment: &crate::CommandSegmentV1,
    context: super::PathContext<'_>,
) -> bool {
    let arguments = &segment.arguments;
    let piped_input = segment.pipeline_index > 0;
    let mut operands = Vec::new();
    let mut after_options = false;
    let mut values = arguments.iter();
    while let Some(argument) = values.next() {
        let option = argument.as_str();
        if after_options || !option.starts_with('-') || option == "-" {
            operands.push(option);
        } else if option == "--" {
            after_options = true;
        } else if option == "-U" {
            if !values.next().is_some_and(|lines| digits(lines)) {
                return false;
            }
        } else if !diff_option(option) {
            return false;
        }
    }
    let [left, right] = operands.as_slice() else {
        return false;
    };
    if let Some(file) = piped_comparison_file(left, right, piped_input) {
        return compared_file_readable(file, context);
    }
    if *left == "-" || *right == "-" {
        return false;
    }
    // A chain may diff a temporary copy it makes first, which is absent when
    // the hook runs; reading it can only report a missing file. The null
    // device reads as empty, so `diff -u /dev/null FILE` prints FILE.
    [left, right].iter().all(|operand| {
        super::git_hook_files::is_null_device(operand)
            || safe_reads::bounded_read_target(operand, context.home_dir, context.cwd, false)
            || search::safe_literal_bracket_read_target(operand, context)
            || super::chain_temporary::absent_temporary_read_target(
                operand,
                context.home_dir,
                context.cwd,
            )
    }) || [left, right]
        .iter()
        .all(|operand| search::safe_recursive_target_through_links(operand, context))
}

/// Output-format and comparison options. Options that read another file
/// (`--from-file`, `-X`, `-S`) or name a program are not on the list.
fn diff_option(option: &str) -> bool {
    if let Some(long) = option.strip_prefix("--") {
        return match long.split_once('=') {
            Some(("unified", lines)) => digits(lines),
            Some(("color", mode)) => matches!(mode, "never" | "auto" | "always"),
            Some(("exclude", pattern)) => !pattern.is_empty(),
            Some(_) => false,
            None => matches!(
                long,
                "unified"
                    | "brief"
                    | "recursive"
                    | "new-file"
                    | "ignore-all-space"
                    | "ignore-space-change"
                    | "ignore-blank-lines"
                    | "ignore-case"
                    | "text"
                    | "report-identical-files"
                    | "strip-trailing-cr"
                    | "side-by-side"
                    | "suppress-common-lines"
                    | "minimal"
                    | "color"
                    | "expand-tabs"
                    | "initial-tab"
                    | "show-c-function"
            ),
        };
    }
    option.strip_prefix("-U").is_some_and(digits)
        || option[1..]
            .bytes()
            .all(|flag| b"uqrNbwBiastpyEZ".contains(&flag))
}

/// `cmp FILE1 FILE2 [SKIP1 [SKIP2]]` reads both files and prints where they
/// first differ, or with `-l`/`-b` the differing bytes. Each file needs the
/// same proof as a `diff` file operand. Byte counts after the two files only
/// skip input. A directory makes `cmp` fail, so there is no recursive form.
///
/// After a pipe one of the two files may be `-`, as for `diff`.
pub(super) fn safe_cmp_arguments(
    segment: &crate::CommandSegmentV1,
    context: super::PathContext<'_>,
) -> bool {
    let arguments = &segment.arguments;
    let piped_input = segment.pipeline_index > 0;
    let mut operands = Vec::new();
    let mut after_options = false;
    let mut values = arguments.iter();
    while let Some(argument) = values.next() {
        let option = argument.as_str();
        if after_options || !option.starts_with('-') || option == "-" {
            operands.push(option);
        } else if option == "--" {
            after_options = true;
        } else if matches!(option, "-i" | "-n") {
            if !values.next().is_some_and(|count| cmp_count(count)) {
                return false;
            }
        } else if !cmp_option(option) {
            return false;
        }
    }
    let (files, skips) = operands.split_at(operands.len().min(2));
    let [left, right] = files else {
        return false;
    };
    if !skips.iter().all(|skip| digits(skip)) {
        return false;
    }
    if let Some(file) = piped_comparison_file(left, right, piped_input) {
        return compared_file_readable(file, context);
    }
    if *left == "-" || *right == "-" {
        return false;
    }
    [left, right]
        .iter()
        .all(|operand| compared_file_readable(operand, context))
}

/// The file operand of a two-operand comparison whose other operand is `-`
/// reading a pipe. `None` when nothing is piped in, when neither or both
/// operands are `-`, so the caller applies its ordinary proof.
fn piped_comparison_file<'a>(left: &'a str, right: &'a str, piped_input: bool) -> Option<&'a str> {
    if !piped_input {
        return None;
    }
    match (left == "-", right == "-") {
        (true, false) => Some(right),
        (false, true) => Some(left),
        _ => None,
    }
}

/// The read proof a compared file takes. A chain may compare against a
/// temporary copy it makes first, which is absent when the hook runs; reading
/// it can only report a missing file.
fn compared_file_readable(operand: &str, context: super::PathContext<'_>) -> bool {
    safe_reads::bounded_read_target(operand, context.home_dir, context.cwd, false)
        || search::safe_literal_bracket_read_target(operand, context)
        || super::chain_temporary::absent_temporary_read_target(
            operand,
            context.home_dir,
            context.cwd,
        )
}

/// Report-format options and byte limits. None of them names another file.
fn cmp_option(option: &str) -> bool {
    if let Some(long) = option.strip_prefix("--") {
        return match long.split_once('=') {
            Some(("bytes" | "ignore-initial", count)) => cmp_count(count),
            Some(_) => false,
            None => matches!(long, "print-bytes" | "verbose" | "quiet" | "silent"),
        };
    }
    let flags = &option[1..];
    flags.strip_prefix(['i', 'n']).is_some_and(cmp_count)
        || flags.bytes().all(|flag| b"bls".contains(&flag))
}

/// A byte count, or `SKIP1:SKIP2` for `-i`.
fn cmp_count(value: &str) -> bool {
    match value.split_once(':') {
        Some((left, right)) => digits(left) && digits(right),
        None => digits(value),
    }
}

/// `df` reads no file content, so an operand only has to be a literal path.
fn plain_path(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 4096
        && !value.contains([
            '$', '`', '|', ';', '&', '<', '>', '\n', '\r', '\0', '*', '?', '{', '}', '[', ']',
        ])
}

#[cfg(all(test, windows))]
#[path = "metadata_reads_windows_tests.rs"]
mod windows_tests;
