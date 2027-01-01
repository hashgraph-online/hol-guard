#[path = "command_sequences.rs"]
mod command_sequences;
#[path = "date_arguments.rs"]
mod date_arguments;
#[path = "entered_directory.rs"]
pub(super) mod entered_directory;
#[path = "safe_reads_head_tail.rs"]
mod head_tail;
#[path = "safe_reads_jq.rs"]
mod jq_arguments;
#[path = "jq_filter.rs"]
pub(super) mod jq_filter;
#[path = "read_globs.rs"]
mod read_globs;
#[path = "safe_reads_sed.rs"]
mod sed_reads;
#[path = "test_predicates.rs"]
mod test_predicates;
pub(super) use super::read_paths::{
    bounded_file_read_target, bounded_omp_directory_read_target, bounded_omp_file_read_target,
    bounded_omp_selector_requires_review, bounded_read_target, bounded_structured_file_read_target,
    missing_read_target, safe_read_target, verified_path_context,
};
pub(super) use super::safe_scalar::safe_sleep_arguments;
pub(crate) use super::safe_writes::plan_note_write_sources;
pub(super) use super::safe_writes::{
    bounded_native_file_write_target, bounded_structured_file_write_target,
    safe_copy_arguments_into, safe_file_mutation_arguments,
};
pub(crate) use command_sequences::proven_created_file_removal;
pub(super) use command_sequences::{
    and_chained_cds, exact_safe_sequence, joiner, leading_and_cd, leading_and_cd_nested,
    leading_and_cd_only, leading_semicolon_cd, leading_semicolon_cd_nested, nested_cd_proof,
};
pub(super) use date_arguments::{date_reads_file, safe_date_arguments};
pub(super) use head_tail::{
    head_tail_file_operands, safe_head_tail_arguments, safe_head_tail_stdin_arguments,
};
pub(super) use jq_arguments::{
    jq_filter_position, safe_jq_file_arguments, safe_jq_piped_arguments, safe_jq_stdin_arguments,
};
pub(crate) use jq_filter::rendering_format as jq_rendering_format;
pub(crate) use jq_filter::variables_bound as jq_variables_bound;
pub(super) use read_globs::{
    directory_glob_file_matches, glob_file_matches, note_glob, wildcard_matches,
    wildcard_may_match, wildcard_sure_match,
};
pub(super) use sed_reads::{safe_sed_arguments, safe_sed_stdin_arguments, sed_writes_nothing};

pub(super) fn safe_file_predicate_arguments(
    arguments: &[String],
    text: &str,
    context: super::PathContext<'_>,
) -> bool {
    if test_predicates::answers_from_operands(arguments, text) {
        return true;
    }
    let [predicate, target] = test_predicates::without_negation(arguments) else {
        return false;
    };
    // Each predicate reads only the target's metadata: its type, permission
    // bits or size. `-x` is also true for a directory the caller may enter.
    // `-L` and its older spelling `-h` ask `lstat` whether the name itself is
    // a link and never follow it, one bit less than `-e` returns, so they
    // take the same proof; a link is as often to a directory as to a file.
    verified_path_context(context.home_dir, context.cwd)
        && matches!(
            predicate.as_str(),
            "-f" | "-d" | "-e" | "-r" | "-x" | "-s" | "-L" | "-h"
        )
        && !target.starts_with('-')
        && (bounded_read_target(
            target,
            context.home_dir,
            context.cwd,
            matches!(predicate.as_str(), "-d" | "-e" | "-x" | "-L" | "-h"),
        ) || metadata_only_target(target, context)
            || super::listing_reads::tested_glob_operand(target, context))
}

/// A target a read screen holds back although the predicate returns nothing
/// the screen protects.
///
/// `test -f ~/work/kubeconfig.digitalocean && …` is how a script decides
/// whether it has the file it was written for. What comes back is one bit
/// about that file, the same bit `ls` already prints for it, so a name that
/// reads like a credential's is no reason to hold the question back. The
/// store the credential is actually kept in is not admitted either way: the
/// listing rule answers for a file whose directory a read may already name.
///
/// A predicate is as often asked about a path that is not there yet, so an
/// unresolvable target is the ordinary case here rather than a spelling the
/// screens could not follow. A listing answers that question too, with the
/// bounds it needs: every missing component visible, and the nearest
/// existing ancestor a directory this context may name.
///
/// A hidden directory `ls -d` may already name, such as a repository's
/// `.git`, `.venv` or `.github`, or a tool home like `~/.cargo`, answers the
/// same one bit: whether it is there and of which kind.
///
/// The shell expands `~` with its own `HOME`, so a `~` spelling takes the
/// hidden-directory proof only when that is the home this context resolves.
/// `~name` is another account's home, which the proof never resolves, and an
/// operand with surrounding blanks names a different entry than the trimmed
/// one the proof would check. Quotes are gone by now, so a quoted `'~/x'`
/// that names an entry in the working directory keeps its review too.
fn metadata_only_target(target: &str, context: super::PathContext<'_>) -> bool {
    let literal_tilde_absent = || {
        context.cwd.is_some_and(|cwd| {
            std::fs::symlink_metadata(std::path::Path::new(cwd).join("~")).is_err()
        })
    };
    let hidden_home_known = !target.starts_with('~')
        || (context.shell_home_matches
            && (target == "~" || target.starts_with("~/"))
            && literal_tilde_absent());
    (hidden_home_known
        && target == target.trim()
        && (super::read_paths::repository_hidden_directory(target, context.home_dir, context.cwd)
            || super::read_paths::home_hidden_directory(target, context.home_dir, context.cwd)))
        || super::tool_bin_listing::credential_file_metadata_operand(target, context)
        || super::listing_reads::absent_listing_operand(target, context)
        || super::tool_bin_listing::venv_interpreter_operand(target, context)
}

pub(super) fn safe_listing_arguments(
    arguments: &[String],
    context: super::PathContext<'_>,
) -> bool {
    let mut options_done = false;
    arguments.iter().all(|argument| {
        if argument == "-" || argument == "-R" || argument == "--recursive" {
            return false;
        }
        // Only the first `--` ends the options; a second one names a file.
        if !options_done && argument == "--" {
            options_done = true;
            return true;
        }
        if !options_done && argument.starts_with('-') {
            return !argument.contains('R');
        }
        (command_read_target(argument, context, true)
            && !super::search::skill_link_resolves_over_home(argument, context))
            || super::search::agent_root_listing(argument, context, false)
            || super::read_paths::repository_hidden_directory(
                argument,
                context.home_dir,
                context.cwd,
            )
            || super::read_paths::home_hidden_directory(argument, context.home_dir, context.cwd)
            // `ls -l` of a program prints what `stat` of it prints.
            || super::home_program_metadata::home_program_metadata(argument, context)
            || (super::search::skill_listing_root(argument, context, false)
                && !super::search::skill_link_resolves_over_home(argument, context))
            || super::listing_reads::absent_name_operand(argument, context)
            || super::tool_bin_listing::tool_bin_listing_operand(argument, context)
            || super::git_bash_programs::git_bash_program_listing_operand(argument)
            || super::tool_bin_listing::node_bin_listing_operand(argument, context)
            || super::tool_bin_listing::venv_interpreter_operand(argument, context)
            || super::tool_bin_listing::credential_file_metadata_operand(argument, context)
            || super::tool_bin_listing::special_file_metadata_operand(argument, context)
            || super::tool_bin_listing::global_package_listing_operand(argument, context)
            // A directory of the session's own repository whose every entry
            // is committed prints only names Git already shows, whatever
            // word the directory's own name carries, and a missing name
            // under such a directory prints `No such file or directory`.
            || super::search_scope_tracked::listing::resolves_to_listed_directory(
                argument,
                context.cwd,
            )
    })
}

pub(super) fn command_read_target(
    value: &str,
    context: super::PathContext<'_>,
    allow_directory: bool,
) -> bool {
    if context.home_dir.is_some() || context.cwd.is_some() {
        bounded_read_target(value, context.home_dir, context.cwd, allow_directory)
            || (!allow_directory && read_globs::bounded_glob_file_read_target(value, context))
            || (!allow_directory
                && super::chain_temporary::absent_temporary_read_target(
                    value,
                    context.home_dir,
                    context.cwd,
                ))
            || (!allow_directory
                && super::chain_temporary::saved_in_missing_folder(value, context))
            || (!allow_directory
                && super::read_paths::home_hidden_content_read(
                    value,
                    context.home_dir,
                    context.cwd,
                ))
            || (!allow_directory && super::search::safe_literal_bracket_read_target(value, context))
            // `grep` and `rg` already open a file named inside a repository
            // beside the session's own through this screen, including a name
            // that is not there yet: an agent spells one whenever it guesses
            // at a manifest. A reader that prints the file instead of
            // matching inside it reads no more than they do, and reading an
            // absent path prints an error, as it already does for a name
            // guessed inside the workspace.
            || (!allow_directory
                && super::search::sibling_repository_named_file(value, context, true))
            // A read of an absolute path with nothing at it prints the same
            // error the workspace-relative spelling already prints, as long
            // as no step of the command can put a file or a link there
            // first. Nothing is at the path, so it is neither a file nor a
            // directory: a caller that would accept a directory accepts this
            // for the same reason a caller that would not already does.
            || (context.creates_nothing
                && super::read_paths::bounded_missing_absolute_read_target(
                    value,
                    context.home_dir,
                    context.cwd,
                ))
    } else {
        safe_read_target(value)
    }
}

/// Upper bound on `cat` file operands. Each operand needs its own path proof,
/// so this only keeps the per-command proof cost bounded.
const MAX_PLAIN_FILE_TARGETS: usize = 16;

/// `cat a b` reads exactly what `cat a; cat b` reads, so every operand gets the
/// same single-file proof instead of sending multi-file reads to review.
pub(super) fn safe_plain_file_arguments(
    arguments: &[String],
    context: super::PathContext<'_>,
) -> bool {
    let mut targets = 0usize;
    let mut after_options = false;
    for argument in arguments {
        if after_options {
            if argument == "-" || !command_read_target(argument, context, false) {
                return false;
            }
            targets += 1;
            continue;
        }
        if argument == "--" {
            after_options = true;
            continue;
        }
        if argument == "-" || argument.starts_with("--") {
            return false;
        }
        if argument.starts_with('-') {
            if argument.bytes().skip(1).all(|byte| {
                matches!(
                    byte,
                    b'A' | b'b' | b'E' | b'e' | b'n' | b's' | b'T' | b't' | b'u' | b'v'
                )
            }) {
                continue;
            }
            return false;
        }
        if !command_read_target(argument, context, false) {
            return false;
        }
        targets += 1;
    }
    (1..=MAX_PLAIN_FILE_TARGETS).contains(&targets)
}

/// `cat -A`, `cat -n` and the like after a pipe: only display flags, no file
/// operand, so it copies the proven producer's output and reads nothing else.
pub(super) fn safe_cat_stdin_arguments(arguments: &[String]) -> bool {
    arguments.iter().all(|argument| {
        argument.strip_prefix('-').is_some_and(|flags| {
            !flags.is_empty()
                && flags.bytes().all(|byte| {
                    matches!(
                        byte,
                        b'A' | b'b' | b'E' | b'e' | b'n' | b's' | b'T' | b't' | b'u' | b'v'
                    )
                })
        })
    })
}

pub(super) fn safe_word_count_arguments(
    arguments: &[String],
    piped_input: bool,
    context: super::PathContext<'_>,
) -> bool {
    safe_word_count_with_targets(arguments, piped_input, context, true)
}

pub(super) fn safe_word_count_stdin_arguments(arguments: &[String]) -> bool {
    safe_word_count_with_targets(arguments, true, super::PathContext::default(), false)
}

pub(super) fn safe_byte_dump_arguments(
    arguments: &[String],
    piped_input: bool,
    context: super::PathContext<'_>,
) -> bool {
    safe_byte_dump_with_targets(arguments, piped_input, context, true)
}

pub(super) fn safe_byte_dump_stdin_arguments(arguments: &[String]) -> bool {
    safe_byte_dump_with_targets(arguments, true, super::PathContext::default(), false)
}

fn safe_byte_dump_with_targets(
    arguments: &[String],
    piped_input: bool,
    context: super::PathContext<'_>,
    allow_targets: bool,
) -> bool {
    let mut options = true;
    let mut target = false;
    let mut pending: Option<char> = None;
    for argument in arguments {
        if let Some(option) = pending.take() {
            if !byte_dump_option_value(option, argument) {
                return false;
            }
            continue;
        }
        if options && argument == "--" {
            options = false;
            continue;
        }
        if options
            && matches!(
                argument.as_str(),
                "-a" | "-b" | "-c" | "-d" | "-f" | "-o" | "-s" | "-v" | "-x"
            )
        {
            continue;
        }
        if options {
            if let Some(option @ ('A' | 'j' | 'N' | 't' | 'w')) = argument
                .strip_prefix('-')
                .and_then(|rest| rest.chars().next())
            {
                let value = &argument[2..];
                if value.is_empty() {
                    // `-w` alone takes no value; the others read the next word.
                    if option != 'w' {
                        pending = Some(option);
                    }
                } else if !byte_dump_option_value(option, value) {
                    return false;
                }
                continue;
            }
        }
        if target {
            return false;
        }
        if argument == "-" {
            if !piped_input {
                return false;
            }
        } else if argument.starts_with('-')
            || !allow_targets
            || !verified_path_context(context.home_dir, context.cwd)
            || !command_read_target(argument, context, false)
        {
            return false;
        }
        options = false;
        target = true;
    }
    pending.is_none() && (target || piped_input)
}

/// The value of an `od` option that only shapes the dump: an address radix,
/// a byte count or offset, an output type, or a line width. None of them
/// names a file, so the dumped file is still the one operand checked below.
fn byte_dump_option_value(option: char, value: &str) -> bool {
    match option {
        'A' => matches!(value, "n" | "d" | "o" | "x"),
        'j' | 'N' => byte_dump_count(value),
        't' => value.len() <= 16 && byte_dump_types(value),
        'w' => {
            !value.is_empty() && value.len() <= 6 && value.bytes().all(|byte| byte.is_ascii_digit())
        }
        _ => false,
    }
}

/// A byte count or offset as `od` parses it: decimal, `0x` hexadecimal, or
/// octal after a leading zero. `08` is not a number to `od`, so it is not
/// one here either.
fn byte_dump_count(value: &str) -> bool {
    let (digits, radix) = if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        (hex, 16)
    } else if value.len() > 1 && value.starts_with('0') {
        (&value[1..], 8)
    } else {
        (value, 10)
    };
    !digits.is_empty() && digits.len() <= 20 && digits.chars().all(|digit| digit.is_digit(radix))
}

/// An `od -t` type list: `a` and `c` stand alone, `d`, `o`, `u` and `x` take
/// an optional byte size or one of `C`, `S`, `I`, `L`, and `f` an optional
/// size or one of `F`, `D`, `L`. Each type may end in `z`.
fn byte_dump_types(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let size_letters: &[u8] = match bytes[index] {
            b'a' | b'c' => b"",
            b'd' | b'o' | b'u' | b'x' => b"CSIL",
            b'f' => b"FDL",
            _ => return false,
        };
        let kind = bytes[index];
        index += 1;
        if kind != b'a' && kind != b'c' {
            if bytes
                .get(index)
                .is_some_and(|byte| size_letters.contains(byte))
            {
                index += 1;
            } else {
                let start = index;
                while bytes.get(index).is_some_and(u8::is_ascii_digit) {
                    index += 1;
                }
                if index - start > 2 {
                    return false;
                }
            }
        }
        if bytes.get(index) == Some(&b'z') {
            index += 1;
        }
    }
    !bytes.is_empty()
}

fn safe_word_count_with_targets(
    arguments: &[String],
    piped_input: bool,
    context: super::PathContext<'_>,
    allow_targets: bool,
) -> bool {
    let mut operands = false;
    let mut separator = false;
    let mut saw_target = false;
    for argument in arguments {
        if !operands && argument == "--" {
            operands = true;
            separator = true;
            continue;
        }
        if !operands && argument.starts_with('-') && argument != "-" {
            let counting_option = matches!(
                argument.as_str(),
                "--bytes" | "--chars" | "--lines" | "--words" | "--max-line-length"
            ) || argument.strip_prefix('-').is_some_and(|flags| {
                !flags.is_empty()
                    && flags
                        .bytes()
                        .all(|flag| matches!(flag, b'c' | b'm' | b'l' | b'w' | b'L'))
            });
            if !counting_option {
                return false;
            }
            continue;
        }
        operands = true;
        if argument == "-" {
            if !piped_input {
                return false;
            }
        } else if !allow_targets
            || (argument.starts_with('-') && !separator)
            || !command_read_target(argument, context, false)
        {
            return false;
        }
        saw_target = true;
    }
    saw_target || piped_input
}

#[cfg(test)]
#[path = "safe_reads_jq_tests.rs"]
mod jq_stdin_boundary_tests;

#[cfg(test)]
#[path = "safe_reads_sed_tests.rs"]
mod sed_context_address_read_tests;
