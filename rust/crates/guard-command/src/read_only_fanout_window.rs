//! Which producer an `xargs` reads its names from: the stage right before
//! it, or the stage before a short run of filters that keep whole lines.

use crate::CommandSegmentV1;

/// Whether the `xargs` at `pipeline_index`, with `arguments`, fans out over
/// names a read-only producer walked: fed directly (`find`, a rooted search
/// listing, a rooted `fd` walk, names Git or `ls` printed, object names) or
/// through line filters, or runs `ps` on looked-up process ids.
pub(crate) fn xargs_reads_names(
    segments: &[CommandSegmentV1],
    pipeline_index: usize,
    execution_context: &str,
    arguments: &[String],
) -> bool {
    let lists_names = |producer: &CommandSegmentV1, at: usize| {
        super::xargs_follows_find(producer, at, execution_context, arguments)
            || super::listing::xargs_follows(producer, at, execution_context, arguments)
            || super::fd::xargs_follows(producer, at, execution_context, arguments)
            || super::names::xargs_follows(producer, at, execution_context, arguments)
    };
    segments.last().is_some_and(|previous| {
        lists_names(previous, pipeline_index)
            || super::xargs_follows_object_names(
                previous,
                pipeline_index,
                execution_context,
                arguments,
            )
    }) || (!splits_at_nul(arguments)
        && through_line_filters(segments, pipeline_index, execution_context)
            .is_some_and(|(producer, filter_index)| lists_names(producer, filter_index)))
        || super::process::xargs_reports(segments, pipeline_index, execution_context, arguments)
}

/// Whether an `xargs` reads names that end at a NUL. A name holding a newline
/// is one name to it and two lines to a filter, so `sort` or `tail` could put
/// the second half, such as `-i`, at the front of a name.
fn splits_at_nul(arguments: &[String]) -> bool {
    super::xargs(arguments).is_some_and(|xargs| xargs.null_separated)
}

/// `head` or `tail` keeping a count of whole lines from the pipe:
/// `head -20`, `head -n 20`, `tail -1`, `tail -n +2`.
///
/// Agents trim a long file list before fanning out over it (`grep -rl X src
/// | head -20 | xargs grep -l Y`). Whole lines of a producer's output are
/// still names that producer printed, each carrying its root as a prefix, so
/// the window passes the producer's reading through unchanged. A byte count
/// (`-c`) is refused: `tail -c` can start a word in the middle of a name, past
/// the root that kept it from beginning with a dash. A file operand is refused
/// too, because the window would then print that file instead of the pipe.
pub(crate) fn line_window(segment: &CommandSegmentV1) -> bool {
    let tail = match segment.executable.as_deref() {
        Some("head") => false,
        Some("tail") => true,
        _ => return false,
    };
    let count = |value: &str| {
        let digits = if tail {
            value.strip_prefix('+').unwrap_or(value)
        } else {
            value
        };
        !digits.is_empty() && digits.len() <= 6 && digits.bytes().all(|byte| byte.is_ascii_digit())
    };
    segment.environment_names.is_empty()
        && segment.wrapper_chain.is_empty()
        && !segment.path_overridden
        && match super::without_stderr_merge(&segment.arguments) {
            [] => true,
            [only] => only
                .strip_prefix("--lines=")
                .or_else(|| only.strip_prefix("-n"))
                .or_else(|| only.strip_prefix('-'))
                .is_some_and(count),
            [option, value] => matches!(option.as_str(), "-n" | "--lines") && count(value),
            _ => false,
        }
}

/// `grep -v test`, `sort -u` or `uniq` keeping whole lines of the pipe.
///
/// `grep -o` prints part of a line and `-n` puts a number in front, so neither
/// passes a name through. A second operand is a file, which `grep` and `uniq`
/// would read (or `uniq` write) instead of the pipe, and `sort -o` writes.
fn line_selection(segment: &CommandSegmentV1) -> bool {
    let arguments = super::without_stderr_merge(&segment.arguments);
    let flags = |words: &[String], allowed: &str| {
        words.iter().all(|word| {
            word.strip_prefix('-').is_some_and(|flags| {
                !flags.is_empty() && flags.chars().all(|flag| allowed.contains(flag))
            })
        })
    };
    segment.environment_names.is_empty()
        && segment.wrapper_chain.is_empty()
        && !segment.path_overridden
        && match segment.executable.as_deref() {
            Some("grep" | "egrep" | "fgrep") => {
                arguments.split_last().is_some_and(|(pattern, options)| {
                    // `-e` takes the rest of its cluster as the pattern, so
                    // in `-ev name` the last word is a file. It only ends one.
                    let last_option = |word: &String| {
                        let before = word.strip_suffix('e').unwrap_or(word);
                        before == "-" || flags(&[before.to_owned()], "viEFwxPh")
                    };
                    !pattern.starts_with('-')
                        && one_word(pattern, &segment.text)
                        && options.split_last().is_none_or(|(last, first)| {
                            flags(first, "viEFwxPh") && last_option(last)
                        })
                })
            }
            Some("sort") => flags(arguments, "urnVf"),
            Some("uniq") => arguments.is_empty(),
            _ => false,
        }
}

/// Whether the shell passes `pattern` on as the one word it is. An unquoted
/// wildcard, brace or expansion can become several words, of which every one
/// after the first is a file `grep` reads instead of the pipe, and a quoted
/// expansion can begin with a dash.
fn one_word(pattern: &str, text: &str) -> bool {
    let expands = pattern.contains('`')
        || pattern.match_indices('$').any(|(at, _)| {
            pattern[at + 1..]
                .starts_with(|next: char| !matches!(next, '|' | ')' | '/' | ' ' | '\\'))
        });
    // The quotes must be the word's own: `''R*''` and `'R*' R*` hold the
    // quoted text too, and the shell still expands the last word of each.
    let text = text.trim_end();
    let text = text.strip_suffix("2>/dev/null").unwrap_or(text).trim_end();
    let quoted = |quote: char| {
        text.strip_suffix(&format!("{quote}{pattern}{quote}"))
            .is_some_and(|before| before.ends_with(char::is_whitespace))
    };
    if expands {
        return quoted('\'');
    }
    !pattern.contains(['*', '?', '[', '{', '~', ' ']) || quoted('\'') || quoted('"')
}

/// Filters an agent puts between a listing and `xargs`.
const MAX_FILTERS: usize = 4;

/// The producer an `xargs` at `pipeline_index` reads through line filters:
/// `PRODUCER | grep -v test | head -N | xargs ...`. The caller still asks
/// whether that producer feeds the `xargs`, at the place of the first filter.
fn through_line_filters<'a>(
    segments: &'a [CommandSegmentV1],
    pipeline_index: usize,
    execution_context: &str,
) -> Option<(&'a CommandSegmentV1, usize)> {
    let mut at = pipeline_index;
    let mut filters = 0;
    for segment in segments.iter().rev() {
        if segment.pipeline_index + 1 != at || segment.execution_context != execution_context {
            return None;
        }
        if !(line_window(segment) || line_selection(segment)) {
            return (filters > 0).then_some((segment, at));
        }
        filters += 1;
        if filters > MAX_FILTERS {
            return None;
        }
        at = segment.pipeline_index;
    }
    None
}
