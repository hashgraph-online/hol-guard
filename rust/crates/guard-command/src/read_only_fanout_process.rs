//! Process ids one command looks up and `ps` reports on.
//!
//! Agents check on a job they started by name: `ps -o pid,etime -p $(pgrep -f
//! build | head -1)` or `pgrep -f build | xargs ps -o pid,etime -p`. `pgrep`
//! without `-l` or `-a` prints process ids and nothing else, and a filter
//! that keeps, orders or joins whole lines still prints only ids. Handed to
//! the `-p` option of `ps` they select processes: a digit can name no file,
//! option or program there, and no id at all makes `ps` print its usage.
//!
//! The readers here take words. The proof that `pgrep`, each filter and `ps`
//! are safe as commands of their own stays with the caller.

use crate::CommandSegmentV1;

/// Stands for an id in the words of the `ps` that receives it.
pub(crate) const PROCESS_ID: &str = "99999999";

/// `pgrep` options that only change which processes match.
const MATCH_FLAGS: &str = "fixno";

/// Whether `words` are a `pgrep` that prints ids only, apart by line breaks,
/// commas or blanks.
pub(crate) fn lists_ids(words: &[&str]) -> bool {
    let ["pgrep", arguments @ ..] = words else {
        return false;
    };
    let mut arguments = arguments.iter();
    while let Some(argument) = arguments.next() {
        let Some(flags) = argument.strip_prefix('-') else {
            // The pattern is the last word.
            return arguments.next().is_none();
        };
        let (value, accepted): (&str, fn(&str) -> bool) = match flags.chars().next() {
            Some('P') => (&flags[1..], id_list),
            Some('d') => (&flags[1..], id_separator),
            Some(_) if flags.chars().all(|flag| MATCH_FLAGS.contains(flag)) => continue,
            _ => return false,
        };
        let value = if value.is_empty() {
            arguments.next().copied().unwrap_or_default()
        } else {
            value
        };
        if !accepted(value) {
            return false;
        }
    }
    // `pgrep -P 4120` needs no pattern.
    true
}

fn id_list(value: &str) -> bool {
    !value.is_empty()
        && value
            .split(',')
            .all(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()))
}

/// What may stand between two ids: a comma or a blank.
pub(crate) fn id_separator(value: &str) -> bool {
    matches!(value, "," | " ")
}

/// Whether `words` are a filter whose output holds only ids when its input
/// does: whole lines kept by `head` or `tail`, ordered by `sort`, or joined
/// with a comma or a blank by `paste` or `tr`.
pub(crate) fn keeps_ids(words: &[&str]) -> bool {
    match words {
        ["head" | "tail"]
        | ["sort"]
        | ["sort", "-n" | "-u" | "-nu" | "-un" | "-r" | "-rn" | "-nr"] => true,
        ["head" | "tail", "-n", count] => line_count(count),
        ["head" | "tail", count] => count
            .strip_prefix("-n")
            .or_else(|| count.strip_prefix('-'))
            .is_some_and(line_count),
        ["tr", "\\n", separator] => id_separator(separator),
        ["paste", options @ .., "-"] | ["paste", options @ ..] => joins_lines(options),
        _ => false,
    }
}

/// `-sd,`, `-s -d,` or `-s -d ,`.
fn joins_lines(options: &[&str]) -> bool {
    match options {
        ["-s", "-d", separator] | ["-sd", separator] | ["-d", separator, "-s"] => {
            id_separator(separator)
        }
        ["-s", joined] | [joined, "-s"] => joined.strip_prefix("-d").is_some_and(id_separator),
        [joined] => joined.strip_prefix("-sd").is_some_and(id_separator),
        _ => false,
    }
}

fn line_count(value: &str) -> bool {
    !value.is_empty() && value.len() <= 6 && value.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether the word before an id is the `-p` of `ps`, alone or closing a
/// cluster such as `-fp`.
pub(crate) fn selects_by_id(option: &str) -> bool {
    option.strip_prefix('-').is_some_and(|flags| {
        flags.ends_with('p') && flags.bytes().all(|flag| flag.is_ascii_alphabetic())
    })
}

/// The arguments of the `ps` an `xargs` runs, with an id where the ids go:
/// `xargs [-r] [-n N] [-L N] ps ... -p` or `xargs -I{} ps ... -p {} ...`.
/// Every other option or program is `None`.
pub(crate) fn xargs_ps(arguments: &[String]) -> Option<Vec<String>> {
    let mut words = super::without_stderr_merge(arguments)
        .iter()
        .map(String::as_str);
    let (mut placed, mut counted) = (false, false);
    loop {
        match words.next()? {
            "ps" => break,
            "-r" | "--no-run-if-empty" => {}
            "-I{}" => placed = true,
            "-I" => placed = (words.next()? == "{}").then_some(true)?,
            option => {
                let count = option
                    .strip_prefix("-n")
                    .or_else(|| option.strip_prefix("-L"))?;
                let count = if count.is_empty() {
                    words.next()?
                } else {
                    count
                };
                counted = line_count(count).then_some(true)?;
            }
        }
    }
    let mut child: Vec<String> = words.map(str::to_owned).collect();
    if !placed {
        child
            .last()
            .is_some_and(|last| selects_by_id(last))
            .then(|| child.push(PROCESS_ID.to_owned()))?;
        return Some(child);
    }
    // A count option cancels `-I` in GNU xargs, and `{}` inside a longer word
    // would be rewritten there too.
    let mut holders = (0..child.len()).filter(|&at| child[at].contains("{}"));
    let at = holders.next()?;
    if counted
        || holders.next().is_some()
        || child[at] != "{}"
        || !selects_by_id(child.get(at.checked_sub(1)?)?)
    {
        return None;
    }
    child[at] = PROCESS_ID.to_owned();
    Some(child)
}

/// Whether the `xargs` at `pipeline_index`, with `arguments`, runs `ps` on the
/// ids a `pgrep` at the head of the same pipeline prints. `segments` end at
/// the stage before it.
pub(crate) fn xargs_reports(
    segments: &[CommandSegmentV1],
    pipeline_index: usize,
    execution_context: &str,
    arguments: &[String],
) -> bool {
    let Some(start) = segments.len().checked_sub(pipeline_index) else {
        return false;
    };
    let stages = &segments[start..];
    let plain = stages.iter().enumerate().all(|(index, stage)| {
        stage.pipeline_index == index
            && stage.execution_context == execution_context
            && stage.environment_names.is_empty()
            && stage.wrapper_chain.is_empty()
            && !stage.path_overridden
    });
    let words = |stage: &CommandSegmentV1| -> Vec<String> {
        stage
            .executable
            .iter()
            .chain(super::without_stderr_merge(&stage.arguments))
            .cloned()
            .collect()
    };
    let read = |stage: &CommandSegmentV1, reader: fn(&[&str]) -> bool| {
        let words = words(stage);
        reader(&words.iter().map(String::as_str).collect::<Vec<_>>())
    };
    plain
        && stages.split_first().is_some_and(|(producer, filters)| {
            read(producer, lists_ids) && filters.iter().all(|filter| read(filter, keeps_ids))
        })
        && xargs_ps(arguments).is_some()
}

#[cfg(test)]
#[path = "read_only_fanout_process_tests.rs"]
mod tests;

/// The arguments of a `ps` that prints one number or nothing: `ps -o ppid=
/// -p 4242`. One numeric column with its header blanked, for processes named
/// by digits, so the output holds digits and blanks only.
pub(crate) fn prints_one_number(arguments: &[&str]) -> bool {
    let mut column = false;
    let mut process = false;
    let mut words = arguments.iter();
    while let Some(&word) = words.next() {
        let (flag, value) = match word {
            "-o" | "-p" => (word, words.next().copied()),
            joined => match (joined.strip_prefix("-o"), joined.strip_prefix("-p")) {
                (Some(value), _) if !value.is_empty() => ("-o", Some(value)),
                (_, Some(value)) if !value.is_empty() => ("-p", Some(value)),
                _ => return false,
            },
        };
        match (flag, value) {
            ("-o", Some(value)) if !column => {
                column = matches!(
                    value,
                    "pid=" | "ppid=" | "pgid=" | "sess=" | "rss=" | "vsz=" | "etimes=" | "nlwp="
                );
                if !column {
                    return false;
                }
            }
            ("-p", Some(value))
                if !process && !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) =>
            {
                process = true
            }
            _ => return false,
        }
    }
    column && process
}
