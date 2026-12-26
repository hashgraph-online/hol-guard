//! `xargs kill`: signal the processes whose IDs another command prints.
//!
//! Freeing a port or stopping a dev server is usually written as
//! `lsof -ti:3000 | xargs kill -9` or `pgrep -f vite | xargs kill`. `xargs`
//! is a nested command executor, so the parser refused the segment as
//! unmodelled, and the evaluation failure became a hard block with nothing
//! to approve. The same intent spelled `kill -9 $(lsof -ti:3000)` already
//! gets an ordinary review.
//!
//! This shape is parsed instead of refused only when the program `xargs`
//! runs is `kill` with nothing but a signal, and every `xargs` option is one
//! that changes only how the IDs are batched. The segment then meets the
//! same review as any other `kill`. Nothing here allows it: which processes
//! receive the signal is known only when the command runs.
//!
//! Every other `xargs` program, an option that reads arguments from a file
//! (`-a`) or runs a prompt (`-p`), and a `kill` given anything beyond a
//! signal, keep the refusal.

use crate::executable_basename;

/// `xargs` options that take no value and only shape how input is split or
/// reported.
const XARGS_FLAGS: &[&str] = &["-r", "--no-run-if-empty", "-0", "--null", "-t", "--verbose"];

/// `xargs` options whose value is a count, written apart or attached.
const XARGS_COUNT_OPTIONS: &[&str] = &["-n", "-P", "-L"];

/// Whether `arguments` of an `xargs` segment run only `kill` with a signal.
pub(crate) fn xargs_signals_processes(executable: Option<&str>, arguments: &[String]) -> bool {
    if executable.is_none_or(|value| executable_basename(value) != "xargs") {
        return false;
    }
    let mut replacement: Option<&str> = None;
    let mut counted = false;
    let mut index = 0;
    while let Some(word) = arguments.get(index) {
        let word = word.as_str();
        if XARGS_FLAGS.contains(&word) {
            index += 1;
            continue;
        }
        if let Some(option) = XARGS_COUNT_OPTIONS
            .iter()
            .find(|option| word.starts_with(**option))
        {
            let attached = &word[option.len()..];
            let value = if attached.is_empty() {
                index += 1;
                match arguments.get(index) {
                    Some(value) => value.as_str(),
                    None => return false,
                }
            } else {
                attached
            };
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return false;
            }
            counted = true;
            index += 1;
            continue;
        }
        if let Some(attached) = word.strip_prefix("-I") {
            let value = if attached.is_empty() {
                index += 1;
                match arguments.get(index) {
                    Some(value) => value.as_str(),
                    None => return false,
                }
            } else {
                attached
            };
            if value.is_empty() || value.starts_with('-') {
                return false;
            }
            replacement = Some(value);
            index += 1;
            continue;
        }
        break;
    }
    let Some((program, rest)) = arguments.get(index..).and_then(<[String]>::split_first) else {
        return false;
    };
    if let Some(value) = replacement {
        // A count option cancels `-I` in GNU xargs, so the placeholder would
        // stay a literal operand. `-I` also replaces the string inside every
        // word, the program name included: `-I kill kill kill` runs whatever
        // the input names and `-I 9 kill -9 9` rewrites the signal. Only a
        // placeholder that stands alone as a whole operand is read.
        if counted
            || program.contains(value)
            || rest
                .iter()
                .any(|word| word != value && word.contains(value))
        {
            return false;
        }
    }
    program == "kill" && kill_signal_only(rest, replacement)
}

/// Whether `arguments` given to `kill` name at most a signal, plus the
/// `xargs -I` placeholder the IDs replace.
fn kill_signal_only(arguments: &[String], replacement: Option<&str>) -> bool {
    let mut index = 0;
    let mut signalled = false;
    while let Some(word) = arguments.get(index) {
        let word = word.as_str();
        if replacement == Some(word) {
            index += 1;
            continue;
        }
        if signalled {
            return false;
        }
        if matches!(word, "-s" | "--signal") {
            if !arguments.get(index + 1).is_some_and(|value| signal(value)) {
                return false;
            }
            index += 2;
        } else if word.strip_prefix('-').is_some_and(signal) {
            index += 1;
        } else {
            return false;
        }
        signalled = true;
    }
    // With `-I` the IDs land only where the placeholder stands.
    replacement.is_none_or(|value| arguments.iter().any(|word| word == value))
}

/// A signal written as a number or a name (`9`, `TERM`, `SIGKILL`).
fn signal(value: &str) -> bool {
    !value.is_empty()
        && (value.bytes().all(|byte| byte.is_ascii_digit())
            || value.bytes().all(|byte| byte.is_ascii_uppercase()))
}

#[cfg(test)]
#[path = "parser_xargs_signal_tests.rs"]
mod tests;
