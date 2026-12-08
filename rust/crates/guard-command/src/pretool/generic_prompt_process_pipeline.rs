//! The process list a prompt pipes into `xargs kill` or a `kill $(...)`
//! substitution. The stop is bounded only when the list that reaches `kill`
//! comes from a fixed-name, port, pid-file or job selector and every later
//! stage can only narrow or reshape that list, never replace it.

use super::process_stop::{command_tokens, fixed_name, name_selector, unquote, CONJUNCTIONS};
use regex::Regex;
use std::sync::OnceLock;

/// What one pipeline stage does to the list it receives.
enum Stage {
    /// Ignores its input and lists processes of its own; `true` when that
    /// list is narrowed to named processes.
    Source(bool),
    /// Keeps a subset or a field of each input line.
    Narrow,
}

/// A pipeline that lists the processes `xargs kill` or a substitution stops.
/// Prose may lead into the first stage ("run this: pgrep"). A stage that
/// lists processes of its own replaces what came before it, so the last such
/// stage, or a fixed-pattern grep after it, decides whether the list is
/// bounded.
pub(super) fn bounded_pipeline(chain: &str) -> bool {
    static FIRST_STAGE: OnceLock<Regex> = OnceLock::new();
    let first_stage = FIRST_STAGE.get_or_init(|| {
        Regex::new(r"(?:^|[\s:(])(?:ps|pgrep|pidof|lsof|cat|jobs|grep|egrep|rg|awk|cut|head|tail|sort|uniq)(?:\s|$)")
            .expect("bounded pipeline stage")
    });
    if chain.contains("||") {
        return false;
    }
    let mut selected = false;
    for (position, stage) in chain.split('|').enumerate() {
        let stage = if position == 0 {
            match first_stage.find_iter(stage).last() {
                Some(found) => &stage[found.start()..],
                None => return false,
            }
        } else {
            stage
        };
        let Some(tokens) = command_tokens(stage.trim_start_matches([' ', '\t', ':', '(']), true)
        else {
            return false;
        };
        let Some((&command, arguments)) = tokens.split_first() else {
            return false;
        };
        match stage_effect(command, arguments) {
            Some(Stage::Source(named)) => selected = named,
            Some(Stage::Narrow) => {
                if matches!(command, "grep" | "egrep" | "rg") {
                    selected |= positive_grep(arguments);
                }
            }
            None => return false,
        }
    }
    selected
}

/// `None` for a command, or a form of one, that can print text which was
/// never in its input, such as an awk program or a character cut.
fn stage_effect(command: &str, arguments: &[&str]) -> Option<Stage> {
    let named = match command {
        "pgrep" => name_selector(arguments, 1) == Some(arguments.len()),
        "pidof" => {
            arguments.iter().any(|token| fixed_name(token))
                && arguments
                    .iter()
                    .all(|token| token.starts_with('-') || fixed_name(token))
        }
        "lsof" => lsof_port_listing(arguments),
        "cat" => {
            !arguments.is_empty()
                && arguments
                    .iter()
                    .all(|token| unquote(token).ends_with(".pid"))
        }
        "jobs" => arguments.contains(&"-p"),
        "ps" => false,
        // `-o` prints only the match and `-f` reads patterns from a file.
        "grep" | "egrep" | "rg" => {
            return arguments
                .iter()
                .all(|token| {
                    token
                        .strip_prefix('-')
                        .is_none_or(|flags| !flags.contains(['o', 'f']))
                })
                .then_some(Stage::Narrow);
        }
        "awk" => return awk_field(arguments).then_some(Stage::Narrow),
        "cut" => return cut_fields(arguments).then_some(Stage::Narrow),
        "head" | "tail" => return line_count(arguments).then_some(Stage::Narrow),
        "sort" | "uniq" => {
            return arguments
                .iter()
                .all(|token| {
                    token.strip_prefix('-').is_some_and(|flags| {
                        !flags.is_empty() && flags.bytes().all(|flag| b"nrubcdi".contains(&flag))
                    })
                })
                .then_some(Stage::Narrow);
        }
        _ => return None,
    };
    Some(Stage::Source(named))
}

/// `awk '{print $2}'`, optionally with a field separator.
fn awk_field(arguments: &[&str]) -> bool {
    static PROGRAM: OnceLock<Regex> = OnceLock::new();
    let program = PROGRAM.get_or_init(|| {
        Regex::new(r"^\{\s*print\s+\$[1-9][0-9]?\s*;?\s*\}$").expect("bounded awk field")
    });
    let Some((last, options)) = arguments.split_last() else {
        return false;
    };
    let options_ok = match options {
        [] => true,
        [separator] => separator.starts_with("-f") && separator.len() > 2,
        ["-f", separator] => unquote(separator).len() <= 2 && !separator.contains('.'),
        _ => false,
    };
    options_ok && program.is_match(unquote(last))
}

/// `cut -d' ' -f2`: whole fields only, never characters or bytes.
fn cut_fields(arguments: &[&str]) -> bool {
    let mut expects_value = false;
    let mut fields = false;
    for &token in arguments {
        if expects_value {
            expects_value = false;
            continue;
        }
        match token {
            "-d" | "-f" => {
                fields |= token == "-f";
                expects_value = true;
            }
            _ if token.starts_with("-d") => {}
            _ if token.starts_with("-f") => fields = true,
            _ => return false,
        }
    }
    fields && !expects_value
}

/// `head -n 1`, `tail -1`, `head -n1`: a line count only.
fn line_count(arguments: &[&str]) -> bool {
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    match arguments {
        [] => true,
        [flag] => flag
            .strip_prefix("-n")
            .or_else(|| flag.strip_prefix('-'))
            .is_some_and(digits),
        ["-n", count] => digits(count),
        _ => false,
    }
}

/// `lsof -ti:3000`, `lsof -t -i tcp:5173`: the processes on one port.
fn lsof_port_listing(arguments: &[&str]) -> bool {
    static PORT: OnceLock<Regex> = OnceLock::new();
    let port = PORT.get_or_init(|| Regex::new(r":[0-9]{1,5}$").expect("bounded port suffix"));
    let terse = arguments.iter().any(|token| {
        token.strip_prefix('-').is_some_and(|flags| {
            !flags.starts_with('s')
                && flags
                    .split(':')
                    .next()
                    .is_some_and(|letters| letters.contains('t'))
        })
    });
    terse
        && arguments.iter().any(|token| port.is_match(token))
        && arguments
            .iter()
            .all(|token| token.starts_with('-') || token.contains(':'))
}

/// A grep that keeps only lines with one fixed pattern; `-v` keeps the rest.
fn positive_grep(arguments: &[&str]) -> bool {
    let mut patterns = 0;
    for token in arguments {
        if let Some(flags) = token.strip_prefix('-') {
            if flags.contains('v') {
                return false;
            }
            continue;
        }
        if !fixed_name(token) {
            return false;
        }
        patterns += 1;
    }
    patterns == 1
}

/// The `xargs` options between the last `xargs` in this shell segment and a
/// `kill` right after them. `None` when no `xargs` leads into the stop, or
/// when prose or another stop sits between them ("| xargs kill -9, then stop
/// the watcher with kill ...").
pub(super) fn xargs_options(before: &str) -> Option<&str> {
    let segment_start = before
        .rfind(['|', ';', '&', '\n', '(', '`'])
        .map_or(0, |offset| offset + 1);
    let segment = &before[segment_start..];
    let start = segment
        .match_indices("xargs")
        .last()
        .and_then(|(offset, _)| {
            let boundary = segment[..offset]
                .chars()
                .last()
                .is_none_or(|previous| !previous.is_ascii_alphanumeric() && previous != '_');
            boundary.then_some(offset + "xargs".len())
        })?;
    let options = &segment[start..];
    if !options.is_empty() && !options.starts_with([' ', '\t']) {
        return None;
    }
    let clean = options.split_whitespace().all(|token| {
        !token.ends_with([',', '.', ':', '!', '?'])
            && !matches!(token, "kill" | "pkill" | "killall")
            && !CONJUNCTIONS.contains(&token)
    });
    clean.then_some(options)
}

/// Whether every `xargs` option keeps standard input as the argument source.
/// `-a` and `--arg-file` read the list from a file the prompt does not show.
pub(super) fn stdin_xargs_options(options: &str) -> bool {
    static OPTION: OnceLock<Regex> = OnceLock::new();
    let option = OPTION.get_or_init(|| {
        Regex::new(r"^(?:-[0-9deilnprstxz]+|--(?:null|no-run-if-empty|verbose|max-args=[0-9]+|max-procs=[0-9]+|max-lines=[0-9]+)|\{\}|[0-9]+)$")
            .expect("bounded xargs option")
    });
    options
        .split_whitespace()
        .all(|token| option.is_match(token))
}
