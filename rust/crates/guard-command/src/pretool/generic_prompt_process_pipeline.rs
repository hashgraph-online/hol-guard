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
        Regex::new(r"(?i)(?:^|[\s:(])(?:ps|pgrep|pidof|lsof|cat|jobs|grep|egrep|rg|awk|cut|head|tail|sort|uniq)(?:\s|$)")
            .expect("bounded pipeline stage")
    });
    if chain.contains("||") {
        return false;
    }
    let mut selected = false;
    for (position, stage) in chain.split('|').enumerate() {
        // The first command word after the prose lead-in starts the stage;
        // a later word such as the name in `pgrep -x head` is an argument.
        let stage = if position == 0 {
            match first_stage.find(stage) {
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
        let command = command.to_ascii_lowercase();
        match stage_effect(&command, arguments) {
            Some(Stage::Source(named)) => selected = named,
            Some(Stage::Narrow) => {
                if matches!(command.as_str(), "grep" | "egrep" | "rg") {
                    selected |= positive_grep(arguments);
                }
            }
            None => return false,
        }
    }
    selected
}

/// `None` for a command, or a form of one, that can print text which was
/// never in its input, such as an awk program, a character cut or a count.
/// Options keep their case: `grep -F` is fixed text, `grep -f` reads a file.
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
                    .all(|token| unquote(token).to_ascii_lowercase().ends_with(".pid"))
        }
        "jobs" => arguments.contains(&"-p"),
        "ps" => false,
        // Only modes that print whole matching input lines: no `-o` match
        // parts, `-c` counts or `-f` pattern files.
        "grep" | "egrep" | "rg" => {
            return arguments
                .iter()
                .all(|token| {
                    token.strip_prefix('-').is_none_or(|flags| {
                        !flags.is_empty() && flags.bytes().all(|flag| b"ivwxFEGsPa".contains(&flag))
                    })
                })
                .then_some(Stage::Narrow);
        }
        "awk" => return awk_field(arguments).then_some(Stage::Narrow),
        "cut" => return cut_fields(arguments).then_some(Stage::Narrow),
        "head" | "tail" => return line_count(arguments).then_some(Stage::Narrow),
        "sort" => return sort_lines(arguments).then_some(Stage::Narrow),
        // `-c` would prefix each line with a count.
        "uniq" => {
            return arguments
                .iter()
                .all(|token| {
                    token.strip_prefix('-').is_some_and(|flags| {
                        !flags.is_empty() && flags.bytes().all(|flag| b"dui".contains(&flag))
                    })
                })
                .then_some(Stage::Narrow);
        }
        _ => return None,
    };
    Some(Stage::Source(named))
}

/// `sort -u`, `sort -k1,1n`, `sort -t: -k2`: reorders or drops whole lines.
/// `-o` writes a file and `-m` merges files instead of reading the pipe.
fn sort_lines(arguments: &[&str]) -> bool {
    let mut expects_value = false;
    for &token in arguments {
        if std::mem::take(&mut expects_value) {
            continue;
        }
        if token.starts_with("--key=") || token.starts_with("--field-separator=") {
            continue;
        }
        let Some(flags) = token.strip_prefix('-') else {
            return false;
        };
        let leading = flags.trim_start_matches(|flag: char| "nrubgfdiMVsh".contains(flag));
        match leading.chars().next() {
            None if !flags.is_empty() => {}
            Some('k' | 't') => expects_value = leading.len() == 1,
            _ => return false,
        }
    }
    !expects_value
}

/// `awk '{print $2}'`, optionally with a field separator (`-F`). A separator
/// with a digit could split a process id into a different one; lowercase `-f`
/// loads a program file instead.
fn awk_field(arguments: &[&str]) -> bool {
    static PROGRAM: OnceLock<Regex> = OnceLock::new();
    let program = PROGRAM.get_or_init(|| {
        Regex::new(r"^\{\s*print\s+\$[1-9][0-9]?\s*;?\s*\}$").expect("bounded awk field")
    });
    let Some((last, options)) = arguments.split_last() else {
        return false;
    };
    let separator_ok = |separator: &str| {
        let separator = unquote(separator);
        !separator.is_empty() && !separator.bytes().any(|byte| byte.is_ascii_digit())
    };
    let options_ok = match options {
        [] => true,
        ["-F", separator] => separator_ok(separator),
        [attached] => attached.strip_prefix("-F").is_some_and(separator_ok),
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

/// `lsof -ti:3000`, `lsof -t -i tcp:5173`: the processes on one port. lsof
/// joins selectors with OR, so a user, group, command, pid, file or directory
/// selector (`-ualice`, `-c node`, `+D dir`) would add processes of its own.
fn lsof_port_listing(arguments: &[&str]) -> bool {
    static PORT: OnceLock<Regex> = OnceLock::new();
    let port = PORT.get_or_init(|| {
        Regex::new(r"(?i)^[46]?(?:tcp|udp)?:[0-9]{1,5}$").expect("bounded lsof port")
    });
    let mut terse = false;
    let mut ported = false;
    for &token in arguments {
        let Some(flags) = token.strip_prefix('-') else {
            if !port.is_match(token) {
                return false;
            }
            ported = true;
            continue;
        };
        if flags.starts_with('s') {
            // `-sTCP:LISTEN` filters by state.
            continue;
        }
        let (letters, address) = flags.split_at(flags.find('i').unwrap_or(flags.len()));
        if letters.is_empty() && address.is_empty()
            || !letters.bytes().all(|flag| b"tnPla".contains(&flag))
        {
            return false;
        }
        terse |= letters.contains('t');
        let address = address.strip_prefix('i').unwrap_or(address);
        if !address.is_empty() {
            if !port.is_match(address) {
                return false;
            }
            ported = true;
        }
    }
    terse && ported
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

/// What leads into a stop word in its shell segment.
pub(super) enum XargsLead<'a> {
    /// No `xargs` hands the stop its targets.
    Absent,
    /// The `xargs` options before the stop word.
    Options(&'a str),
    /// `xargs` reads its list from a file or a redirect the prompt does not
    /// show (`xargs -a pids`, `--arg-file=pids.`, `< pids.txt`).
    FromFile,
}

/// The `xargs` options between the last `xargs` in this shell segment and a
/// stop word right after them. `Absent` when no `xargs` leads into the stop,
/// or when prose or another stop sits between them ("| xargs kill -9, then
/// stop the watcher with kill ..."). `rest` is the text after the stop word.
pub(super) fn xargs_lead<'a>(before: &'a str, rest: &str) -> XargsLead<'a> {
    let segment_start = before
        .rfind(['|', ';', '&', '\n', '(', '`'])
        .map_or(0, |offset| offset + 1);
    let segment = &before[segment_start..];
    let lowered = segment.to_ascii_lowercase();
    let Some(start) = lowered
        .match_indices("xargs")
        .last()
        .and_then(|(offset, _)| {
            let boundary = lowered[..offset]
                .chars()
                .last()
                .is_none_or(|previous| !previous.is_ascii_alphanumeric() && previous != '_');
            boundary.then_some(offset + "xargs".len())
        })
    else {
        return XargsLead::Absent;
    };
    let options = &segment[start..];
    if !options.is_empty() && !options.starts_with([' ', '\t']) {
        return XargsLead::Absent;
    }
    let rest_end = rest.find(['\n', '|', ';', '&']).unwrap_or(rest.len());
    if segment.contains('<') || rest[..rest_end].contains('<') {
        return XargsLead::FromFile;
    }
    for token in options.split_whitespace() {
        let token = token.to_ascii_lowercase();
        if token.starts_with("--arg-file")
            || token
                .strip_prefix('-')
                .is_some_and(|flags| !flags.starts_with('-') && flags.contains('a'))
        {
            return XargsLead::FromFile;
        }
        if token.ends_with([',', '.', ':', '!', '?'])
            || matches!(token.as_str(), "kill" | "pkill" | "killall")
            || CONJUNCTIONS.contains(&token.as_str())
        {
            return XargsLead::Absent;
        }
    }
    XargsLead::Options(options)
}

/// Whether every `xargs` option keeps standard input as the argument source.
pub(super) fn stdin_xargs_options(options: &str) -> bool {
    static OPTION: OnceLock<Regex> = OnceLock::new();
    let option = OPTION.get_or_init(|| {
        Regex::new(r"(?i)^(?:-[0-9deilnprstxz]+|--(?:null|no-run-if-empty|verbose|max-args=[0-9]+|max-procs=[0-9]+|max-lines=[0-9]+)|\{\}|[0-9]+)$")
            .expect("bounded xargs option")
    });
    options
        .split_whitespace()
        .all(|token| option.is_match(token))
}

/// The pipeline before the `| xargs` that feeds a stop, on the same line and
/// after the last shell separator.
pub(super) fn xargs_source(before: &str) -> Option<&str> {
    let line = &before[before.rfind('\n').map_or(0, |offset| offset + 1)..];
    let chain = &line[..line.rfind('|')?];
    let chain_start = chain
        .rfind([';', '&', '(', '`'])
        .map_or(0, |offset| offset + 1);
    Some(&chain[chain_start..])
}
