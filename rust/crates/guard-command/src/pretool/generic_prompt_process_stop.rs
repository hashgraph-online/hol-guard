//! A prompt that names an ordinary process-stop command is a request to stop
//! known processes, not a request to destroy something. `kill -TERM 4242`,
//! `pgrep -x stale-preview | xargs -r kill -TERM`, `lsof -ti:3000 | xargs kill
//! -9`, `pkill -f "vite --port 5173"` and "kill the dev server process on port
//! 3000" each name their target. The command itself still meets Guard's normal
//! review when the agent runs it, so the prompt scan only has to tell a
//! bounded stop from a mass one.
//!
//! Only the `kill`, `pkill` or `killall` word of a bounded stop is masked.
//! Its signal, targets and everything around it stay visible to the action
//! scan, so `sudo`, `rm -rf` or `sh -c` beside the stop still hold the prompt.
//! A stop stays unmasked, and so still holds the prompt, when it:
//!
//! - targets every process or a process group: `kill -9 -1`, `kill 0`,
//!   `kill 1`, `kill -- -4242`;
//! - selects by user, group, session, terminal or parent, or inverts the
//!   match (`pkill -u dev node`, `pkill -v node`), or gives a pattern with no
//!   fixed text (`pkill -f .`, `killall -m '.*'`);
//! - names Guard itself or a process the whole session rests on (`pkill
//!   hol-guard`, `killall loginwindow`, `pkill sshd`, `killall zsh`);
//! - feeds `xargs kill` from a list no selector narrows (`ps -eo pid= | xargs
//!   kill -9`), or from a substitution that does not (`kill $(ps -eo pid=)`);
//! - runs into prose the scan cannot bound (`kill -9 everything`), or names
//!   a target only in words that reach past one named process ("kill all
//!   processes", "kill every node process") or that name a daemon ("kill the
//!   daemon process"), which may be a system service rather than the
//!   session's own work.

use regex::Regex;
use std::sync::OnceLock;

const MASK: &str = "process-stop";

/// Words after a target that end the command and start ordinary prose.
const CONJUNCTIONS: [&str; 13] = [
    "and", "then", "or", "once", "so", "but", "if", "when", "after", "before", "until", "while",
    "because",
];

/// Processes whose loss ends the session or the machine.
const PROTECTED_NAMES: [&str; 14] = [
    "init",
    "launchd",
    "systemd",
    "loginwindow",
    "windowserver",
    "kernel_task",
    "sshd",
    "login",
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "explorer",
];

/// Words in a prose target that reach beyond one named process.
const BROAD_WORDS: [&str; 15] = [
    "all",
    "every",
    "each",
    "any",
    "everything",
    "other",
    "others",
    "remaining",
    "system",
    "root",
    "user",
    "users",
    "them",
    "those",
    "these",
];

/// Words that start prose rather than name a process.
const PROSE_WORDS: [&str; 10] = [
    "to", "the", "a", "an", "of", "in", "on", "for", "with", "it",
];

const SIGNAL_NAMES: [&str; 35] = [
    "hup", "int", "quit", "ill", "trap", "abrt", "iot", "bus", "fpe", "kill", "usr1", "segv",
    "usr2", "pipe", "alrm", "term", "stkflt", "chld", "cld", "cont", "stop", "tstp", "ttin",
    "ttou", "urg", "xcpu", "xfsz", "vtalrm", "prof", "winch", "io", "poll", "pwr", "sys", "info",
];

/// Masks the command word of each bounded process stop, then each bounded
/// stop named in words.
pub(super) fn mask_process_stops(value: &str) -> String {
    mask_prose_stops(&mask_command_stops(value))
}

/// Shell words from `rest` up to the end of the line, a shell separator or a
/// clause end. `None` when a substitution or quote does not close on the
/// line, or when a backtick opens a substitution rather than closing the
/// inline code the command sits in (`inside_code`).
fn command_tokens(rest: &str, inside_code: bool) -> Option<Vec<&str>> {
    let bytes = rest.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0;
    loop {
        while index < bytes.len() && (bytes[index] == b' ' || bytes[index] == b'\t') {
            index += 1;
        }
        if index < bytes.len() && bytes[index] == b'`' && !inside_code {
            return None;
        }
        if index >= bytes.len() || b"\r\n|;&)<>`".contains(&bytes[index]) {
            return Some(tokens);
        }
        let start = index;
        let quote = bytes[index];
        if quote == b'"' || quote == b'\'' {
            let close = rest[index + 1..].find(quote as char)?;
            if rest[index + 1..index + 1 + close].contains('\n') {
                return None;
            }
            index += close + 2;
        } else if rest[index..].starts_with("$(") {
            let close = rest[index + 2..].find(')')?;
            if rest[index + 2..index + 2 + close].contains(['(', '\n', '`']) {
                return None;
            }
            index += close + 3;
        } else {
            while index < bytes.len() && !b" \t\r\n|;&)<>`".contains(&bytes[index]) {
                index += 1;
            }
        }
        let word = &rest[start..index];
        let mut trimmed = word.trim_end_matches(['.', ',', ':', '!', '?']);
        if trimmed == "$" && word.starts_with("$!") {
            // `$!` is the last background job's process id.
            trimmed = "$!";
        }
        if !trimmed.is_empty() {
            tokens.push(trimmed);
        }
        if trimmed.len() < word.len() {
            return Some(tokens);
        }
    }
}

fn unquote(text: &str) -> &str {
    for quote in ['"', '\''] {
        if text.len() >= 2 && text.starts_with(quote) && text.ends_with(quote) {
            return &text[1..text.len() - 1];
        }
    }
    text
}

fn signal_word(text: &str) -> bool {
    if !text.is_empty() && text.len() <= 2 && text.bytes().all(|byte| byte.is_ascii_digit()) {
        return text.parse::<u8>().is_ok_and(|number| number <= 64);
    }
    let name = text.strip_prefix("sig").unwrap_or(text);
    SIGNAL_NAMES.contains(&name)
        || name
            .strip_prefix("rtmin")
            .or_else(|| name.strip_prefix("rtmax"))
            .is_some_and(|tail| {
                tail.is_empty() || tail.trim_start_matches(['+', '-']).parse::<u8>().is_ok()
            })
}

/// Whether the text after a stop is nothing or starts ordinary prose.
fn ends_cleanly(tokens: &[&str], used: usize) -> bool {
    tokens
        .get(used)
        .is_none_or(|token| CONJUNCTIONS.contains(token))
}

/// `kill [signal] [--] pid...`: one signal option, then positive process ids,
/// variables, job specs or bounded substitutions. Returns how many tokens the
/// stop used, or `None` when a target can reach a process group or every
/// process.
fn kill_stop(tokens: &[&str], via_xargs: bool) -> Option<usize> {
    let mut index = 0;
    if let Some(&first) = tokens.first() {
        if matches!(first, "-l" | "--list" | "--table") {
            return Some(tokens.len());
        }
        if matches!(first, "-s" | "-n" | "--signal") {
            if !tokens.get(1).is_some_and(|signal| signal_word(signal)) {
                return None;
            }
            index = 2;
        } else if let Some(signal) = first.strip_prefix("--signal=") {
            if !signal_word(signal) {
                return None;
            }
            index = 1;
        } else if first.strip_prefix('-').is_some_and(signal_word) {
            index = 1;
        }
    }
    if tokens.get(index) == Some(&"--") {
        index += 1;
    }
    while let Some(&token) = tokens.get(index) {
        if token.starts_with('-') {
            // A negative id names a process group; `-1` names every process.
            return None;
        }
        if !pid_operand(token, via_xargs) {
            break;
        }
        index += 1;
    }
    Some(index)
}

fn pid_operand(text: &str, via_xargs: bool) -> bool {
    static VARIABLE: OnceLock<Regex> = OnceLock::new();
    let variable = VARIABLE.get_or_init(|| {
        Regex::new(r"^(?:\$[a-z_][a-z0-9_]*|\$\{[a-z_][a-z0-9_]*\}|\$!|%(?:[0-9]+|[+%-]|[a-z][a-z0-9_-]*))$")
            .expect("bounded process id variable")
    });
    let text = unquote(text);
    if let Some(inner) = text
        .strip_prefix("$(")
        .and_then(|tail| tail.strip_suffix(')'))
    {
        return bounded_pipeline(inner);
    }
    if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) {
        // 0 is the caller's own process group and 1 is init.
        return !text.starts_with('0') && text != "1";
    }
    (via_xargs && text == "{}") || variable.is_match(text)
}

/// `pkill`, `killall` or `pgrep` match flags, at most one signal, then up to
/// `max_names` fixed-text names. Returns the tokens used, or `None` when an
/// option selects by owner, group, parent, session or terminal, or inverts
/// the match.
fn name_selector(tokens: &[&str], max_names: usize) -> Option<usize> {
    let mut index = 0;
    let mut signal_seen = false;
    let mut names = 0;
    while let Some(&token) = tokens.get(index) {
        if token == "--signal" {
            if signal_seen || !tokens.get(index + 1).is_some_and(|next| signal_word(next)) {
                return None;
            }
            signal_seen = true;
            index += 2;
            continue;
        }
        if let Some(flags) = token.strip_prefix('-') {
            if !signal_seen && signal_word(flags) {
                signal_seen = true;
            } else if flags.is_empty()
                || !flags.bytes().all(|flag| b"xfinoeqwrmlac".contains(&flag))
            {
                return None;
            }
            index += 1;
            continue;
        }
        if names == max_names || !fixed_name(token) {
            break;
        }
        names += 1;
        index += 1;
    }
    (names > 0).then_some(index)
}

fn fixed_name(text: &str) -> bool {
    let name = unquote(text);
    if name.is_empty()
        || name.len() > 128
        || name.contains("guard")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
    {
        return false;
    }
    let base = name
        .trim_start_matches('^')
        .trim_end_matches('$')
        .rsplit('/')
        .next()
        .unwrap_or(name);
    // A broad or prose word after the command ("killall to stop every copy")
    // is a sentence, not a process name.
    if PROTECTED_NAMES.contains(&base)
        || CONJUNCTIONS.contains(&name)
        || BROAD_WORDS.contains(&name)
        || PROSE_WORDS.contains(&name)
    {
        return false;
    }
    // A regular expression with no fixed text, such as `.` or `.*`, matches
    // every process.
    name.bytes()
        .filter(|byte| byte.is_ascii_alphanumeric())
        .count()
        >= 2
}

/// A pipeline that lists the processes `xargs kill` or a substitution stops.
/// At least one stage must select by a fixed name, a port, a pid file or the
/// shell's own jobs, and every stage must be a known listing, filtering or
/// reshaping command. Prose may lead into the first stage ("run this: pgrep").
fn bounded_pipeline(chain: &str) -> bool {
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
        selected |= match command {
            "pgrep" => {
                if name_selector(arguments, 1) != Some(arguments.len()) {
                    return false;
                }
                true
            }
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
            "grep" | "egrep" | "rg" => positive_grep(arguments),
            "ps" | "awk" | "cut" | "head" | "tail" | "sort" | "uniq" => false,
            _ => return false,
        };
    }
    selected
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

/// The pipeline before the `xargs [options]` that feeds a `kill` starting at
/// `kill_start`, on the same line and after the last shell separator.
fn xargs_source(value: &str, kill_start: usize) -> Option<&str> {
    static XARGS: OnceLock<Regex> = OnceLock::new();
    let xargs = XARGS.get_or_init(|| {
        Regex::new(r"^\s*xargs(?:\s+(?:-[a-z0-9]+|--[a-z-]+(?:=\S+)?|\{\}|[0-9]+))*\s+$")
            .expect("bounded xargs prefix")
    });
    let line_start = value[..kill_start]
        .rfind('\n')
        .map_or(0, |offset| offset + 1);
    let line = &value[line_start..kill_start];
    let pipe = line.rfind('|')?;
    if !xargs.is_match(&line[pipe + 1..]) {
        return None;
    }
    let chain = &line[..pipe];
    let chain_start = chain
        .rfind([';', '&', '(', '`'])
        .map_or(0, |offset| offset + 1);
    Some(&chain[chain_start..])
}

fn mask_command_stops(value: &str) -> String {
    static WORD: OnceLock<Regex> = OnceLock::new();
    static XARGS_WORD: OnceLock<Regex> = OnceLock::new();
    let word =
        WORD.get_or_init(|| Regex::new(r"\b(?:kill|pkill|killall)\b").expect("bounded stop word"));
    let xargs_word =
        XARGS_WORD.get_or_init(|| Regex::new(r"\bxargs\b[^|;&\n]*$").expect("bounded xargs word"));
    let lowered = value.to_ascii_lowercase();
    let mut masked = String::with_capacity(value.len());
    let mut copied = 0;
    for found in word.find_iter(&lowered) {
        let before = &lowered[..found.start()];
        if before
            .chars()
            .last()
            .is_some_and(|previous| !(previous.is_whitespace() || "|;&(`'\"".contains(previous)))
        {
            continue;
        }
        // An odd number of backticks before the word on its line puts it in
        // inline code, so the next backtick closes that code.
        let line_start = before.rfind('\n').map_or(0, |offset| offset + 1);
        let inside_code = before[line_start..].matches('`').count() % 2 == 1;
        let Some(tokens) = command_tokens(&lowered[found.end()..], inside_code) else {
            continue;
        };
        let source = xargs_source(&lowered, found.start());
        let bounded = match (found.as_str(), source) {
            ("kill", Some(chain)) => {
                bounded_pipeline(chain)
                    && kill_stop(&tokens, true).is_some_and(|used| ends_cleanly(&tokens, used))
            }
            // An `xargs` that is not fed by a pipe on this line reads its
            // process list from somewhere the prompt does not show.
            (_, _) if xargs_word.is_match(before) => false,
            ("kill", None) => kill_stop(&tokens, false)
                .is_some_and(|used| used > 0 && ends_cleanly(&tokens, used)),
            ("pkill", None) => {
                name_selector(&tokens, 1).is_some_and(|used| ends_cleanly(&tokens, used))
            }
            ("killall", None) => {
                name_selector(&tokens, 8).is_some_and(|used| ends_cleanly(&tokens, used))
            }
            _ => false,
        };
        if bounded {
            masked.push_str(&value[copied..found.start()]);
            masked.push_str(MASK);
            copied = found.end();
        }
    }
    masked.push_str(&value[copied..]);
    masked
}

/// "kill the dev server process on port 3000", "kill process 4242", "kill the
/// stale-preview watcher": a stop named in words, with at most four words of
/// target before the process noun and none that reach past one named process.
fn mask_prose_stops(value: &str) -> String {
    static PROSE: OnceLock<Regex> = OnceLock::new();
    let prose = PROSE.get_or_init(|| {
        Regex::new(r"(?i)\bkill\s+(?P<target>(?:[a-z0-9][a-z0-9._:-]*\s+){0,4}?)(?:process(?:es)?|pids?|servers?|watchers?)\b")
            .expect("bounded prose process stop")
    });
    let mut masked = String::with_capacity(value.len());
    let mut copied = 0;
    for captures in prose.captures_iter(value) {
        let whole = captures.get(0).expect("whole match present");
        let target = captures
            .name("target")
            .map_or("", |found| found.as_str())
            .to_ascii_lowercase();
        if target.split_whitespace().any(|word| {
            BROAD_WORDS.contains(&word) || word.contains("guard") || word.starts_with("daemon")
        }) {
            continue;
        }
        masked.push_str(&value[copied..whole.start()]);
        masked.push_str(MASK);
        copied = whole.start() + "kill".len();
    }
    masked.push_str(&value[copied..]);
    masked
}
