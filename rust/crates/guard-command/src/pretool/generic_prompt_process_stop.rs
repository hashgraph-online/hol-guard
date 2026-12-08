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
//!   match (`pkill -u dev node`, `pkill -v node`), or gives a pattern that is
//!   not fixed text (`pkill -f .`, `killall -m '.*'`, `pkill -f 'ab|.*'`);
//! - names Guard itself or a process the whole session rests on (`pkill
//!   hol-guard`, `killall loginwindow`, `pkill sshd`, `killall zsh`);
//! - feeds `xargs kill` from a list no selector narrows (`ps -eo pid= | xargs
//!   kill -9`), or from a substitution that does not (`kill $(ps -eo pid=)`);
//! - feeds `xargs kill` from a pipeline whose later stage lists processes of
//!   its own or can print text that was never in its input (`pgrep node | ps
//!   -eo pid=`, `awk '{print -1}'`, `cut -c1`, `grep -c`), or from a file
//!   (`xargs -a`, `< pids.txt`);
//! - runs into prose the scan cannot bound (`kill -9 everything`), or names
//!   a target in words with no name, process id or port ("kill processes"),
//!   that reach past one named process ("kill all processes", "kill
//!   processes belonging to every user", "kill process 1") or that name a
//!   daemon or a session process ("kill the daemon process", "kill the sshd
//!   process"), which may be a system service rather than the session's own
//!   work.

use super::process_pipeline::{
    bounded_pipeline, stdin_xargs_options, xargs_lead, xargs_source, XargsLead,
};
use regex::Regex;
use std::sync::OnceLock;

const MASK: &str = "process-stop";

/// Words after a target that end the command and start ordinary prose.
pub(super) const CONJUNCTIONS: [&str; 13] = [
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
const BROAD_WORDS: [&str; 16] = [
    "all",
    "rest",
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
pub(super) fn command_tokens(rest: &str, inside_code: bool) -> Option<Vec<&str>> {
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

pub(super) fn unquote(text: &str) -> &str {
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
        .is_none_or(|token| CONJUNCTIONS.contains(&token.to_ascii_lowercase().as_str()))
}

/// `kill [signal] [--] pid...`: one signal option, then positive process ids,
/// variables, job specs or bounded substitutions. Returns how many tokens the
/// stop used, or `None` when a target can reach a process group or every
/// process.
fn kill_stop(tokens: &[&str], via_xargs: bool) -> Option<usize> {
    let mut index = 0;
    let signal = |text: &str| signal_word(&text.to_ascii_lowercase());
    if let Some(&first) = tokens.first() {
        if matches!(first, "-l" | "-L" | "--list" | "--table") {
            return Some(tokens.len());
        }
        if matches!(first, "-s" | "-n" | "--signal") {
            if !tokens.get(1).is_some_and(|next| signal(next)) {
                return None;
            }
            index = 2;
        } else if let Some(name) = first.strip_prefix("--signal=") {
            if !signal(name) {
                return None;
            }
            index = 1;
        } else if first.strip_prefix('-').is_some_and(signal) {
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
        Regex::new(r"(?i)^(?:\$[a-z_][a-z0-9_]*|\$\{[a-z_][a-z0-9_]*\}|\$!|%(?:[0-9]+|[+%-]|[a-z][a-z0-9_-]*))$")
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
pub(super) fn name_selector(tokens: &[&str], max_names: usize) -> Option<usize> {
    let mut index = 0;
    let mut signal_seen = false;
    let mut names = 0;
    while let Some(&token) = tokens.get(index) {
        if token == "--signal" {
            if signal_seen
                || !tokens
                    .get(index + 1)
                    .is_some_and(|next| signal_word(&next.to_ascii_lowercase()))
            {
                return None;
            }
            signal_seen = true;
            index += 2;
            continue;
        }
        if let Some(flags) = token.strip_prefix('-') {
            // Flags keep their case: `-f` matches the full command line, `-F`
            // reads a pid file and `-U` selects by user.
            if !signal_seen && signal_word(&flags.to_ascii_lowercase()) {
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

pub(super) fn fixed_name(text: &str) -> bool {
    let name = unquote(text).to_ascii_lowercase();
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
        // A broad or prose word after the command ("killall to stop every
        // copy") is a sentence, not a process name.
        || CONJUNCTIONS.contains(&name.as_str())
        || BROAD_WORDS.contains(&name.as_str())
        || PROSE_WORDS.contains(&name.as_str())
    {
        return false;
    }
    // A pattern must be fixed text. `.*` and `.+` only join fixed parts, but
    // alternation, optional groups, classes and other quantifiers can match
    // every process (`.`, `.*`, `ab|.*`, `(node)?`).
    static ONE_CHARACTER_CLASS: OnceLock<Regex> = OnceLock::new();
    let one_character_class = ONE_CHARACTER_CLASS
        .get_or_init(|| Regex::new(r"\[([a-z0-9])\]").expect("bounded one-character class"));
    // `[s]tale-preview` is the usual way to keep grep from matching itself.
    // The literal it spells is what the protected-name check reads, so
    // `[s]shd` is held like `sshd`.
    let literal = one_character_class
        .replace_all(&name, "$1")
        .replace(".*", "")
        .replace(".+", "");
    let base = literal
        .trim_start_matches('^')
        .trim_end_matches('$')
        .rsplit('/')
        .next()
        .unwrap_or(&literal);
    !PROTECTED_NAMES.contains(&base)
        && !literal.contains("guard")
        && !literal.contains(['|', '(', ')', '?', '*', '+', '{', '}', '[', ']', '\\'])
        && literal
            .bytes()
            .filter(|byte| byte.is_ascii_alphanumeric())
            .count()
            >= 2
}

fn mask_command_stops(value: &str) -> String {
    static WORD: OnceLock<Regex> = OnceLock::new();
    let word = WORD
        .get_or_init(|| Regex::new(r"(?i)\b(?:kill|pkill|killall)\b").expect("bounded stop word"));
    let mut masked = String::with_capacity(value.len());
    let mut copied = 0;
    for found in word.find_iter(value) {
        let before = &value[..found.start()];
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
        let rest = &value[found.end()..];
        let Some(tokens) = command_tokens(rest, inside_code) else {
            continue;
        };
        let stop = found.as_str().to_ascii_lowercase();
        let bounded = match (stop.as_str(), xargs_lead(before, rest)) {
            // `xargs` hands `kill` the list piped into it on this line. With
            // no pipe, or with a file or redirect, the list comes from
            // somewhere the prompt does not show.
            ("kill", XargsLead::Options(options)) => {
                stdin_xargs_options(options)
                    && xargs_source(before).is_some_and(bounded_pipeline)
                    && kill_stop(&tokens, true).is_some_and(|used| ends_cleanly(&tokens, used))
            }
            (_, XargsLead::Options(_) | XargsLead::FromFile) => false,
            ("kill", XargsLead::Absent) => kill_stop(&tokens, false)
                .is_some_and(|used| used > 0 && ends_cleanly(&tokens, used)),
            ("pkill", XargsLead::Absent) => {
                name_selector(&tokens, 1).is_some_and(|used| ends_cleanly(&tokens, used))
            }
            ("killall", XargsLead::Absent) => {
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
/// stale-preview watcher": a stop named in words. The target needs a name of
/// up to four words before the process noun, or a process id or port right
/// after it, and no word of the target, or of a target joined to it ("and
/// all other processes"), may reach past one named process or name a process
/// the session rests on.
fn mask_prose_stops(value: &str) -> String {
    static PROSE: OnceLock<Regex> = OnceLock::new();
    let prose = PROSE.get_or_init(|| {
        Regex::new(r"(?i)\bkill\s+(?P<target>(?:[a-z0-9][a-z0-9._:-]*\s+){0,4}?)(?:process(?:es)?|pids?|servers?|watchers?)\b")
            .expect("bounded prose process stop")
    });
    let mut masked = String::with_capacity(value.len());
    let mut copied = 0;
    // The clause after the noun is read, not matched, so a second stop in it
    // ("... process and kill the hung webpack process") is matched on its own.
    for captures in prose.captures_iter(value) {
        let whole = captures.get(0).expect("whole match present");
        let target = captures
            .name("target")
            .map_or("", |found| found.as_str())
            .to_ascii_lowercase();
        let tail = &value[whole.end()..];
        let clause = tail[..tail
            .find(['.', ',', ';', '!', '?', '\n'])
            .unwrap_or(tail.len())]
            .to_ascii_lowercase();
        let after = joined_targets(&clause);
        let named = target
            .split_whitespace()
            .any(|word| !PROSE_WORDS.contains(&word));
        let words = target
            .split_whitespace()
            .chain(after.iter().copied())
            .collect::<Vec<_>>();
        if !(named || after_names_one_process(&after)) || reaches_past_one_process(&words) {
            continue;
        }
        masked.push_str(&value[copied..whole.start()]);
        masked.push_str(MASK);
        copied = whole.start() + "kill".len();
    }
    masked.push_str(&value[copied..]);
    masked
}

/// The words of a clause that still name what is stopped. A conjunction
/// ends them unless a determiner, a process noun or a broad or protected
/// word follows it ("and all other processes", "and the sshd process"),
/// which joins a second target rather than starting a new instruction ("and
/// restart it").
fn joined_targets(clause: &str) -> Vec<&str> {
    let words = clause.split_whitespace().collect::<Vec<_>>();
    let mut kept = Vec::new();
    let mut index = 0;
    while let Some(&word) = words.get(index) {
        if CONJUNCTIONS.contains(&word) {
            let next = words[index..]
                .iter()
                .position(|word| !CONJUNCTIONS.contains(word))
                .map_or(words.len(), |offset| index + offset);
            let joined = words.get(next).is_some_and(|&next| {
                matches!(next, "the" | "a" | "an" | "its" | "their")
                    || next.starts_with("process")
                    || reaches_past_one_process(&[next])
            });
            if !joined {
                break;
            }
            index = next;
            continue;
        }
        kept.push(word);
        index += 1;
    }
    kept
}

/// "process 4242", "server on port 3000", "process listening on :5173".
fn after_names_one_process(after: &[&str]) -> bool {
    after
        .first()
        .is_some_and(|first| pid_operand(first, false) && !first.starts_with(['$', '%']))
        || after.iter().any(|word| word.starts_with(':') && port(word))
        || after
            .windows(2)
            .any(|pair| pair[0] == "port" && port(pair[1]))
}

fn port(word: &str) -> bool {
    let digits = word.trim_start_matches(':');
    !digits.is_empty() && digits.len() <= 5 && digits.bytes().all(|byte| byte.is_ascii_digit())
}

/// A broad, protected, Guard or daemon word, or a number that is not a
/// single process id. A port number ("port 1", ":1") is not a process id.
fn reaches_past_one_process(words: &[&str]) -> bool {
    words.iter().enumerate().any(|(index, word)| {
        let bare = word.trim_matches(|character: char| !character.is_ascii_alphanumeric());
        let is_port = word.starts_with(':') || index > 0 && words[index - 1] == "port";
        BROAD_WORDS.contains(&bare)
            || PROTECTED_NAMES.contains(&bare)
            || bare.contains("guard")
            || bare.starts_with("daemon")
            || (bare.bytes().all(|byte| byte.is_ascii_digit())
                && !bare.is_empty()
                && !is_port
                && !pid_operand(bare, false))
    })
}
