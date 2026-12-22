//! Guard control commands that a statement of an unread command runs.
//!
//! The parser gives no segments for `for f in $D; do hol-guard uninstall; done`,
//! so this reads the words each statement starts with.
use super::super::rules::guard_control_floor;
use crate::command_launcher_floors::shlex_split;
use crate::effect_decision::GuardAction;
use crate::shell_structure::{
    extract_command_substitution_spans, extract_heredocs, mask_closed_heredoc_bodies,
};

/// Words before the command of a statement. So is `f` in `function f {`.
const LEADS: &[&str] = &[
    "do", "then", "else", "elif", "if", "while", "until", "!", "{", "coproc", "function",
];

/// Programs that run the command after their own options, with the options
/// whose value is the next word: the letters, then the long names.
const WRAPPERS: &[(&str, &str, &[&str])] = &[
    ("builtin", "", &[]),
    ("caffeinate", "tw", &[]),
    ("command", "", &[]),
    ("doas", "Cu", &[]),
    ("env", "uCP", &["--unset", "--chdir"]),
    ("exec", "a", &[]),
    ("ionice", "cn", &["--class", "--classdata"]),
    ("nice", "n", &["--adjustment"]),
    ("nohup", "", &[]),
    ("setsid", "", &[]),
    ("stdbuf", "ioe", &["--input", "--output", "--error"]),
    (
        "sudo",
        "CDghpRrTtUu",
        &[
            "--chdir",
            "--chroot",
            "--group",
            "--host",
            "--other-user",
            "--prompt",
            "--user",
        ],
    ),
    ("time", "fo", &["--format", "--output"]),
    ("timeout", "ks", &["--kill-after", "--signal"]),
];

/// Stands where a substitution was cut out. It is not a space, so a `#` after
/// it still belongs to a word.
const CUT: char = '\u{1}';

/// Stands for a quoted or escaped `<` or `>`, which redirects nothing.
const QUOTED_ANGLE: char = '\u{2}';

/// How deep a substitution inside a substitution is read.
const MAX_DEPTH: usize = 32;

/// Whether a statement of `text` runs a Guard control command the critical
/// floors block. Quoted words, comments and heredoc bodies are text.
pub(super) fn runs_guard_control(text: &str) -> bool {
    text.to_ascii_lowercase().contains("guard") && any_statement(text, 0)
}

/// A substitution has quotes of its own, so its body is read by itself. One
/// past the depth limit is not read, and counts when it holds the word, since
/// a substitution may print the rest of the name.
fn any_statement(text: &str, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return text.to_ascii_lowercase().contains("guard");
    }
    let raw = mask_closed_heredoc_bodies(text, &extract_heredocs(text));
    let plain = without_inert_text(&raw);
    let commented = plain.is_none();
    let shown = plain.unwrap_or(raw);
    let spans = extract_command_substitution_spans(&shown);
    let mut around = String::with_capacity(shown.len());
    let mut characters = shown.chars();
    let mut at = 0;
    for span in &spans {
        around.extend(characters.by_ref().take(span.start.saturating_sub(at)));
        match printed_words(&span.body) {
            Some(words) => around.push_str(&words),
            None => around.push(CUT),
        }
        for _ in span.start.max(at)..span.end {
            characters.next();
        }
        at = span.end.max(at);
    }
    around.extend(characters);
    let found = statements(&around, commented).into_iter().any(|statement| {
        shlex_split(&with_separate_redirects(&statement.replace(CUT, " ")))
            .is_ok_and(|words| is_guard_control(&words))
    });
    found
        || spans
            .iter()
            .any(|span| any_statement(&span.body, depth + 1))
}

/// The plain words a substitution's body prints, as `$(printf echo)` does.
/// They take its place in the statement. `None` for one that may print
/// nothing or anything else, which leaves the program to the words after it.
fn printed_words(body: &str) -> Option<String> {
    if body.contains([
        ';', '|', '&', '<', '>', '$', '`', '(', ')', '#', '*', '?', '[', '~', '{', '\n',
    ]) || body.replace("\\n", "").contains('\\')
    {
        return None;
    }
    let words = shlex_split(body).ok()?;
    let (printer, words) = words.split_first()?;
    let printed = match printer.as_str() {
        "echo" => {
            let options = words
                .iter()
                .take_while(|word| matches!(word.as_str(), "-n" | "-e" | "-E"))
                .count();
            words[options..].join(" ")
        }
        "printf" => {
            let words = match words.split_first() {
                Some((first, rest)) if first == "--" => rest,
                _ => words,
            };
            let (format, values) = words.split_first()?;
            match format.as_str() {
                "%s" | "%b" => values.concat(),
                "%s\\n" | "%b\\n" | "%s " => values.join(" "),
                _ => format.trim_end_matches("\\n").to_owned(),
            }
        }
        _ => return None,
    };
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ' ');
    (printed.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '/')
        && printed.chars().all(plain))
    .then_some(printed)
}

/// What a character of the text stands in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Open {
    Double,
    /// Parentheses, and whether they are part of a word, as `$(` is.
    Group(bool),
    /// The braces of `${name:-text}`.
    Operand,
    Tick,
}

/// `text` with its comments and the literal text of `${name:-text}` blanked,
/// each character in its place. Neither starts a statement, while a
/// substitution inside an operand still runs. `None` when the text does not
/// close what it opens, so that nothing is blanked by a wrong reading.
fn without_inert_text(text: &str) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = chars.clone();
    let mut open: Vec<Open> = Vec::new();
    // Whether a `#` here starts a comment, and whether a `'` here opens `$'`.
    let (mut boundary, mut dollar) = (true, false);
    let mut at = 0;
    while at < chars.len() {
        let (character, next) = (chars[at], chars.get(at + 1).copied());
        let top = open.last().copied();
        let operand = open.iter().rfind(|part| **part != Open::Double) == Some(&Open::Operand);
        let double = open.iter().rfind(|part| **part != Open::Operand) == Some(&Open::Double);
        let (was_boundary, was_dollar) = (boundary, dollar);
        (boundary, dollar) = (false, false);
        let from = at;
        at += 1;
        let mut kept = !operand;
        match character {
            '\\' => at += 1,
            '\'' if !double => {
                while *chars.get(at)? != '\'' {
                    if was_dollar && chars[at] == '\\' {
                        // The quote of `\'` does not end the word.
                        out[at] = '_';
                        at += 1;
                        *out.get_mut(at)? = '_';
                    }
                    at += 1;
                }
                at += 1;
            }
            '"' if top == Some(Open::Double) => {
                open.pop();
            }
            '"' => open.push(Open::Double),
            '$' if next == Some('(') => {
                open.push(Open::Group(true));
                (at, kept, boundary) = (at + 1, true, true);
            }
            '$' if next == Some('{') => {
                // `${ rig; }` and `${|rig; }` run their text.
                if chars
                    .get(at + 1)
                    .is_none_or(|c| c.is_whitespace() || *c == '|')
                {
                    return None;
                }
                open.push(Open::Operand);
                at += 1;
            }
            '$' if next == Some('$') => at += 1,
            '$' => dollar = true,
            '`' => {
                if top == Some(Open::Tick) {
                    open.pop();
                } else {
                    open.push(Open::Tick);
                    boundary = true;
                }
                kept = true;
            }
            '}' if top == Some(Open::Operand) => {
                open.pop();
                kept = open.iter().rfind(|part| **part != Open::Double) != Some(&Open::Operand);
            }
            _ if operand || top == Some(Open::Double) => {}
            '(' => {
                let glued = from > 0
                    && !chars[from - 1].is_whitespace()
                    && !";&|(".contains(chars[from - 1]);
                open.push(Open::Group(glued));
                boundary = !glued;
            }
            ')' => {
                if let Some(Open::Group(word)) = top {
                    open.pop();
                    boundary = !word;
                    kept = true;
                }
            }
            '#' if was_boundary => {
                at = (from..chars.len())
                    .find(|&index| {
                        chars[index] == '\n' || (chars[index] == '`' && open.contains(&Open::Tick))
                    })
                    .unwrap_or(chars.len());
                out[from..at].fill(' ');
                boundary = true;
            }
            _ => boundary = character.is_whitespace() || ";&|".contains(character),
        }
        if !kept {
            let end = at.min(chars.len());
            out[from..end].fill('_');
        }
    }
    open.is_empty().then(|| out.into_iter().collect())
}

/// `text` cut where an unquoted character ends a command or a group, without
/// the comments of text that is still `commented`.
fn statements(text: &str, commented: bool) -> Vec<&str> {
    let mut found = Vec::new();
    let (mut start, mut quote, mut previous) = (0, None, ' ');
    let mut characters = text.char_indices();
    while let Some((at, character)) = characters.next() {
        match (quote, character) {
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('\''), _) => {}
            (_, '\\') => {
                characters.next();
            }
            (None, '#')
                if commented && (previous.is_whitespace() || ";&|()".contains(previous)) =>
            {
                found.push(&text[start..at]);
                start = text.len();
                for (end, skipped) in characters.by_ref() {
                    if skipped == '\n' {
                        start = end + 1;
                        break;
                    }
                }
                previous = '\n';
                continue;
            }
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(character),
            // `2>&1`, `>|` and `&>` are redirects.
            (None, '&' | '|') if matches!(previous, '<' | '>') => {}
            (None, '&') if text[at + 1..].starts_with('>') => {}
            (None, ';' | '&' | '|' | '\n' | '(' | ')' | '`') => {
                found.push(&text[start..at]);
                start = at + 1;
            }
            (None, _) => {}
        }
        previous = character;
    }
    found.push(&text[start..]);
    found
}

/// `statement` with a space before each redirect that stands against a word,
/// as in `rig>out.log`, and its quoted `<` and `>` replaced, which redirect
/// nothing.
fn with_separate_redirects(statement: &str) -> String {
    let mut out = String::with_capacity(statement.len());
    let mut quote = None;
    // Where the word being read starts in `out`.
    let mut word = 0;
    let mut characters = statement.chars().peekable();
    while let Some(character) = characters.next() {
        let angle = matches!(character, '<' | '>');
        match quote {
            Some(open) => {
                if character == open {
                    quote = None;
                }
                out.push(if angle { QUOTED_ANGLE } else { character });
                if open == '"' && character == '\\' {
                    out.extend(characters.next());
                }
                continue;
            }
            None if character == '\\' => {
                if characters.next_if(|c| matches!(c, '<' | '>')).is_some() {
                    out.push(QUOTED_ANGLE);
                } else {
                    out.push(character);
                    out.extend(characters.next());
                }
                continue;
            }
            None => {}
        }
        if matches!(character, '\'' | '"') {
            quote = Some(character);
        }
        let opens = angle || (character == '&' && characters.peek() == Some(&'>'));
        if opens && !out[word..].is_empty() && !opens_redirect(&out[word..]) {
            out.push(' ');
            word = out.len();
        }
        out.push(character);
        if character.is_whitespace() {
            word = out.len();
        }
    }
    out
}

/// Whether a redirect may go on after `start`: a descriptor, `{name}`, `&` or
/// the first character of `>>`.
fn opens_redirect(start: &str) -> bool {
    let named = start
        .strip_prefix('{')
        .and_then(|name| name.strip_suffix('}'))
        .is_some_and(|name| !name.is_empty());
    let digits = start.trim_end_matches(['<', '>']);
    named || start == "&" || start == "&>" || digits.bytes().all(|byte| byte.is_ascii_digit())
}

/// Where the target of a redirect starts in `word`, when it is one: `>a`,
/// `2>`, `{log}>>a`, `<&3`.
fn redirect_target(word: &str) -> Option<usize> {
    let at = word.find(['<', '>'])?;
    if !opens_redirect(&word[..at]) {
        return None;
    }
    let rest = &word[at..];
    Some(word.len() - rest.trim_start_matches(['<', '>', '&', '|']).len())
}

/// The words of a statement without its redirects, which may stand anywhere
/// in it and before the program too.
fn without_redirects(words: &[String]) -> Vec<&String> {
    let mut kept = Vec::with_capacity(words.len());
    let mut words = words.iter();
    while let Some(word) = words.next() {
        match redirect_target(word) {
            // The target is the next word.
            Some(at) if at == word.len() => {
                words.next();
            }
            Some(_) => {}
            None => kept.push(word),
        }
    }
    kept
}

fn is_guard_control(words: &[String]) -> bool {
    let words = with_split_strings(&without_redirects(words));
    let words: Vec<&String> = words.iter().collect();
    let Some((program, arguments)) = program_of(&words) else {
        return false;
    };
    let arguments: Vec<String> = arguments.iter().map(|word| word.to_lowercase()).collect();
    matches!(program.as_str(), "hol-guard" | "plugin-guard")
        && matches!(
            guard_control_floor(&arguments),
            Some((GuardAction::Block, _))
        )
}

/// Whether the value of an `env` option such as `-u` is the next word.
fn env_value(word: &str) -> Option<bool> {
    let letters = word.strip_prefix('-')?;
    if letters.starts_with('-') {
        return matches!(letters, "-unset" | "-chdir").then_some(true);
    }
    let at = letters.find(['u', 'C', 'P', 'S'])?;
    (!letters[at..].starts_with('S')).then(|| at + 1 == letters.len())
}

/// The words with each command line `env -S` splits put in place of the option.
fn with_split_strings(words: &[&String]) -> Vec<String> {
    let mut left: Vec<String> = words.iter().rev().map(|word| (*word).clone()).collect();
    let mut kept: Vec<String> = Vec::with_capacity(left.len());
    let mut after_env = false;
    while let Some(word) = left.pop() {
        let value = if !after_env {
            None
        } else if let Some(next) = env_value(&word) {
            kept.push(word);
            kept.extend(next.then(|| left.pop()).flatten());
            continue;
        } else if let Some(value) = word.strip_prefix("--split-string") {
            Some(value.strip_prefix('=').unwrap_or(value))
        } else {
            word.strip_prefix('-')
                .filter(|letters| !letters.starts_with('-'))
                .and_then(|letters| letters.split_once('S'))
                .map(|(_, value)| value)
        };
        let Some(value) = value.map(str::to_owned) else {
            // The options of `env` end at its first operand.
            after_env &= word.starts_with('-') && word != "--";
            after_env |= word.rsplit('/').next() == Some("env");
            kept.push(word);
            continue;
        };
        let value = Some(value).filter(|value| !value.is_empty());
        let value = value.or_else(|| left.pop()).unwrap_or_default();
        // `env` reads `\_` as a space.
        let split = shlex_split(&value.replace("\\_", " ")).unwrap_or_default();
        left.extend(split.into_iter().rev());
    }
    kept
}

/// The program a statement runs and its arguments, past the shell's keywords,
/// the statement's settings and the programs that only run another one.
fn program_of<'a>(words: &'a [&'a String]) -> Option<(String, &'a [&'a String])> {
    let setting = |word: &str| {
        word.split_once('=').is_some_and(|(name, _)| {
            // `A+=1` and `A[1]=x` are settings as `A=1` is.
            let name = name.strip_suffix('+').unwrap_or(name);
            let name = match name.split_once('[') {
                Some((name, index)) if index.ends_with(']') => name,
                _ => name,
            };
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
    };
    let (mut rest, mut declares) = (words, false);
    loop {
        let (word, after) = rest.split_first()?;
        rest = after;
        let opens = declares && rest.first().is_some_and(|next| *next == "{");
        declares = matches!(word.as_str(), "function" | "coproc");
        if opens || LEADS.contains(&word.as_str()) || setting(word) {
            continue;
        }
        let program = word.rsplit('/').next().unwrap_or("").to_lowercase();
        let Some((_, letters, names)) = WRAPPERS.iter().find(|(name, ..)| *name == program) else {
            return Some((program, rest));
        };
        while let Some((option, after)) = rest.split_first().filter(|(o, _)| o.starts_with('-')) {
            rest = after;
            // `command -v` and `command -V` only look the name up.
            if program == "command" && !option.starts_with("--") && option.contains(['v', 'V']) {
                return None;
            }
            let takes_next = names.contains(&option.as_str())
                || (!option.starts_with("--")
                    && option.find(|c| letters.contains(c)) == Some(option.len() - 1));
            if takes_next {
                rest = rest.get(1..)?;
            }
            if option.as_str() == "--" {
                break;
            }
        }
        if program == "timeout" {
            // Its first operand is the time.
            rest = rest.get(1..)?;
        }
    }
}

#[cfg(test)]
#[path = "critical_floor_statements_tests.rs"]
mod tests;
