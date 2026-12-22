//! Guard control commands that a statement of an unread command runs.
//!
//! The parser gives no segments for text such as a loop over a variable, so
//! `for f in $D; do hol-guard uninstall; done` has nothing for the segment
//! check to look at. This reads the words each statement starts with.
use super::super::rules::guard_control_floor;
use crate::command_launcher_floors::shlex_split;
use crate::effect_decision::GuardAction;
use crate::shell_structure::{
    extract_command_substitution_spans, extract_heredocs, mask_closed_heredoc_bodies,
};

/// Words that come before the command of a statement.
const LEADS: &[&str] = &[
    "do", "then", "else", "elif", "if", "while", "until", "!", "{", "time", "command", "builtin",
    "exec", "nohup", "sudo", "env",
];

/// Stands where a substitution was cut out. It is not a space, so a `#` after
/// it still belongs to a word.
const CUT: char = '\u{1}';

/// Stands where a substitution that prints a plain word was cut out. The word
/// stays, so what follows it is not the program of the statement.
const PRINTED: char = '\u{2}';

/// How deep a substitution inside a substitution is read.
const MAX_DEPTH: usize = 3;

/// Whether a statement of `text` runs a Guard control command the critical
/// floors block. Quoted words, comments and heredoc bodies are text.
pub(super) fn runs_guard_control(text: &str) -> bool {
    text.to_ascii_lowercase().contains("-guard") && any_statement(text, 0)
}

/// A substitution has quotes of its own, so its body is read by itself. Past
/// the depth limit the body stays in the text around it.
fn any_statement(text: &str, depth: usize) -> bool {
    let raw = mask_closed_heredoc_bodies(text, &extract_heredocs(text));
    let plain = without_inert_text(&raw);
    let commented = plain.is_none();
    let shown = plain.unwrap_or(raw);
    let spans = if depth < MAX_DEPTH {
        extract_command_substitution_spans(&shown)
    } else {
        Vec::new()
    };
    let mut around: Vec<char> = shown.chars().collect();
    for span in &spans {
        let mark = if prints_a_word(&span.body) {
            PRINTED
        } else {
            CUT
        };
        for character in around.iter_mut().take(span.end).skip(span.start) {
            *character = mark;
        }
    }
    let around: String = around.into_iter().collect();
    let found = statements(&around, commented).into_iter().any(|statement| {
        shlex_split(&statement.replace(CUT, " ")).is_ok_and(|words| is_guard_control(&words))
    });
    found
        || spans
            .iter()
            .any(|span| any_statement(&span.body, depth + 1))
}

/// Whether a substitution's body prints a word that takes the place of the
/// program, as `$(printf echo)` does. One that may print nothing, or prints a
/// word that runs the next one, leaves the program to the words after it.
fn prints_a_word(body: &str) -> bool {
    let mut words = body.split_whitespace();
    let printer = matches!(words.next(), Some("echo" | "printf"));
    let words: Vec<&str> = words.collect();
    let plain = |word: &&str| {
        word.starts_with(|c: char| c.is_ascii_alphabetic())
            && word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    };
    printer && words.iter().all(plain) && words.first().is_some_and(|word| !LEADS.contains(word))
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
            // `2>&1` and `>|` are redirects.
            (None, '&' | '|') if matches!(previous, '<' | '>') => {}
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

/// Where the target of a redirect starts in `word`, when it is one: `>a`,
/// `2>`, `{log}>>a`, `<&3`.
fn redirect_target(word: &str) -> Option<usize> {
    let at = word.find(['<', '>'])?;
    let descriptor = &word[..at];
    let named = descriptor
        .strip_prefix('{')
        .and_then(|name| name.strip_suffix('}'))
        .is_some_and(|name| !name.is_empty());
    if !named && !descriptor.bytes().all(|byte| byte.is_ascii_digit()) {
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
    let setting = |word: &str| {
        word.split_once('=').is_some_and(|(name, _)| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
    };
    let words = without_redirects(words);
    let mut rest = words
        .into_iter()
        .skip_while(|word| LEADS.contains(&word.as_str()) || setting(word));
    let Some(program) = rest.next() else {
        return false;
    };
    let program = program.rsplit('/').next().unwrap_or("").to_lowercase();
    let arguments: Vec<String> = rest.map(|word| word.to_lowercase()).collect();
    matches!(program.as_str(), "hol-guard" | "plugin-guard")
        && matches!(
            guard_control_floor(&arguments),
            Some((GuardAction::Block, _))
        )
}

#[cfg(test)]
#[path = "critical_floor_statements_tests.rs"]
mod tests;
