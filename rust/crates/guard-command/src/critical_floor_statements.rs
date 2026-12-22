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
    let shown = mask_closed_heredoc_bodies(text, &extract_heredocs(text));
    let spans = if depth < MAX_DEPTH {
        extract_command_substitution_spans(&shown)
    } else {
        Vec::new()
    };
    let mut around: Vec<char> = shown.chars().collect();
    for span in &spans {
        for character in around.iter_mut().take(span.end).skip(span.start) {
            *character = CUT;
        }
    }
    let around: String = around.into_iter().collect();
    let found = statements(&around).into_iter().any(|statement| {
        shlex_split(&statement.replace(CUT, " ")).is_ok_and(|words| is_guard_control(&words))
    });
    found
        || spans
            .iter()
            .any(|span| any_statement(&span.body, depth + 1))
}

/// `text` cut where an unquoted character ends a command or a group, without
/// its comments.
fn statements(text: &str) -> Vec<&str> {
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
            (None, '#') if previous.is_whitespace() || ";&|()".contains(previous) => {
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

fn is_guard_control(words: &[String]) -> bool {
    let setting = |word: &str| {
        word.split_once('=').is_some_and(|(name, _)| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
    };
    let mut rest = words
        .iter()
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
