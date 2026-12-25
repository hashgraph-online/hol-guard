//! The Git execution-context floor for a chain that names a folder it kept,
//! which may be judged again once its plain literal settings are written in.

use super::{assignment, inert, tokenize, Token};

/// A `git worktree add`, or a `cd "$folder"`, whose shell assignments are
/// plain literal values.
///
/// `$worktree` in that chain is the directory the assignment wrote, and the
/// floor cannot read which repository `cd "$folder"` enters until then. An
/// unquoted `$HOME`, a command substitution, or a name Git reads from its
/// environment is not, and the execution-context floor stays in place.
pub(super) fn literal_worktree_floor(command: &str) -> bool {
    let chars: Vec<char> = command.chars().collect();
    let Some(tokens) = tokenize(&chars) else {
        return false;
    };
    let words: Vec<String> = tokens
        .iter()
        .filter_map(|token| match token {
            Token::Word(start, end) => Some(chars[*start..*end].iter().collect()),
            Token::Pipe | Token::And | Token::Sequence => None,
        })
        .collect();
    let adds = words.windows(3).any(|window| {
        let bare = |word: &str| word.replace(['\'', '"'], "");
        bare(&window[0]) == "git" && bare(&window[1]) == "worktree" && bare(&window[2]) == "add"
    });
    let enters = words
        .windows(2)
        .any(|pair| pair[0] == "cd" && pair[1].trim_start_matches('"').starts_with('$'));
    if !adds && !enters {
        return false;
    }
    let mut saw_assignment = false;
    for token in &tokens {
        let Token::Word(start, end) = token else {
            continue;
        };
        let Some((name, value)) = assignment(&chars[*start..*end]) else {
            continue;
        };
        if value.is_none() || !inert::assigned::plain_name(&name) {
            return false;
        }
        saw_assignment = true;
    }
    saw_assignment
}
