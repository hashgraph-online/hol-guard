//! Which tokens the path reader follows, and where its statements end.

use crate::pretool::python_filter::program::Token;

/// Code outside strings is ASCII, names no dunder, and uses none of the words
/// this reader does not follow. `match` binds attributes of its subject, and
/// `opener` is a function that chooses the file.
pub(super) fn plain_token(token: &Token) -> bool {
    match token {
        Token::Word(name) => {
            !name.contains("__") && !matches!(name.as_str(), "opener" | "match" | "case")
        }
        // `1.0.real` and `0for` are one lexeme here, so an attribute or a
        // keyword could hide in it.
        Token::Number(text) => plain_number(text),
        Token::Mark(character) => character.is_ascii(),
        Token::Text(_) | Token::Field | Token::End => true,
    }
}

fn plain_number(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    if let Some(digits) = text.strip_prefix("0x") {
        return digits.chars().all(|c| c.is_ascii_hexdigit() || c == '_');
    }
    text.chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '_' | '.' | 'e' | 'j' | 'o' | 'b'))
        && text
            .split('.')
            .skip(1)
            .all(|part| !part.starts_with(|c: char| !c.is_ascii_digit()))
}

/// The deepest brackets read. Following a path recurses into them.
const MAX_DEPTH: usize = 32;

/// Drops the line ends inside brackets, where Python reads on. `None` when
/// the brackets do not pair up.
pub(super) fn joined_lines(tokens: Vec<Token>) -> Option<Vec<Token>> {
    let mut open = Vec::new();
    let mut joined = Vec::new();
    for token in tokens {
        match token {
            Token::Mark(mark @ ('(' | '[' | '{')) if open.len() < MAX_DEPTH => open.push(mark),
            Token::Mark('(' | '[' | '{') => return None,
            Token::Mark(mark @ (')' | ']' | '}')) => {
                let pair = match mark {
                    ')' => '(',
                    ']' => '[',
                    _ => '{',
                };
                if open.pop() != Some(pair) {
                    return None;
                }
            }
            Token::End if !open.is_empty() => continue,
            _ => {}
        }
        joined.push(token);
    }
    open.is_empty().then_some(joined)
}
