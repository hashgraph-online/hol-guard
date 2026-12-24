//! Words and list operators of the plain `&&` / `;` lists that chain
//! literal substitution understands, and the word scans that decide whether
//! a command could set a variable behind its back.

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Token {
    Word(usize, usize),
    Pipe,
    And,
    Sequence,
}

/// Shell words and list operators. `None` for any construct that can run
/// code, group commands, branch or expand in ways this pass does not model.
pub(super) fn tokenize(chars: &[char]) -> Option<Vec<Token>> {
    tokenize_with(chars, false)
}

/// [`tokenize`] that also reads `||` as a list separator, written as
/// [`Token::Sequence`]. Only a pass that asks what runs before a step, never
/// whether it runs or what it binds, may use it: a step after `||` is skipped
/// when the one before it succeeds, but whenever it runs it runs after every
/// step written before it, exactly as after `;`.
pub(super) fn tokenize_ordered(chars: &[char]) -> Option<Vec<Token>> {
    tokenize_with(chars, true)
}

fn tokenize_with(chars: &[char], or_list: bool) -> Option<Vec<Token>> {
    let mut tokens = Vec::new();
    let mut start: Option<usize> = None;
    let mut index = 0usize;
    while index < chars.len() {
        let c = chars[index];
        let previous = index.checked_sub(1).map(|i| chars[i]);
        let next = chars.get(index + 1).copied();
        let operator = match c {
            ' ' | '\t' => Some(None),
            // A line break ends a list item like `;`, except where the shell
            // reads on: after an operator, a blank line, or a leading `do`,
            // `then` or `else`.
            '\n' if continues(chars, start.map(|from| &chars[from..index]), &tokens) => Some(None),
            '\n' => Some(Some((Token::Sequence, 1))),
            '|' if previous == Some('>') => None,
            '|' if or_list && next == Some('|') && chars.get(index + 2) != Some(&'|') => {
                Some(Some((Token::Sequence, 2)))
            }
            '|' if matches!(next, Some('|' | '&')) => return None,
            '|' => Some(Some((Token::Pipe, 1))),
            '&' if next == Some('&') => Some(Some((Token::And, 2))),
            '&' if next == Some('>') || matches!(previous, Some('>' | '<')) => None,
            '&' => return None,
            ';' if matches!(next, Some(';' | '&')) => return None,
            ';' => Some(Some((Token::Sequence, 1))),
            '<' if next == Some('<') => return None,
            '`' | '(' | ')' | '{' | '}' => return None,
            '#' if start.is_none() => return None,
            _ => None,
        };
        if let Some(operator) = operator {
            if let Some(word) = start.take() {
                tokens.push(Token::Word(word, index));
            }
            let width = operator.map_or(1, |(token, width)| {
                tokens.push(token);
                width
            });
            index += width;
            continue;
        }
        start.get_or_insert(index);
        index = match c {
            // A line continuation joins words this pass would read apart.
            '\\' if next == Some('\n') => return None,
            '\\' => index + 2,
            // A quoted line break is part of the word, which the word scans
            // would read apart; inside double quotes `\` and a break vanish.
            '\'' | '"' => {
                let end = match c {
                    '\'' => index + 1 + chars[index + 1..].iter().position(|&c| c == '\'')? + 1,
                    _ => double_quoted_end(chars, index + 1)?,
                };
                if chars[index..end].contains(&'\n') {
                    return None;
                }
                end
            }
            '$' => expansion_end(chars, index)?,
            _ => index + 1,
        };
        if index > chars.len() {
            return None;
        }
    }
    if let Some(word) = start {
        tokens.push(Token::Word(word, chars.len()));
    }
    Some(tokens)
}

/// Whether a line break after `word`, the word it ends if any, lets the
/// list item go on. With no pending word, the break follows a blank, an
/// operator or another break, and the last token decides. A word ends the
/// item unless it is the item's leading `do`, `then` or `else`, after which
/// the shell reads the body's command.
fn continues(chars: &[char], word: Option<&[char]>, tokens: &[Token]) -> bool {
    let (word, before) = match (word, tokens.split_last()) {
        (Some(word), _) => (word, tokens),
        (None, Some((&Token::Word(start, end), before))) => (&chars[start..end], before),
        (None, _) => return true,
    };
    let leading = !matches!(before.last(), Some(Token::Word(..) | Token::Pipe));
    let word: String = word.iter().collect();
    leading && matches!(word.as_str(), "do" | "then" | "else")
}

/// The index after the closing quote of a double-quoted string starting at
/// `index`; `None` when it substitutes a command or is unterminated.
fn double_quoted_end(chars: &[char], mut index: usize) -> Option<usize> {
    while index < chars.len() {
        match chars[index] {
            '"' => return Some(index + 1),
            '\\' => index += 2,
            '`' => return None,
            '$' => index = expansion_end(chars, index)?,
            _ => index += 1,
        }
    }
    None
}

/// The index after a `$` expansion: `$NAME`, `${NAME}`, a special parameter
/// or a lone `$`, and the trims and integer arithmetic [`super::expand`]
/// reads. Command substitution, ANSI-C and locale quoting, and any other
/// `${...}` or `$((...))` form are refused.
fn expansion_end(chars: &[char], index: usize) -> Option<usize> {
    match chars.get(index + 1) {
        Some('(') => super::expand::shape_end(chars, index),
        Some('\'' | '"' | '[') => None,
        Some('{') => {
            // `${PIPESTATUS[0]}` is one expansion: a stage's exit status.
            if let Some(length) = super::exit_status::stage_status(&chars[index..]) {
                return Some(index + length);
            }
            let close = chars[index + 2..].iter().position(|&c| c == '}')? + index + 2;
            let name: String = chars[index + 2..close].iter().collect();
            if identifier(&name) {
                return Some(close + 1);
            }
            super::expand::shape_end(chars, index)
        }
        _ => Some(index + 1),
    }
}

/// A pipeline stage's words as `(start, end)` spans.
pub(super) type Stage = Vec<(usize, usize)>;

/// The words of `stage` as the text spells them.
pub(super) fn spelled(chars: &[char], stage: &[(usize, usize)]) -> Vec<String> {
    stage
        .iter()
        .map(|&(start, end)| chars[start..end].iter().collect())
        .collect()
}

/// `(stages, separator)` for each `&&` / `;` list item; a trailing `;` is
/// allowed, an empty item or stage is not.
pub(super) fn items(tokens: &[Token]) -> Option<Vec<(Vec<Stage>, Token)>> {
    let mut items = Vec::new();
    let mut stages = vec![Vec::new()];
    for (position, token) in tokens.iter().enumerate() {
        match *token {
            Token::Word(start, end) => stages.last_mut()?.push((start, end)),
            Token::Pipe => {
                if stages.last()?.is_empty() {
                    return None;
                }
                stages.push(Vec::new());
            }
            separator => {
                if stages.iter().any(Vec::is_empty) {
                    return None;
                }
                items.push((std::mem::replace(&mut stages, vec![Vec::new()]), separator));
                if separator == Token::And && position + 1 == tokens.len() {
                    return None;
                }
            }
        }
    }
    if stages.iter().any(|stage| !stage.is_empty()) {
        if stages.iter().any(Vec::is_empty) {
            return None;
        }
        items.push((stages, Token::Sequence));
    }
    (!items.is_empty()).then_some(items)
}

/// Whether a step of a written-out loop may set a name of its own, as `n=11`
/// does. The text is not read closely: a quoted match only costs one more
/// evaluation of the same list.
pub(super) fn sets_a_name(unrolled: &str) -> bool {
    unrolled.split([';', '&', '|', '\n']).any(|step| {
        step.trim_start()
            .split_once('=')
            .is_some_and(|(name, _)| identifier(name))
    })
}

pub(super) fn identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|first| first == '_' || first.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

/// Whether `text` names a variable `target` accepts as a bare word or as the
/// operand of an attached flag such as `-vNAME`, the forms in which a builtin
/// takes a variable to set. `$NAME` and `${NAME}` are uses, not targets.
/// Quotes and escapes are removed first, as the shell removes them before
/// the builtin sees `O"UT"`, `'O'UT` or `O\UT` as `OUT`. A hyphen inside a
/// word, as in `/tmp/pytest-of-runner`, joins two parts of one operand and
/// never opens a flag, so `-of` there is not `-o f`.
pub(super) fn names_variable(text: &str, target: impl Fn(&str) -> bool) -> bool {
    let mut before = ' ';
    let mut previous = ' ';
    let mut opener = ' ';
    let mut token = String::new();
    let dequoted = text.chars().filter(|c| !matches!(c, '\'' | '"' | '\\'));
    let word_char = |c: char| c == '_' || c.is_ascii_alphanumeric();
    for c in dequoted.chain(std::iter::once(' ')) {
        if word_char(c) {
            if token.is_empty() {
                opener = match previous {
                    '-' if word_char(before) => ' ',
                    other => other,
                };
            }
            token.push(c);
        } else if !token.is_empty() {
            let named = match opener {
                '$' | '{' => false,
                '-' => (1..token.len()).any(|split| {
                    token[..split].bytes().all(|b| b.is_ascii_alphabetic())
                        && target(&token[split..])
                }),
                _ => target(&token),
            };
            if named {
                return true;
            }
            token.clear();
        }
        before = previous;
        previous = c;
    }
    false
}

/// Whether a word can still expand to text this pass did not see: an
/// unresolved expansion, or an unquoted glob that could match a file named
/// after a variable.
pub(super) fn opaque(word: &str) -> bool {
    let (mut single, mut double, mut escaped) = (false, false, false);
    for c in word.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if !single => escaped = true,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '$' if !single => return true,
            '*' | '?' | '[' if !single && !double => return true,
            _ => {}
        }
    }
    false
}

/// Whether the character outside ASCII at `at` is plain text to every shell:
/// printable, no word break, no direction or zero-width mark that hides
/// text, and not the tail of a `$NAME` or `${NAME` that zsh reads it into.
/// A joiner and a variation selector stay plain, since emoji carry them.
pub(super) fn plain_non_ascii(chars: &[char], at: usize) -> bool {
    let character = chars[at];
    if character.is_whitespace()
        || character.is_control()
        || matches!(
            character,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'
                | '\u{200C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
        )
    {
        return false;
    }
    // The index of the character before `end`, stepping over every
    // backslash-newline, which the shell removes before it reads a name.
    let previous = |mut end: usize| loop {
        let index = end.checked_sub(1)?;
        if chars[index] == '\n' && index > 0 && chars[index - 1] == '\\' {
            end = index - 1;
            continue;
        }
        return Some(index);
    };
    let mut start = at;
    while let Some(index) = previous(start) {
        let c = chars[index];
        if c.is_ascii() && !(c.is_ascii_alphanumeric() || c == '_') {
            break;
        }
        start = index;
    }
    let first = previous(start);
    let opener = first.map(|index| chars[index]);
    let second = first.and_then(previous).map(|index| chars[index]);
    !(opener == Some('$') || (opener == Some('{') && second == Some('$')))
}
