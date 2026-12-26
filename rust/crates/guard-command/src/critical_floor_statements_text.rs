//! The text of a command without what never starts a statement.
use crate::parser_segments::ansi_c_word;

/// Stands where a character was dropped. No shell word can hold it.
const GONE: char = '\0';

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
/// close what it opens, so that nothing is blanked by a wrong reading. A word
/// in `$'…'` is written as the shell reads it, in plain quotes.
pub(super) fn without_inert_text(text: &str) -> Option<String> {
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
                if was_dollar && !operand {
                    if let Some(close) = write_spelled(&chars, from, &mut out) {
                        at = close + 1;
                        continue;
                    }
                }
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
            '"' => {
                open.push(Open::Double);
                if was_dollar && !operand {
                    // `$"text"` is `"text"`, looked up in the locale.
                    out[from - 1] = GONE;
                }
            }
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
    open.is_empty()
        .then(|| out.into_iter().filter(|c| *c != GONE).collect())
}

/// Writes the word that `$'…'` spells over it in single quotes, and gives the
/// place of its closing quote. `quote` is where its first quote stands. A word
/// with a quote of its own, or an escape that is not read, is left alone.
fn write_spelled(chars: &[char], quote: usize, out: &mut [char]) -> Option<usize> {
    let dollar = quote - 1;
    let (word, close) = ansi_c_word(chars, dollar).or_else(|| word_cut_at_nul(chars, dollar))?;
    let word: Vec<char> = word.chars().collect();
    let end = quote + word.len();
    if word.contains(&'\'') || end > close {
        return None;
    }
    out[dollar..=close].fill(GONE);
    out[dollar] = '\'';
    out[quote..end].copy_from_slice(&word);
    out[end] = '\'';
    Some(close)
}

/// The word `$'…'` spells when it holds an escaped NUL: Bash ends the word
/// there, so `$'uninstall\0 now'` is `uninstall`. Gives the place of the
/// closing quote too.
fn word_cut_at_nul(chars: &[char], dollar: usize) -> Option<(String, usize)> {
    let (mut at, mut nul) = (dollar + 2, None);
    while *chars.get(at)? != '\'' {
        if chars[at] == '\\' {
            if nul.is_none() && spells_nul(&chars[at + 1..]) {
                nul = Some(at);
            }
            at += 1;
        }
        at += 1;
    }
    let mut kept = chars[dollar..nul?].to_vec();
    kept.push('\'');
    Some((ansi_c_word(&kept, 0)?.0, at))
}

/// Whether the escape whose backslash stands before `rest` is a NUL.
fn spells_nul(rest: &[char]) -> bool {
    let (digits, radix, most) = match rest {
        ['c', '@', ..] => return true,
        ['x', digits @ ..] => (digits, 16, 2),
        ['u', digits @ ..] => (digits, 16, 4),
        ['U', digits @ ..] => (digits, 16, 8),
        digits => (digits, 8, 3),
    };
    let mut read = digits
        .iter()
        .take(most)
        .take_while(|c| c.is_digit(radix))
        .peekable();
    read.peek().is_some() && read.all(|digit| *digit == '0')
}
