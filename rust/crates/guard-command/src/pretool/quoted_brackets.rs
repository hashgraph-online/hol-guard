//! Loops that keep a value whose filter holds brackets inside single quotes.
//!
//! `s=$(gh pr view 7 --json state --jq '"\(.state)"')` and
//! `n=$(gh pr checks 7 | grep -cE '(fail|pending)')` hand a program a literal
//! word. The shell reads nothing inside single quotes, but the loop readers
//! end a substitution at its first `)` and so refuse any bracket in one, quoted
//! or not, and the whole loop kept its review.
//!
//! Here each such word is swapped for a plain stand-in before a loop reader
//! runs, and put back in the list the reader wrote. The reader then settles
//! only the order of the steps, and the ordinary proofs judge every command
//! with its own words, as they judge the same list written without a loop.

/// Marks around a stand-in's number. A command that already holds either one
/// is left alone.
const OPEN: char = '\u{E000}';
const CLOSE: char = '\u{E001}';

/// The most words one command may have swapped.
const MAX_WORDS: usize = 32;

/// The longest list the swapped words may be written back into.
const MAX_LIST_BYTES: usize = super::control_flow_flatten::MAX_FLATTENED_BYTES;

/// What `read` makes of `command` once its quoted brackets are swapped out,
/// with the words back in place. `None` when there is nothing to swap, when
/// the quoting is outside the grammar here, or when `read` refuses.
pub(super) fn reread(command: &str, read: impl FnOnce(&str) -> Option<String>) -> Option<String> {
    let (text, words) = swapped(command)?;
    restored(&read(&text)?, &words)
}

/// What encloses the character being read.
#[derive(Clone, Copy, PartialEq)]
enum Inside {
    Double,
    Substitution,
}

/// `command` with each single-quoted word of a `$( … )` that holds a bracket
/// replaced by a stand-in, and the words in order.
fn swapped(command: &str) -> Option<(String, Vec<String>)> {
    if !command.contains("$(") || command.contains([OPEN, CLOSE]) {
        return None;
    }
    let mut out = String::with_capacity(command.len());
    let mut words = Vec::new();
    let mut stack: Vec<Inside> = Vec::new();
    let mut previous = '\n';
    let mut rest = command;
    while let Some(c) = rest.chars().next() {
        let after = &rest[c.len_utf8()..];
        let double = stack.last() == Some(&Inside::Double);
        let mut taken = c.len_utf8();
        match c {
            '`' => return None,
            // A heredoc or here-string brings a body with rules of its own.
            '<' if !double && after.starts_with('<') => return None,
            '\\' => taken += after.chars().next()?.len_utf8(),
            '"' if double => {
                stack.pop();
            }
            '"' => stack.push(Inside::Double),
            '$' if after.starts_with("((") => return None,
            '$' if after.starts_with('(') => {
                taken += 1;
                stack.push(Inside::Substitution);
            }
            // `$'…'` and `$"…"` read escapes of their own.
            '$' if !double && after.starts_with(['\'', '"']) => return None,
            // An operator behind a name may quote its own word.
            '$' if after.starts_with('{') => {
                let end = after.find('}')?;
                if after[..end].contains(['\'', '"', '\\', '(', ')', '$']) {
                    return None;
                }
                taken += end + 1;
            }
            '\'' if !double => {
                let end = after.find('\'')?;
                let word = &after[..end];
                taken += end + 1;
                if stack.contains(&Inside::Substitution) && word.contains(['(', ')']) {
                    let behind = after[end + 1..].chars().next();
                    // Glued to other text, the quoted part is not a word.
                    if !matches!(previous, ' ' | '=')
                        || !matches!(behind, Some(' ' | ')' | '|'))
                        || word.chars().any(char::is_control)
                        || words.len() == MAX_WORDS
                    {
                        return None;
                    }
                    out.push_str(&stand_in(words.len()));
                    words.push(rest[..taken].to_owned());
                    previous = '\'';
                    rest = &rest[taken..];
                    continue;
                }
            }
            // A group or a pattern inside a substitution closes with the
            // bracket that would otherwise end the substitution.
            '(' if stack.last() == Some(&Inside::Substitution) => return None,
            ')' if stack.last() == Some(&Inside::Substitution) => {
                stack.pop();
            }
            'c' if stack.last() == Some(&Inside::Substitution)
                && matches!(previous, ' ' | '\t' | '\n' | '(' | ';' | '&' | '|')
                && after
                    .strip_prefix("ase")
                    .is_some_and(|word| word.starts_with([' ', '\t', '\n', '\\'])) =>
            {
                return None;
            }
            '#' if !double && matches!(previous, ' ' | '\t' | '\n' | ';' | '(' | '&' | '|') => {
                return None;
            }
            _ => {}
        }
        out.push_str(&rest[..taken]);
        previous = rest[..taken].chars().next_back()?;
        rest = &rest[taken..];
    }
    (stack.is_empty() && !words.is_empty()).then_some((out, words))
}

/// A quoted word that expands nothing and holds no character a reader acts on.
fn stand_in(index: usize) -> String {
    format!("'{OPEN}{index}{CLOSE}'")
}

/// `list` with every stand-in replaced by its word. A mark left over means
/// the reader took one apart, so the list is refused.
fn restored(list: &str, words: &[String]) -> Option<String> {
    let mut out = String::with_capacity(list.len());
    let mut rest = list;
    while let Some(at) = rest.find(OPEN) {
        let before = rest[..at].strip_suffix('\'')?;
        let (index, after) = rest[at + OPEN.len_utf8()..].split_once(CLOSE)?;
        out.push_str(before);
        out.push_str(words.get(index.parse::<usize>().ok()?)?);
        rest = after.strip_prefix('\'')?;
    }
    out.push_str(rest);
    (!out.contains(CLOSE) && out.len() <= MAX_LIST_BYTES).then_some(out)
}

#[cfg(test)]
#[path = "quoted_brackets_tests.rs"]
mod tests;
