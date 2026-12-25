//! A kept value's name written as a label: `n=$(git rev-list --count HEAD);
//! echo "n=$n"` prints the letter `n` before the value and binds nothing.

use crate::shell_structure::ShellCommandSubstitution;

/// Whether the name at `at` is text its own simple command only prints: a
/// word of `echo`, or of a `printf` whose format is a literal that stores
/// nothing. `printf -v n` and `%n` write a variable, `%d` evaluates its
/// operand as arithmetic in zsh, and an expansion, a subscript or arithmetic
/// reads or steps the name, so each of those refuses. A command substitution
/// is read by its own rules.
pub(in super::super) fn printed_text(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    begin: usize,
    at: usize,
) -> bool {
    let Some(before) = chars.get(begin..at) else {
        return false;
    };
    if spans.iter().any(|span| span.start <= at && at < span.end)
        // `$n` and `${n}` are the value, `~n` a directory, `\n` an escape.
        || before
            .last()
            .is_none_or(|c| matches!(c, '$' | '{' | '~' | '!' | '#' | '\\'))
        || before.contains(&'`')
        || opens(chars, spans, at)
    {
        return false;
    }
    let mut index = 0;
    loop {
        while before.get(index).is_some_and(|c| matches!(c, ' ' | '\t')) {
            index += 1;
        }
        let start = index;
        while before.get(index).is_some_and(|c| !matches!(c, ' ' | '\t')) {
            index += 1;
        }
        // The name is a word of the command, never the program itself.
        if index == before.len() {
            return false;
        }
        match before[start..index].iter().collect::<String>().as_str() {
            word if super::super::display::is_opener(word) => {}
            "echo" => return true,
            "printf" => return printed_by_format(chars, begin + index, at),
            _ => return false,
        }
    }
}

/// Whether an option joined to `name`, as in `printf -vn x`, stores into it.
/// The letters run together, so the name never shows up as a word of its own.
pub(in super::super) fn stored_by_joined_option(chars: &[char], name: &str) -> bool {
    let joined: Vec<char> = format!("-v{name}").chars().collect();
    let bare: Vec<char> = chars
        .iter()
        .copied()
        .filter(|c| !matches!(c, '"' | '\'' | '\\'))
        .collect();
    bare.windows(joined.len()).enumerate().any(|(at, window)| {
        window == joined
            && bare
                .get(at + joined.len())
                .is_none_or(|c| !(c.is_ascii_alphanumeric() || *c == '_'))
    })
}

/// Whether the name at `at` is inside the format that follows `from`, or an
/// operand after it, and the whole format only prints its operands as text.
/// `printf '%n' "$o"` holds the letter `n` and stores into what `o` names.
fn printed_by_format(chars: &[char], from: usize, at: usize) -> bool {
    let blank = |c: &char| matches!(c, ' ' | '\t');
    let Some(start) = (from..=at).find(|&index| !blank(&chars[index])) else {
        return false;
    };
    // An option comes first: `-v n`, `"-v" n`, `-vn`.
    let first = chars[start..].iter().find(|c| !matches!(c, '"' | '\''));
    if matches!(first, Some('-' | '\\' | '$')) {
        return false;
    }
    let (mut single, mut double) = (false, false);
    let end = (start..chars.len()).find(|&index| {
        let c = chars[index];
        match c {
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            _ => {}
        }
        !single && !double && (blank(&c) || matches!(c, '\n' | ';' | '&' | '|' | '<' | '>' | ')'))
    });
    if end.is_none() && (single || double) {
        return false;
    }
    let end = end.unwrap_or(chars.len());
    let word = &chars[start..end];
    // `"%n\"" n` keeps its quote open past the escaped one, so where the
    // format ends is not settled by the quotes alone. The escape is always
    // in front of the end they suggest.
    let escapes = |pair: &[char]| pair[0] == '\\' && matches!(pair[1], '"' | '\'' | ' ' | '\t');
    if word.windows(2).any(escapes) || word.last() == Some(&'\\') {
        return false;
    }
    if word.iter().any(|c| matches!(c, '$' | '`' | '(' | '{')) {
        // What an expansion adds to the format may convert, but without an
        // operand no conversion has a name to store into.
        let alone = chars[end..]
            .iter()
            .find(|c| !blank(c))
            .is_none_or(|c| matches!(c, '\n' | ';' | '&' | '|' | ')'));
        return at < end && alone && !chars[start..at].contains(&'$');
    }
    let format: String = word.iter().filter(|c| !matches!(c, '"' | '\'')).collect();
    super::super::display::plain_format(&format)
}

/// Whether the text before `end` may still stand inside arithmetic, a
/// subscript or an expansion with an operator. Text in single quotes opens
/// nothing, and neither does a `[` that starts a word or a quoted run, as in
/// `echo "[n] $n"`.
fn opens(chars: &[char], spans: &[ShellCommandSubstitution], end: usize) -> bool {
    let single = super::super::single_quoted(&chars[..end], spans);
    super::opens_unless(chars, spans, end, |at, previous| {
        single[at] || chars[at] == '[' && previous == Some('"')
    })
}

#[cfg(test)]
#[path = "chain_literals_assigned_label_tests.rs"]
mod tests;
