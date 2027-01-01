//! Commands written on lines of their own, read as the one list they are.
//!
//! A shell runs the next line after the one before it, whatever that one
//! answered, which is what `;` says. A line that ends in `&&`, `||` or `|`
//! goes on in the next.

use crate::pretool::sink_peel::lex_globbed;

/// `command` with each line break between commands written as `;`. `None`
/// unless it holds one, and unless every line reads as whole words of its own.
pub(super) fn joined(command: &str) -> Option<String> {
    if command.contains("<<") || command.contains(['\r', '\0']) {
        return None;
    }
    let lines = lines(command)?;
    let (last, before) = lines.split_last()?;
    if before.is_empty() {
        return None;
    }
    let mut list = String::with_capacity(command.len() + 2 * lines.len());
    for line in before {
        let (text, goes_on) = whole(line)?;
        list.push_str(text);
        list.push_str(if goes_on { " " } else { " ; " });
    }
    let (text, goes_on) = whole(last)?;
    list.push_str(text);
    (!goes_on).then_some(list)
}

/// A line without the `;` it may end in, and whether the next one belongs to
/// it.
fn whole(line: &str) -> Option<(&str, bool)> {
    // The `;` is the separator then, not a second one. An escaped one is a
    // word, and leaves the backslash refused below.
    let (line, ended) = line.strip_suffix(';').map_or((line, false), |line| {
        (line.trim_end_matches([' ', '\t']), true)
    });
    if line.ends_with('\\') {
        return None;
    }
    let (tokens, _, only_globs) = lex_globbed(line).ok()?;
    // A line may not begin with a separator either.
    if !only_globs || matches!(tokens.first()?, (word, true) if word != "(") {
        return None;
    }
    match tokens.last()? {
        (word, true) if word == ")" => Some((line, false)),
        // Nothing may stand between such an operator and the next command, a
        // `;` included: the shell refuses the whole text then.
        (word, true) => {
            (!ended && matches!(word.as_str(), "&&" | "||" | "|")).then_some((line, true))
        }
        _ => Some((line, false)),
    }
}

/// The lines of `command` that are not blank, cut where no quote is open.
fn lines(command: &str) -> Option<Vec<&str>> {
    let mut lines = Vec::new();
    let (mut start, mut quote, mut escaped) = (0, None, false);
    for (at, character) in command.char_indices() {
        if escaped {
            // A line carried on with a backslash is not read.
            if character == '\n' {
                return None;
            }
            escaped = false;
            continue;
        }
        match (character, quote) {
            ('\\', None | Some('"')) => escaped = true,
            ('\'' | '"', None) => quote = Some(character),
            (_, Some(open)) if open == character => quote = None,
            ('\n', None) => {
                lines.push(&command[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    if quote.is_some() || escaped {
        return None;
    }
    lines.push(&command[start..]);
    Some(
        lines
            .into_iter()
            .map(|line| line.trim_matches([' ', '\t']))
            .filter(|line| !line.is_empty())
            .collect(),
    )
}

#[cfg(test)]
#[path = "windows_workspace_lines_tests.rs"]
mod tests;
