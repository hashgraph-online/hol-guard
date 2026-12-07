//! Whether a command's `$` is one the shell, or the program it starts,
//! expands. Pattern tools read `$` as program text, and a `$` that ends its
//! word is a regular expression anchor (`go test -run '^$'`), not an expansion.

/// Text tools whose programs use `$` as an anchor or a field reference.
const PATTERN_TOOLS: &[&str] = &[
    "awk", "gawk", "mawk", "nawk", "sed", "grep", "egrep", "fgrep", "rg", "jq",
];

/// A `$` the shell expands. Inside single quotes it is literal, and a pattern
/// tool reads it as program text (`awk '/x$/{f=1}'`). Any other tool may hand
/// its arguments to a shell or expand them itself, so a `$` counts there
/// unless no shell could read a name, a parameter or a substitution after it
/// ([`trailing_dollar`]).
pub(in crate::pretool) fn expands_variable(text: &str, name: &str) -> bool {
    let characters: Vec<char> = text.chars().collect();
    let pattern_tool = PATTERN_TOOLS.contains(&name);
    let mut single = false;
    let mut double = false;
    let mut escaped = false;
    for (index, current) in characters.iter().enumerate() {
        if escaped {
            escaped = false;
            if *current == '$' && !pattern_tool && !trailing_dollar(&characters, index, None) {
                return true;
            }
            continue;
        }
        match current {
            '\\' if !single => escaped = true,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '$' if single && pattern_tool => {}
            '$' => {
                let closing = if single {
                    Some('\'')
                } else if double {
                    Some('"')
                } else {
                    None
                };
                if !trailing_dollar(&characters, index, closing) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Whether the `$` at `index` ends the word it stands in, as the regular
/// expression anchor in `go test -run 'TestParse$'` or `-run=^$` does.
///
/// The `$` may be followed by the quote that closes the string it stands in
/// (`closing`), and then must be followed by the end of the text, white space,
/// or an operator that ends the word. The shell reads no expansion there: a
/// name, a digit, `{`, `(`, `[`, a special parameter, or a quote that would
/// start `$'...'` or `$"..."` is what makes `$` expand, and none can follow.
/// The word the program receives also ends in that `$`, so a program that
/// passes it to a shell of its own, or expands it itself, reads the same
/// literal `$`. `|` and `)` are admitted for the alternation anchors
/// `'^(TestA|TestB)$'` and `'TestA$|TestB$'`; neither begins an expansion,
/// and inside the quotes they remain part of the same word.
fn trailing_dollar(characters: &[char], index: usize, closing: Option<char>) -> bool {
    let mut next = index + 1;
    if let Some(quote) = closing {
        match characters.get(next) {
            Some(c) if *c == quote => next += 1,
            Some('|' | ')') => return true,
            _ => return false,
        }
    }
    match characters.get(next) {
        None => true,
        Some(c) => c.is_whitespace() || matches!(*c, ';' | '&' | '|' | ')' | '<' | '>'),
    }
}

#[cfg(test)]
#[path = "workspace_contained_trailing_dollar_tests.rs"]
mod trailing_dollar_tests;
