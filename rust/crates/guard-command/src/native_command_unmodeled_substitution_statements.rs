//! The statements of a command list that keeps a looked-up value.

/// The text's statements, split where the shell reads a separator.
///
/// A `(`, a `)` or a `|` inside a quoted word is ordinary text:
/// `printf "(%s)" "$version"` is one statement whose program is `printf`.
/// Splitting on the parenthesis cut it in half and left a piece whose first
/// word was quoting, so the receiver that owns the value was lost.
///
/// A `#` that opens a word starts a comment the shell runs nothing from, so
/// the rest of the line is dropped rather than read as a statement whose
/// program is `#`. Text whose quoting never closes is `None`: an open quote
/// swallows every separator after it, and the piece holding the value would
/// carry words belonging to statements that are not its own.
///
/// A `$(...)` outside quotes is a word of the statement around it. Its own
/// commands are statements of their own, and the words behind it go on with
/// the statement it stands in: `[ $(date +%s) -lt $END ]` hands `$END` to `[`.
/// Splitting at its closing bracket left `-lt $END ]` as a statement whose
/// program was the value, so an ordinary wait with a deadline blocked. The
/// word itself is left as `$()`, so a program it spells is still a built one.
/// The bracket behind a `case` pattern closes nothing, so a substitution
/// holding a `case` is `None`.
pub(super) fn statements(text: &str) -> Option<Vec<String>> {
    let mut pieces = vec![String::new()];
    let mut at = 0;
    // One entry per open bracket: the statement a `$(` stands in, or nothing
    // for a subshell.
    let mut open: Vec<Option<usize>> = Vec::new();
    let (mut single, mut double, mut escaped, mut comment) = (false, false, false, false);
    let mut word_start = true;
    let mut dollar = false;
    for character in text.chars() {
        let after_dollar = std::mem::take(&mut dollar);
        if comment {
            if character == '\n' {
                comment = false;
                pieces.push(String::new());
                at = pieces.len() - 1;
                word_start = true;
            }
            continue;
        }
        // A backslash puts the character after it inside the word, a space
        // included, so `echo a\ #` is one word and the `#` is ordinary text.
        let escaped_here = escaped && !single;
        if single {
            single = character != '\'';
        } else if escaped {
            escaped = false;
        } else {
            match character {
                '\\' => escaped = true,
                '\'' if !double => single = true,
                '"' => double = !double,
                '$' if !double => dollar = true,
                '#' if !double && word_start => {
                    comment = true;
                    continue;
                }
                ')' if !double => {
                    if let Some(Some(outer)) = open.pop() {
                        if pieces[outer + 1..].iter().any(|piece| opens_a_case(piece)) {
                            return None;
                        }
                        at = outer;
                        pieces[at].push_str("()");
                        word_start = false;
                        continue;
                    }
                    pieces.push(String::new());
                    at = pieces.len() - 1;
                    word_start = true;
                    continue;
                }
                '\n' | ';' | '&' | '|' | '(' if !double => {
                    if character == '(' {
                        open.push(after_dollar.then_some(at));
                    }
                    pieces.push(String::new());
                    at = pieces.len() - 1;
                    word_start = true;
                    continue;
                }
                _ => {}
            }
        }
        word_start = !escaped_here && !single && !double && character.is_whitespace();
        pieces[at].push(character);
    }
    let closed = !single && !double && !open.iter().any(Option::is_some);
    closed.then_some(pieces)
}

/// Whether a statement holds the word `case`, whatever stands in front of it.
fn opens_a_case(piece: &str) -> bool {
    piece.split_whitespace().any(|word| word == "case")
}

#[cfg(test)]
#[path = "native_command_unmodeled_substitution_statements_tests.rs"]
mod tests;
