//! Interpreter names that stand only inside a quoted operand.
//!
//! `./rig 'sudo docker exec -i web python3 app.py'` starts `./rig` and hands
//! it one word of text. Standing alone it reviews, but beside another command
//! the names inside the quotes looked like an interpreter running a file
//! nobody read, and the whole list blocked outright with no approval left to
//! give.

use super::super::{prefix, substitution, INTERPRETERS};
use super::inline_sources::shell_word;
use super::split_unquoted;

/// Whether `launch` starts a program spelled in the text that is no
/// interpreter or launcher, and every interpreter it mentions stands inside a
/// quoted operand. What the program does with that operand is not in the
/// text, so the caller still treats the launch as one it did not read.
pub(super) fn only_quoted_operands_name_an_interpreter(launch: &str) -> bool {
    let Some(words) = split_unquoted(launch, char::is_whitespace) else {
        return false;
    };
    let words: Vec<&str> = words.into_iter().filter(|word| !word.is_empty()).collect();
    let Some((program, operands)) = words.split_first() else {
        return false;
    };
    if !names_a_plain_program(program) {
        return false;
    }
    let shown: Vec<&str> = std::iter::once(*program)
        .chain(
            operands
                .iter()
                .map(|word| if is_quoted_text(word) { "text" } else { word }),
        )
        .collect();
    !prefix::interpreter_launch_reads_a_file(&shown.join(" "), false)
}

fn names_a_plain_program(word: &str) -> bool {
    let name = word.rsplit('/').next().unwrap_or(word);
    word.strip_prefix("~/")
        .unwrap_or(word)
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || "._/-+@".contains(character))
        && !INTERPRETERS
            .iter()
            .chain(substitution::LAUNCHERS)
            .chain(&["trap", ".", "alias", "command", "builtin", "find"])
            .any(|known| *known == name)
}

/// One quoted word of several, which the shell passes on as text. A
/// substitution in double quotes runs here, so it is no such word.
fn is_quoted_text(word: &str) -> bool {
    word.starts_with(['\'', '"'])
        && (word.starts_with('\'') || !word.contains(['`']) && !word.contains("$("))
        && shell_word(word).is_some_and(|(text, _)| text.contains(char::is_whitespace))
}
