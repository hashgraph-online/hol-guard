//! Where a contained command's text ends for the peel.

/// The command without the blanks and newlines that end its text: a newline
/// at the end ends the command just as the end of the text does. Lexed, it
/// was an operator after the last word, which hid a trailing `2>&1` or a
/// heredoc terminator and sent the run to Guard's own sink, which refused it.
/// A text ending in `\` keeps them: there they continue the line.
pub(super) fn ended(command: &str) -> &str {
    let ended = command.trim_end_matches([' ', '\t', '\n']);
    if ended.ends_with('\\') {
        command
    } else {
        ended
    }
}
