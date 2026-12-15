//! Where a contained command's text ends for the peel.

/// The command without the blanks and newlines that end its text: a newline
/// at the end ends the command just as the end of the text does. Lexed, it
/// was an operator after the last word, which hid a trailing `2>&1` or a
/// heredoc terminator and sent the run to Guard's own sink, which refused it.
///
/// A blank or newline after an odd run of `\` is escaped. An escaped blank
/// is part of the last word, so it stays and the trimming stops there. An
/// escaped newline continues the line, so the text is kept whole. An even
/// run is escaped backslashes, and what follows it is plain.
pub(super) fn ended(command: &str) -> &str {
    let bytes = command.as_bytes();
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b' ' | b'\t' | b'\n') {
        let slashes = bytes[..end - 1]
            .iter()
            .rev()
            .take_while(|byte| **byte == b'\\')
            .count();
        if slashes % 2 == 1 {
            return if bytes[end - 1] == b'\n' {
                command
            } else {
                &command[..end]
            };
        }
        end -= 1;
    }
    &command[..end]
}

#[cfg(test)]
mod tests {
    use super::ended;

    #[test]
    fn plain_blanks_and_newlines_at_the_end_go() {
        assert_eq!(ended("ls\n"), "ls");
        assert_eq!(ended("ls \t\n\n "), "ls");
        assert_eq!(ended("ls"), "ls");
        assert_eq!(ended(""), "");
    }

    #[test]
    fn an_escaped_blank_stays_with_the_last_word() {
        assert_eq!(ended("cat foo\\ \n"), "cat foo\\ ");
        assert_eq!(ended("cat foo\\\t \n"), "cat foo\\\t");
        assert_eq!(ended("cat foo\\\\\\ \n"), "cat foo\\\\\\ ");
    }

    #[test]
    fn an_escaped_newline_keeps_the_text_whole() {
        assert_eq!(ended("ls \\\n"), "ls \\\n");
        assert_eq!(ended("ls \\\n\n"), "ls \\\n\n");
        assert_eq!(ended("ls \\\\\\\n"), "ls \\\\\\\n");
    }

    #[test]
    fn an_escaped_backslash_before_the_end_is_plain() {
        assert_eq!(ended("echo a\\\\\n"), "echo a\\\\");
        assert_eq!(ended("echo a\\\\ \n"), "echo a\\\\");
    }
}
