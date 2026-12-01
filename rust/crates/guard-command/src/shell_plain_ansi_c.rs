//! An ANSI-C quoted word with no escape in it reads as the single-quoted word.
//!
//! Bash reads `$'Darwin'` exactly as `'Darwin'`: the `$'…'` form only differs
//! where its body holds a backslash escape. Readers that walk the raw text
//! refuse any `$'` outright, because an escape such as `$'\x64ocker'` can
//! spell a program name they would never see. That refusal also caught words
//! that hold no escape at all, so `[ "$(uname)" = $'Darwin' ] && echo mac` was
//! blocked with no approval left to give it, while the same test written with
//! `'Darwin'` was allowed.
//!
//! Only words whose body has no backslash are rewritten, and only where the
//! shell reads `$'` as ANSI-C quoting: outside single and double quotes, and
//! not after a backslash or as the second half of `$$`. Every other `$'`
//! stays in the text, so the refusals that read it still apply.

/// The text with each escape-free `$'body'` written as `'body'`.
pub(crate) fn with_plain_ansi_c(text: &str) -> String {
    let characters: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    while index < characters.len() {
        let character = characters[index];
        match character {
            '\\' => {
                out.push(character);
                if let Some(&next) = characters.get(index + 1) {
                    out.push(next);
                }
                index += 2;
            }
            '\'' => {
                let end = closing(&characters, index + 1, '\'');
                out.extend(&characters[index..end]);
                index = end;
            }
            '"' => {
                let end = closing_double(&characters, index + 1);
                out.extend(&characters[index..end]);
                index = end;
            }
            '$' if characters.get(index + 1) == Some(&'$') => {
                out.push_str("$$");
                index += 2;
            }
            '$' if characters.get(index + 1) == Some(&'\'') => {
                let end = closing(&characters, index + 2, '\'');
                let closed = characters.get(end - 1) == Some(&'\'') && end > index + 2;
                let body = &characters[index + 2..end.saturating_sub(1).max(index + 2)];
                if closed && !body.contains(&'\\') {
                    out.extend(&characters[index + 1..end]);
                } else {
                    out.extend(&characters[index..end]);
                }
                index = end;
            }
            _ => {
                out.push(character);
                index += 1;
            }
        }
    }
    out
}

/// The index just past the `quote` that closes a run starting at `start`, or
/// the end of the text when it never closes.
fn closing(characters: &[char], start: usize, quote: char) -> usize {
    characters[start.min(characters.len())..]
        .iter()
        .position(|&character| character == quote)
        .map_or(characters.len(), |offset| start + offset + 1)
}

/// The index just past the `"` that closes a double-quoted run starting at
/// `start`, skipping backslash escapes.
fn closing_double(characters: &[char], start: usize) -> usize {
    let mut index = start;
    while index < characters.len() {
        match characters[index] {
            '\\' => index += 2,
            '"' => return index + 1,
            _ => index += 1,
        }
    }
    characters.len()
}

#[cfg(test)]
mod tests {
    use super::with_plain_ansi_c;

    #[test]
    fn escape_free_words_lose_their_dollar() {
        for (written, plain) in [
            (
                "[ \"$(uname)\" = $'Darwin' ]",
                "[ \"$(uname)\" = 'Darwin' ]",
            ),
            ("echo $(pwd) $'a b'", "echo $(pwd) 'a b'"),
            ("x=$'v'; echo $'w'", "x='v'; echo 'w'"),
        ] {
            assert_eq!(with_plain_ansi_c(written), plain, "{written}");
        }
    }

    #[test]
    fn escapes_and_quoted_dollars_stay_as_written() {
        for written in [
            "$'\\x64ocker' ps",
            "echo $'a\\tb'",
            "echo \"$'a'\"",
            "echo '$'a''",
            "echo \\$'a'",
            "echo $$'a'",
            "echo $'unclosed",
        ] {
            assert_eq!(with_plain_ansi_c(written), written, "{written}");
        }
    }
}
