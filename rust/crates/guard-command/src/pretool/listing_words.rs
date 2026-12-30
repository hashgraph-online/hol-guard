//! How `ls`, `grep` and `rg` read their segment text as shell words: which
//! words reach the program exactly as written, and which carry a glob the
//! shell expands first.

#[derive(Default)]
pub(in crate::pretool) struct Word {
    pub(in crate::pretool) value: String,
    /// The word as the command parser spells the argument. The parser keeps
    /// the backslash of a double-quoted `\$` or `` \` ``, so `"[\`]x"` is the
    /// argument `[\`]x` while the program reads `[`]x`.
    spelled: String,
    pub(in crate::pretool) unquoted_glob: bool,
    pub(super) quoted_glob: bool,
    pub(in crate::pretool) unquoted_expansion: bool,
}

impl Word {
    fn push(&mut self, character: char) {
        self.value.push(character);
        self.spelled.push(character);
    }
}

/// Whether a `$` before `next` inside double quotes is the character itself.
/// No parameter is named `"`, `|` or `)`, so bash and zsh both leave the `$`
/// of `"end$"`, `"a$|b"` and `"(a$)"` as the end-of-line mark of a pattern.
fn ends_a_pattern(next: Option<char>) -> bool {
    matches!(next, Some('"' | '|' | ')'))
}

/// Split segment text into shell words, tracking where glob characters sit.
/// `None` for anything beyond plain words and simple quotes, which makes the
/// caller treat every glob character as unquoted.
///
/// A backslash inside quotes is read as the shell reads it. Inside single
/// quotes it is an ordinary character. Inside double quotes it escapes only
/// `$`, a backtick, `"`, `\` and a newline; before anything else it stays in
/// the word, so `"a\|b"` hands the program `a\|b`, the alternation `grep`
/// reads. A `$` there is kept only where it cannot start an expansion.
/// Outside quotes a backslash may escape a bracket or parenthesis;
/// before anything else it still yields `None`.
pub(in crate::pretool) fn quoted_words(text: &str) -> Option<Vec<Word>> {
    let mut words = Vec::new();
    let mut current: Option<Word> = None;
    let mut quote: Option<char> = None;
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        match quote {
            Some(open) if character == open => quote = None,
            Some(open) => {
                let mut character = character;
                let mut kept_backslash = false;
                if open == '"' && character == '\\' {
                    match characters.peek() {
                        Some('\n') => {
                            characters.next();
                            continue;
                        }
                        // None of these is a glob character, and an escaped
                        // `$` or backtick substitutes nothing.
                        Some(&escaped @ ('$' | '`' | '"' | '\\')) => {
                            characters.next();
                            kept_backslash = matches!(escaped, '$' | '`');
                            character = escaped;
                        }
                        _ => {}
                    }
                } else if open == '"'
                    && (character == '`'
                        || character == '$' && !ends_a_pattern(characters.peek().copied()))
                {
                    return None;
                }
                let word = current.get_or_insert_with(Word::default);
                word.quoted_glob |= matches!(character, '*' | '?' | '[');
                if kept_backslash {
                    word.spelled.push('\\');
                }
                word.push(character);
            }
            None if matches!(character, '\'' | '"') => {
                quote = Some(character);
                current.get_or_insert_with(Word::default);
            }
            // An escaped bracket or parenthesis is the character itself, as if
            // quoted: `app/items/\[slug\]` and `"app/items/[slug]"` are one
            // word. A route folder is the only reason to spell one this way.
            None if character == '\\' => {
                let escaped = characters.next_if(|next| matches!(next, '[' | ']' | '(' | ')'))?;
                let word = current.get_or_insert_with(Word::default);
                word.quoted_glob |= escaped == '[';
                word.push(escaped);
            }
            None if character.is_whitespace() => words.extend(current.take()),
            None => {
                let started = current.is_some();
                let word = current.get_or_insert_with(Word::default);
                // A brace list is expanded too: `.env{,.local}` becomes two
                // words, the second of them a file operand. zsh reads
                // parentheses in a word as a pattern group, so
                // `"app/"(x)"/[id]"` is a glob there even with the class
                // quoted. With `EXTENDED_GLOB` it also reads `^` as "not",
                // `#` as repetition and a `~` after the start of a word as
                // "except", so `"site/"^"[id]"` names every other entry.
                word.unquoted_glob |=
                    matches!(character, '*' | '?' | '[' | '{' | '(' | ')' | '^' | '#')
                        || (character == '~' && started);
                word.unquoted_expansion |= matches!(character, '$' | '`');
                word.push(character);
            }
        }
    }
    if quote.is_some() {
        return None;
    }
    words.extend(current);
    Some(words)
}

/// Words of `text` that reach the program exactly as written: every glob
/// character in them is quoted, so the shell expands nothing. A word that
/// shares its text with a word carrying an unquoted glob is left out,
/// because the caller matches by value and cannot tell the two apart. The
/// text is shared when either word ends with the other, since an option
/// reader hands over only the part after the option: `--regexp=".env*"`
/// and an unquoted `-e .env*` both give `grep` the pattern `.env*`. Text with an
/// unquoted `$` or backtick, or a here-document, yields no words: the shell
/// substitutes those, and the parser may hand over a value no word spells.
///
/// A word holding an escaped `\$` or `` \` `` is listed in both spellings:
/// the value the program reads and the argument the parser hands callers,
/// which keeps the backslash. Without the second, `grep -E "['\`]x"` named a
/// pattern no literal word matched, so its quoted bracket read as a glob.
pub(in crate::pretool) fn literal_words(text: &str) -> Vec<String> {
    if text.contains("<<") {
        return Vec::new();
    }
    let Some(words) = quoted_words(text) else {
        return Vec::new();
    };
    if words.iter().any(|word| word.unquoted_expansion) {
        return Vec::new();
    }
    // Either spelling of a quoted word may collide with either spelling of an
    // unquoted glob, so a collision on any pair drops both spellings.
    let shares_a_glob = |word: &Word| {
        words
            .iter()
            .filter(|other| other.unquoted_glob)
            .any(|glob| {
                [&glob.value, &glob.spelled].into_iter().any(|glob_text| {
                    shared_text(glob_text, &word.value) || shared_text(glob_text, &word.spelled)
                })
            })
    };
    let mut literal = Vec::new();
    for word in words.iter().filter(|word| !word.unquoted_glob) {
        if shares_a_glob(word) {
            continue;
        }
        literal.push(word.value.clone());
        if word.spelled != word.value {
            literal.push(word.spelled.clone());
        }
    }
    literal
}

fn shared_text(left: &str, right: &str) -> bool {
    left.ends_with(right) || right.ends_with(left)
}

#[cfg(test)]
#[path = "listing_words_tests.rs"]
mod tests;
