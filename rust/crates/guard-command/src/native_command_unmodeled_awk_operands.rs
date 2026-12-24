//! `awk '{print $1}' "$f"`: the words of an `awk` command that can only name
//! the data it reads.
//!
//! `awk` stops reading options at its program text, so every word after a
//! program the command shows is a file or a `name=value` setting, whatever the
//! variable in it holds. Neither can run anything: the program names no
//! `system`, `getline` or pipe. In front of the program the same `$f` could
//! expand to `-f` and load a program nobody sees, so only the later words count.

/// Whether the word at `at` stands after the program text of the `awk` whose
/// words are `words` (each with whether it is a shell operator) and names data
/// with plain `$name` parameters.
///
/// The words up to the program must be plain words. A redirect in front of it
/// would make its own target look like the program.
pub(super) fn names_data(words: &[(String, bool)], at: usize) -> bool {
    program_at(words).is_some_and(|program| program < at) && plain_parameters(&words[at].0)
}

/// The index of the program text: the first word that is no option and no
/// value of a separate `-F` or `-v`.
fn program_at(words: &[(String, bool)]) -> Option<usize> {
    let mut takes_value = false;
    for (index, (word, operator)) in words.iter().enumerate() {
        if *operator {
            return None;
        }
        let decoded: String = word
            .chars()
            .filter(|character| !matches!(character, '\'' | '"' | '\\'))
            .collect();
        if std::mem::take(&mut takes_value) {
            continue;
        }
        if matches!(decoded.as_str(), "-F" | "-v") {
            takes_value = true;
        } else if !decoded.starts_with('-') {
            // `'{print}'2>log` leaves the descriptor on the word before `>`.
            let redirected = words
                .get(index + 1)
                .is_some_and(|(next, operator)| *operator && next.contains(['<', '>']));
            return (!redirected && !decoded.is_empty()).then_some(index);
        }
    }
    None
}

/// `$f`, `"$f"`, `src/$f.ts`: plain characters and `$name` parameters, bare or
/// in one pair of double quotes. A leading `-` is an option some `awk` still
/// reads there, and every other expansion keeps the refusal.
fn plain_parameters(word: &str) -> bool {
    let word = word
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(word);
    let mut characters = word.chars().peekable();
    if characters.peek().is_none_or(|first| *first == '-') {
        return false;
    }
    while let Some(character) = characters.next() {
        let plain = match character {
            '$' => characters
                .peek()
                .is_some_and(|next| *next == '_' || next.is_ascii_alphabetic()),
            other => other.is_ascii_alphanumeric() || "_./-".contains(other),
        };
        if !plain {
            return false;
        }
    }
    true
}
