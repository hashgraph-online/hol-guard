//! A saved exit status, `status=$?`, and the one place its value is judged.
//!
//! Agents keep a test run's status to report it after printing the log:
//! `pytest > out.log 2>&1; status=$?; tail out.log; exit $status`. The name
//! then holds a number from 0 to 255 that this pass cannot know. It is read as
//! `0` only where every possible number is judged the same way: as the sole
//! argument of `exit` or `return`. Anywhere else (`cat "$rc"`, `head -$rc`,
//! `logs/$rc`) another number could name another file or option, so the use
//! stays unresolved.

/// The value [`super::assignment_in`] reports for `NAME=$?`.
pub(super) const EXIT_STATUS: &str = "$?";

/// Whether the raw right-hand side of an assignment expands to the exit
/// status: `$?`, bare or double-quoted. Single quotes keep `$?` literal text,
/// and `${?}` is not read as one expansion by this pass's lexer, so neither
/// counts.
pub(super) fn saved(raw: &[char]) -> bool {
    let raw: String = raw.iter().collect();
    matches!(raw.as_str(), "$?" | "\"$?\"")
}

/// Whether `words` (a command without its prefix settings) is `exit` or
/// `return` with one argument, which then receives a status: any number it
/// gets is judged alike.
pub(super) fn receiver(chars: &[char], words: &[(usize, usize)]) -> bool {
    let [(start, end), _] = words else {
        return false;
    };
    let command: String = chars[*start..*end].iter().collect();
    matches!(command.as_str(), "exit" | "return")
}

/// Whether `word` is exactly a use of `name`: `$NAME` or `${NAME}`, bare or
/// double-quoted, never part of a path or an option.
pub(super) fn whole_word(word: &[char], name: &str) -> bool {
    let word: String = word.iter().collect();
    let word = word
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(&word);
    word.strip_prefix('$').is_some_and(|rest| {
        rest == name
            || rest
                .strip_prefix('{')
                .and_then(|inner| inner.strip_suffix('}'))
                == Some(name)
    })
}

#[cfg(test)]
#[path = "chain_literals_exit_status_tests.rs"]
mod tests;
