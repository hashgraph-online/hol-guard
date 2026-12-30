//! Commands that only print, read before a Python heredoc.
//!
//! `echo '== rows'`, `ls | sort`, `awk '{print $1}' a.txt` and `cut -d: -f1
//! a.txt` leave the program's source, its imports and its environment as they
//! were, as `cat` does. The forms of the same programs that do more are not
//! taken: `printf -v` and `printf %n` set a variable, `sort -o` and `uniq IN
//! OUT` write a file, and an `awk` program can start commands and write files. An unquoted
//! wildcard could expand to one of those options, so a command that has one is
//! not taken either.

use crate::pretool::listing_reads::quoted_words;

/// Whether one command only prints: see the module note.
pub(super) fn prints_only(segment: &str) -> bool {
    let Some(words) = quoted_words(segment) else {
        return false;
    };
    if words
        .iter()
        .any(|word| word.unquoted_glob || word.unquoted_expansion)
    {
        return false;
    }
    let mut values = words.into_iter().map(|word| word.value);
    let Some(program) = values.next() else {
        return false;
    };
    let arguments: Vec<String> = values.collect();
    match program.as_str() {
        "echo" | "cut" | "tr" | "nl" => true,
        "printf" => arguments
            .split_first()
            .is_some_and(|(format, values)| printf_only_prints(format, values)),
        "sort" => !arguments.iter().any(|word| sort_option_writes(word)),
        "uniq" => arguments
            .iter()
            .all(|word| matches!(word.as_str(), "-c" | "-d" | "-u" | "-i")),
        "awk" => crate::pretool::awk_reads::prints_only(&arguments),
        _ => false,
    }
}

/// Whether `printf` with this format and these values sets nothing.
///
/// `%n` assigns to the variable its value names. zsh also evaluates the value
/// of a number conversion, or of a `*` width, as arithmetic, where `PATH=1`
/// assigns and a subscript can run a command, so those take plain numbers
/// only. zsh reads the format's escapes before its conversions, so an escape
/// that can spell `%` is not taken; the one that starts a colour is. A
/// conversion not known here is refused. A format with values left over starts
/// again from its first conversion.
fn printf_only_prints(format: &str, values: &[String]) -> bool {
    if format.starts_with('-') {
        return false;
    }
    // One entry for each value the format takes: whether it is a number.
    let mut takes_number = Vec::new();
    let mut characters = format.chars();
    while let Some(character) = characters.next() {
        if character == '\\' {
            if let Some(rest) = characters.as_str().strip_prefix("033") {
                characters = rest.chars();
                continue;
            }
            if !matches!(
                characters.next(),
                Some('n' | 't' | 'r' | 'a' | 'b' | 'e' | 'f' | 'v' | '\\' | '"' | '\'')
            ) {
                return false;
            }
            continue;
        }
        if character != '%' {
            continue;
        }
        let conversion = characters.find(|next| match next {
            '*' => {
                takes_number.push(true);
                false
            }
            '-' | '+' | ' ' | '#' | '.' | '0'..='9' => false,
            _ => true,
        });
        match conversion {
            Some('%') => {}
            Some('s' | 'b' | 'c' | 'q') => takes_number.push(false),
            Some('d' | 'i' | 'o' | 'u' | 'x' | 'X' | 'e' | 'E' | 'f' | 'F' | 'g' | 'G') => {
                takes_number.push(true);
            }
            _ => return false,
        }
    }
    values
        .iter()
        .zip(takes_number.iter().cycle())
        .all(|(value, number)| !number || plain_number(value))
}

fn plain_number(value: &str) -> bool {
    let digits = value.strip_prefix('-').unwrap_or(value);
    digits.starts_with(|first: char| first.is_ascii_digit())
        && digits
            .chars()
            .all(|character| character.is_ascii_digit() || character == '.')
}

/// Whether `segment`, a `git grep`, only searches tracked files of this
/// repository. The options are the closed list a direct `git grep` is held to,
/// so opening matches in a program, text converters, untracked files and
/// submodules are all outside it. A quoted wildcard is the pattern's; an
/// unquoted one is taken only in a word whose first character keeps every
/// expansion from being an option.
pub(super) fn git_grep_reads(segment: &str) -> bool {
    let Some(words) = quoted_words(segment) else {
        return false;
    };
    let literal = words.iter().skip(2).all(|word| {
        let ordinary_start = word.value.starts_with(|first: char| {
            first.is_ascii_alphanumeric() || matches!(first, '.' | '/' | '_')
        });
        !word.unquoted_expansion && (!word.unquoted_glob || ordinary_start)
    });
    let arguments: Vec<String> = words.into_iter().skip(2).map(|word| word.value).collect();
    literal && crate::pretool::git_grep::targets(&arguments).is_some()
}

/// Whether `word` may name an output file, a temporary folder or a program
/// for `sort`. Every long option counts, because `sort` takes abbreviations.
fn sort_option_writes(word: &str) -> bool {
    word.starts_with("--") || (word.starts_with('-') && word.contains(['o', 'T', 'S']))
}

#[cfg(test)]
#[path = "workspace_redirects_readers_filters_tests.rs"]
mod tests;
