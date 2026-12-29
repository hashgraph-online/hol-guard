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
/// conversion not known here is refused.
fn printf_only_prints(format: &str, values: &[String]) -> bool {
    if format.starts_with('-') {
        return false;
    }
    let mut numbers = false;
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
                numbers = true;
                false
            }
            '-' | '+' | ' ' | '#' | '.' | '0'..='9' => false,
            _ => true,
        });
        match conversion {
            Some('s' | 'b' | 'c' | 'q' | '%') => {}
            Some('d' | 'i' | 'o' | 'u' | 'x' | 'X' | 'e' | 'E' | 'f' | 'F' | 'g' | 'G') => {
                numbers = true;
            }
            _ => return false,
        }
    }
    !numbers || values.iter().all(|value| plain_number(value))
}

fn plain_number(value: &str) -> bool {
    let digits = value.strip_prefix('-').unwrap_or(value);
    digits.starts_with(|first: char| first.is_ascii_digit())
        && digits
            .chars()
            .all(|character| character.is_ascii_digit() || character == '.')
}

/// Options that make `git grep` do more than search the tracked files: the
/// pager it opens the files it finds in, the text converter the configuration
/// names for a file, and a search of files Git does not track, where a local
/// credential file stands.
const GIT_GREP_REFUSED: [&str; 4] = [
    "--open-files-in-pager",
    "--textconv",
    "--no-index",
    "--untracked",
];

/// Whether `segment`, a `git grep`, only searches tracked files. Git takes any
/// unambiguous abbreviation of a long option, though `--text` is an option of
/// its own that only prints. `-O` also counts inside a cluster (`-nO`). A
/// quoted wildcard is the pattern's; an unquoted one is taken only in a word
/// whose first character keeps every expansion from being an option.
pub(super) fn git_grep_reads(segment: &str) -> bool {
    quoted_words(segment).is_some_and(|words| {
        words.iter().skip(2).all(|word| {
            let value = word.value.as_str();
            let name = value.split('=').next().unwrap_or_default();
            let ordinary_start = value.starts_with(|first: char| {
                first.is_ascii_alphanumeric() || matches!(first, '.' | '/' | '_')
            });
            let refused = if name.starts_with("--") {
                name.len() > 2
                    && name != "--text"
                    && GIT_GREP_REFUSED
                        .iter()
                        .any(|option| option.starts_with(name))
            } else {
                value.starts_with('-') && value.contains('O')
            };
            !word.unquoted_expansion && (!word.unquoted_glob || ordinary_start) && !refused
        })
    })
}

/// Whether `word` may name an output file, a temporary folder or a program
/// for `sort`. Every long option counts, because `sort` takes abbreviations.
fn sort_option_writes(word: &str) -> bool {
    word.starts_with("--") || (word.starts_with('-') && word.contains(['o', 'T', 'S']))
}

#[cfg(test)]
#[path = "workspace_redirects_readers_filters_tests.rs"]
mod tests;
