//! Commands that only print, read before a Python heredoc.
//!
//! `echo '== rows'`, `ls | sort`, `awk '{print $1}' a.txt` and `cut -d: -f1
//! a.txt` leave the program's source, its imports and its environment as they
//! were, as `cat` does. The forms of the same programs that do more are not
//! taken: `printf -v` sets a variable, `sort -o` and `uniq IN OUT` write a
//! file, and an `awk` program can start commands and write files. An unquoted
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
            .first()
            .is_some_and(|format| !format.starts_with('-')),
        "sort" => !arguments.iter().any(|word| sort_option_writes(word)),
        "uniq" => arguments
            .iter()
            .all(|word| matches!(word.as_str(), "-c" | "-d" | "-u" | "-i")),
        "awk" => crate::pretool::awk_reads::prints_only(&arguments),
        _ => false,
    }
}

/// Whether `word` may name an output file, a temporary folder or a program
/// for `sort`. Every long option counts, because `sort` takes abbreviations.
fn sort_option_writes(word: &str) -> bool {
    word.starts_with("--") || (word.starts_with('-') && word.contains(['o', 'T', 'S']))
}

#[cfg(test)]
#[path = "workspace_redirects_readers_filters_tests.rs"]
mod tests;
