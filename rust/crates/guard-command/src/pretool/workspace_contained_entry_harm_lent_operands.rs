//! The operands of a command that name what its run is lent
//! ([`crate::contained_box_view::lends`]).
//!
//! The loan is for reading, so only two kinds of program get it: one that
//! only reads the files it is handed, and Python or Node running a script of
//! the workspace. A copy, a move or an editor names an outside path it may
//! write and keeps its review, as does a script told where to put its output.

use crate::CommandSegmentV1;
use std::path::{Path, PathBuf};

/// Programs that only read the files they are handed, in every form. `jq` is
/// not one: its filter can read the environment and other inputs.
const READERS: [&str; 21] = [
    "basename",
    "cat",
    "cmp",
    "comm",
    "cut",
    "diff",
    "dirname",
    "du",
    "egrep",
    "fgrep",
    "grep",
    "ls",
    "md5",
    "md5sum",
    "nl",
    "sha1sum",
    "sha256sum",
    "shasum",
    "stat",
    "tac",
    "wc",
];

/// Each lent operand of `segment`, as written and as the path it names.
pub(super) fn of(segment: &CommandSegmentV1) -> Vec<(String, PathBuf)> {
    let name = super::program_name(segment);
    let operands = if reads_a_list(&name, &segment.arguments) {
        &[]
    } else if READERS.contains(&name.as_str()) {
        &segment.arguments[..]
    } else if ["head", "tail"].contains(&name.as_str()) {
        after_a_count(&segment.arguments)
    } else if only_reads(&name, &segment.arguments) {
        &segment.arguments[..]
    } else if name == "node" || name.starts_with("python") {
        after_the_script(&segment.arguments)
    } else {
        &[]
    };
    operands
        .iter()
        .map(|word| match word.split_once('=') {
            Some((option, value)) if option.starts_with('-') => value,
            _ => word.as_str(),
        })
        .filter(|word| word.starts_with('/') && crate::contained_box_view::lends(word))
        .map(|word| (word.to_owned(), PathBuf::from(word)))
        .collect()
}

/// Whether a program is told to read the files a list names. The loan covers
/// the list, and what it names was looked at by nobody. GNU programs take the
/// start of a long option for all of it.
fn reads_a_list(name: &str, arguments: &[String]) -> bool {
    let long = |start: &str| arguments.iter().any(|word| word.starts_with(start));
    let short = |letter: char| {
        let mut words = arguments.iter();
        words.any(|word| word.starts_with('-') && !word.starts_with("--") && word.contains(letter))
    };
    match name {
        "du" | "wc" => long("--f"),
        // `md5 -c` is not one: it compares a file with the digest it is given.
        "md5sum" | "sha1sum" | "sha256sum" | "shasum" => long("--c") || short('c'),
        _ => false,
    }
}

/// Whether a program that some options turn into a writer or a launcher is
/// given none of them.
fn only_reads(name: &str, arguments: &[String]) -> bool {
    let mut words = arguments.iter().map(String::as_str);
    match name {
        "find" => !words.any(|word| {
            word == "-delete"
                || ["-exec", "-files0-from", "-fls", "-fprint", "-ok"]
                    .iter()
                    .any(|action| word.starts_with(action))
        }),
        "rg" => !words.any(|word| {
            let option = word.split('=').next().unwrap_or_default();
            matches!(
                option,
                "--hostname-bin" | "--pre" | "--pre-glob" | "--search-zip"
            ) || option.starts_with('-') && !option.starts_with("--") && option.contains('z')
        }),
        "sed" => crate::pretool::safe_reads::sed_writes_nothing(arguments),
        // A long option can be shortened, so none is told apart here.
        "sort" => !words.any(|word| {
            word.starts_with("--") || word.starts_with('-') && word.contains(['o', 'T'])
        }),
        _ => false,
    }
}

/// The files `head` or `tail` prints a counted part of. Empty when any other
/// option is given: following a file never ends.
fn after_a_count(arguments: &[String]) -> &[String] {
    let counts = |text: &str| {
        let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
    };
    let counted = match arguments {
        [option, count, ..] if matches!(option.as_str(), "-n" | "-c") && counts(count) => 2,
        [option, ..]
            if option.strip_prefix('-').is_some_and(|rest| {
                !rest.starts_with(['+', '-'])
                    && counts(rest.strip_prefix(['n', 'c']).unwrap_or(rest))
            }) =>
        {
            1
        }
        _ => 0,
    };
    let files = &arguments[counted..];
    if files.iter().any(|word| word.starts_with('-')) {
        return &[];
    }
    files
}

/// What a script of the workspace is handed. Empty when the script is itself
/// outside it, when an option comes first, or when one names an output.
fn after_the_script(arguments: &[String]) -> &[String] {
    let Some((script, rest)) = arguments.split_first() else {
        return &[];
    };
    let writes = |word: &String| {
        let option = word.split('=').next().unwrap_or_default();
        option.starts_with("-o")
            || option.starts_with('-')
                && ["out", "dest", "write", "save", "target", "report"]
                    .iter()
                    .any(|name| option.to_ascii_lowercase().contains(name))
    };
    if script.starts_with(['-', '/', '~'])
        || Path::new(script).is_absolute()
        || rest.iter().any(writes)
    {
        return &[];
    }
    rest
}
