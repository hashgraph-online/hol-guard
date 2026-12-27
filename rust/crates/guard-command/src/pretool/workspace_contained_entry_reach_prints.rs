//! What a program prints, given its words and what it reads: lines of files
//! the words name, the words themselves, or something the text does not show.

use super::{launch, Input, Source};
use crate::pretool::workspace_contained::started::names::plain_name;
use std::path::PathBuf;

/// Programs that print some of the lines they read, and nothing else.
const LINES: [&str; 10] = [
    "cat", "egrep", "fgrep", "grep", "head", "rg", "sort", "tac", "tail", "uniq",
];
/// Programs that print what they read in another form.
const REWRITES: [&str; 27] = [
    "awk", "base64", "bat", "colrm", "column", "comm", "cut", "expand", "fmt", "fold", "gawk",
    "iconv", "join", "jq", "less", "mawk", "more", "nl", "od", "paste", "rev", "sed", "strings",
    "tr", "unexpand", "yq", "zcat",
];

/// Whether `word` names the same thing before and after the shell reads it.
pub(super) fn literal(word: &str) -> bool {
    !word.contains(['$', '`', '*', '?', '[', '{', '~', '\\'])
}

/// Whether `name` prints what it reads or is given.
pub(super) fn shows_contents(name: &str) -> bool {
    LINES.contains(&name) || REWRITES.contains(&name) || matches!(name, "echo" | "printf" | "tee")
}

/// What `words` prints, given what it reads.
pub(super) fn printed(words: &[&str], input: &Input, from: &[PathBuf]) -> Input {
    let Some((first, rest)) = words.split_first() else {
        return Input::Unseen;
    };
    let name = plain_name(first);
    let name = name.as_str();
    let fed = !matches!(input, Input::Unseen);
    let names_a_file = || {
        rest.iter().any(|word| {
            from.iter().any(|folder| {
                folder
                    .join(word)
                    .symlink_metadata()
                    .is_ok_and(|found| !found.is_dir())
            })
        })
    };
    let unless = |hidden: bool| if hidden { Input::Unread } else { Input::Unseen };
    match name {
        "echo" | "printf" => {
            spelled(name, rest).map_or(Input::Unread, |text| Input::Known(vec![Source::Text(text)]))
        }
        "tee" => input.clone(),
        name if LINES.contains(&name) => match kept_lines(name, rest) {
            Lines::Names => unless(fed),
            Lines::Unknown => unless(fed || names_a_file()),
            Lines::Of(files) => of_files(&files, name, input, from),
        },
        name if REWRITES.contains(&name) => {
            unless(fed || names_a_file() || operand_unread(name, rest))
        }
        name if launch::launches(name) && name != "find" || matches!(name, "eval" | "exec") => {
            let shows = rest
                .iter()
                .flat_map(|word| word.split_whitespace())
                .any(|word| shows_contents(&plain_name(word)));
            let finds = matches!(name, "fd" | "fdfind" | "xargs");
            unless(fed || shows && (names_a_file() || !finds))
        }
        _ => unless(fed),
    }
}

/// Whether `name` may be given a file the text does not name. A script holds
/// signs of its own, and `tr` takes no file.
fn operand_unread(name: &str, rest: &[&str]) -> bool {
    let scripts = match name {
        "tr" => return false,
        "awk" | "gawk" | "jq" | "mawk" | "sed" | "yq" => 1,
        _ => 0,
    };
    rest.iter()
        .filter(|word| !word.starts_with('-'))
        .skip(scripts)
        .any(|word| word.contains(['$', '`']))
}

/// What a program that prints lines of `files` prints.
fn of_files(files: &[&str], name: &str, input: &Input, from: &[PathBuf]) -> Input {
    if files.is_empty() {
        return input.clone();
    }
    let folder = |file: &str| from.iter().any(|folder| folder.join(file).is_dir());
    if files.iter().any(|file| !literal(file)) {
        return Input::Unread;
    }
    // A search names the file of each line once there are several.
    if name.ends_with("grep") || name == "rg" {
        if files.iter().any(|file| folder(file)) {
            return Input::Unseen;
        }
        if files.len() > 1 {
            return Input::Unread;
        }
    }
    let mut sources = Vec::new();
    for file in files {
        match (*file, input) {
            ("-", Input::Known(known)) => sources.extend(known.iter().cloned()),
            ("-", other) => return other.clone(),
            (file, _) => sources.push(Source::File(file.to_owned(), from.to_vec())),
        }
    }
    Input::Known(sources)
}

enum Lines<'a> {
    /// Lines of these files, or of its input when there are none.
    Of(Vec<&'a str>),
    /// The names of the files it searched.
    Names,
    Unknown,
}

/// What `name` prints with the arguments `rest`.
fn kept_lines<'a>(name: &str, rest: &[&'a str]) -> Lines<'a> {
    let search = name.ends_with("grep") || name == "rg";
    // Options that stand alone, and options that take a value.
    let (flags, values) = match name {
        "cat" => ("u", ""),
        "head" | "tail" => ("0123456789", "n"),
        "sort" => ("bdfgiMhnrRuVs", "kt"),
        "uniq" => ("diu", ""),
        "rg" => ("FNSiIsvwx", "em"),
        _ if search => ("EFGahiswvx", "em"),
        _ => ("", ""),
    };
    let (mut operands, mut pattern, mut names) = (Vec::new(), false, false);
    let mut words = rest.iter().copied();
    while let Some(word) = words.next() {
        if word == "--" {
            operands.extend(words.by_ref());
        } else if word.starts_with("--") {
            if search && (word.starts_with("--files") || word == "--null") {
                names |= word != "--null";
            } else {
                return Lines::Unknown;
            }
        } else if let Some(letters) = word.strip_prefix('-').filter(|rest| !rest.is_empty()) {
            for (at, letter) in letters.char_indices() {
                if values.contains(letter) {
                    pattern |= search && letter == 'e';
                    if at + letter.len_utf8() == letters.len() {
                        words.next();
                    }
                    break;
                }
                if search && matches!(letter, 'l' | 'L') {
                    names = true;
                } else if !(flags.contains(letter) || names && "0Zrn".contains(letter)) {
                    return Lines::Unknown;
                }
            }
        } else {
            operands.push(word);
        }
    }
    if names {
        return Lines::Names;
    }
    if search && !pattern && !operands.is_empty() {
        operands.remove(0);
    }
    // The second name `uniq` is given is the file it writes.
    if name == "uniq" && operands.len() > 1 {
        return Lines::Unknown;
    }
    Lines::Of(operands)
}

/// The text `echo` or `printf` prints for `rest`, when the words show it.
fn spelled(name: &str, rest: &[&str]) -> Option<String> {
    if name == "echo" {
        let words = rest.strip_prefix(&["-n"]).unwrap_or(rest);
        let plain = words
            .iter()
            .all(|word| literal(word) && !word.starts_with('-'));
        return plain.then(|| words.join(" "));
    }
    let (format, words) = rest.split_first()?;
    let end = match *format {
        "%s\\n" => '\n',
        "%s\\0" => '\0',
        "%s " => ' ',
        _ => {
            let text = format.replace("\\n", "\n").replace("\\0", "\0");
            let plain = literal(&text) && !text.contains('%') && !format.starts_with('-');
            return (plain && words.is_empty()).then_some(text);
        }
    };
    let mut text = String::new();
    for word in words {
        if !literal(word) {
            return None;
        }
        text.push_str(word);
        text.push(end);
    }
    Some(text)
}
