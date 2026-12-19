//! Git commands that print nothing but commit hashes, one to a line.
//!
//! `git log --format=%h --grep='parser'`, `git rev-list --max-parents=0 HEAD`
//! and `git log --format=%h -S'limit' | tail -1` print hashes whatever the
//! repository holds, so a command that reads what they print is known but for
//! the digits. Only options that choose or order commits are read. One that
//! adds text to a line (`--graph`, `--parents`, `--objects`, a second format
//! field), a command that opens a file for output, and any word the shell
//! would still expand are not a listing of commits.

/// What a commit listing prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CommitListing {
    /// One hash or nothing.
    One,
    /// Any number of hashes.
    Several,
}

/// Options that choose or order commits and take no value.
const SELECTORS: &[&str] = &[
    "--all",
    "--all-match",
    "--ancestry-path",
    "--author-date-order",
    "--branches",
    "--date-order",
    "--extended-regexp",
    "--first-parent",
    "--fixed-strings",
    "--full-history",
    "--invert-grep",
    "--merges",
    "--no-merges",
    "--regexp-ignore-case",
    "--remotes",
    "--reverse",
    "--tags",
    "--topo-order",
    "-E",
    "-F",
    "-i",
];

/// Options whose value is text Git compares with a commit.
const VALUED: &[&str] = &[
    "--abbrev",
    "--after",
    "--author",
    "--before",
    "--committer",
    "--grep",
    "--max-parents",
    "--min-parents",
    "--since",
    "--skip",
    "--until",
];

/// Reads `text` as a commit listing, with at most filters that drop or
/// reorder whole lines after it.
pub(crate) fn commit_listing(text: &str) -> Option<CommitListing> {
    let mut stages = stages(text)?.into_iter();
    let mut one = git(&stages.next()?)?;
    for stage in stages {
        one |= line_filter(&stage)?;
    }
    Some(if one {
        CommitListing::One
    } else {
        CommitListing::Several
    })
}

/// The words of each pipeline stage with their quotes removed; `None` when
/// the shell would expand, redirect or chain anything but the quiet
/// `2>/dev/null`.
pub(crate) fn stages(text: &str) -> Option<Vec<Vec<String>>> {
    let mut stages = vec![Vec::new()];
    let mut word: Option<String> = None;
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        match character {
            ' ' | '\t' => stages.last_mut()?.extend(word.take()),
            '|' => {
                stages.last_mut()?.extend(word.take());
                stages.push(Vec::new());
            }
            '\'' | '"' => {
                let word = word.get_or_insert_with(String::new);
                loop {
                    let inner = characters.next()?;
                    if inner == character {
                        break;
                    }
                    if !(inner == ' ' || inner.is_ascii_graphic())
                        || (character == '"' && matches!(inner, '$' | '`' | '\\' | '!'))
                    {
                        return None;
                    }
                    word.push(inner);
                }
            }
            '>' => word.get_or_insert_with(String::new).push(character),
            _ if character.is_ascii_alphanumeric()
                || matches!(
                    character,
                    '-' | '_' | '.' | '/' | ':' | '=' | '%' | '~' | '^' | '@' | ',' | '+'
                ) =>
            {
                word.get_or_insert_with(String::new).push(character);
            }
            _ => return None,
        }
    }
    stages.last_mut()?.extend(word);
    for stage in &mut stages {
        if stage.last().is_some_and(|word| word == "2>/dev/null") {
            stage.pop();
        }
        // `HEAD2>/dev/null` and `2>/dev/nullx` still contain `>`. The shell
        // discards the listing or writes a different file, so neither word
        // is the quiet suffix popped above.
        if stage.iter().any(|word| word.contains('>')) || stage.is_empty() {
            return None;
        }
    }
    Some(stages)
}

/// Whether the Git stage prints at most one hash; `None` when it can print
/// anything but hashes.
fn git(words: &[String]) -> Option<bool> {
    let mut words = words.iter().map(String::as_str);
    if words.next()? != "git" {
        return None;
    }
    let mut command = words.next()?;
    if command == "-C" {
        words.next().filter(|folder| !folder.starts_with('-'))?;
        command = words.next()?;
    }
    let log = match command {
        "log" => true,
        "rev-list" => false,
        _ => return None,
    };
    let (mut count, mut formatted, mut paths) = (None, false, false);
    while let Some(word) = words.next() {
        if paths {
            if word.starts_with('-') {
                return None;
            }
            continue;
        }
        if word == "--" {
            paths = true;
        } else if !word.starts_with('-') {
            if word.starts_with('/') || word.is_empty() {
                return None;
            }
        } else if matches!(word, "-n" | "--max-count") {
            count = Some(number(words.next()?)?);
        } else if let Some(limit) = word
            .strip_prefix("--max-count=")
            .or_else(|| word.strip_prefix("-n"))
            .or_else(|| word.strip_prefix('-').filter(|rest| digits(rest)))
        {
            count = Some(number(limit)?);
        } else if log && hash_format(word) {
            if std::mem::replace(&mut formatted, true) {
                return None;
            }
        } else if SELECTORS.contains(&word)
            || (!log && word == "--abbrev-commit")
            || word
                .split_once('=')
                .is_some_and(|(option, _)| VALUED.contains(&option))
            || (log && (glued(word, "-S") || glued(word, "-G") || word == "--pickaxe-regex"))
            || (log && word.starts_with("--diff-filter="))
        {
        } else if matches!(
            word,
            "--since" | "--after" | "--until" | "--before" | "--author" | "--grep"
        ) || (log && matches!(word, "-S" | "-G"))
        {
            words.next()?;
        } else {
            return None;
        }
    }
    (formatted == log).then_some(count == Some(1))
}

/// `-Stext`: the searched text in the option's own word.
fn glued(word: &str, option: &str) -> bool {
    word.strip_prefix(option)
        .is_some_and(|text| !text.is_empty())
}

/// Whether a filter that only drops or reorders lines leaves at most one.
pub(crate) fn line_filter(words: &[String]) -> Option<bool> {
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let (program, arguments) = words.split_first()?;
    let limit = match (*program, arguments) {
        ("head" | "tail", []) | ("tail", ["-r"]) => return Some(false),
        ("head" | "tail", ["-n", limit]) => limit,
        ("head" | "tail", [limit]) => limit
            .strip_prefix("--lines=")
            .or_else(|| limit.strip_prefix("-n"))
            .or_else(|| limit.strip_prefix('-'))?,
        ("sort", [] | ["-u" | "-r" | "-V" | "-rV" | "-Vr"]) | ("uniq" | "tac" | "cat", []) => {
            return Some(false)
        }
        _ => return None,
    };
    digits(limit).then_some(limit == "1")
}

/// `%h` or `%H` as the whole of a log line.
pub(super) fn hash_format(option: &str) -> bool {
    let Some(value) = option
        .strip_prefix("--format=")
        .or_else(|| option.strip_prefix("--pretty="))
    else {
        return false;
    };
    let value = value
        .strip_prefix("format:")
        .or_else(|| value.strip_prefix("tformat:"))
        .unwrap_or(value);
    matches!(value, "%h" | "%H")
}

fn number(text: &str) -> Option<u32> {
    digits(text).then(|| text.parse().ok()).flatten()
}

fn digits(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|character| character.is_ascii_digit())
}

#[cfg(test)]
#[path = "chain_literals_git_listing_tests.rs"]
mod tests;
