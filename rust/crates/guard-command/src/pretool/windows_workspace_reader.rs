//! Read-only search and listing steps in a Windows workspace chain.
//!
//! macOS and Linux run `grep`, `find`, `sed -n` and the like inside the shell
//! sandbox, where a recursive search cannot read a credential file. On
//! Windows no program is started for them: Guard's own runtime reads the
//! workspace in place and prints what the tool would. It stays inside the
//! root, follows no link, refuses a file with a second hard link, and treats
//! Git metadata and credential files as absent, so a search answers as it
//! would in the sandbox copy.
//!
//! The grammar here admits only the tools and options that reader
//! implements: a path is relative and stays inside the root, an option is
//! one the reader knows, and `find -exec` and `xargs` name only readers. The
//! runtime holds a stage to the same grammar again before it reads anything.
use super::{Program, Run, Stderr};
use crate::pretool::sink_peel::{filter_chain, operator, python_resolved, stderr_redirect, Token};
use std::path::{Component, Path};

/// The most stages a reader pipeline may hold before its output filter.
const MAX_STAGES: usize = 4;

/// The programs a reader stage may start, by the name Git for Windows'
/// `usr\bin` gives them.
pub const READER_TOOLS: [&str; 15] = [
    "basename", "cat", "dirname", "echo", "find", "grep", "head", "ls", "nl", "rg", "sed", "sort",
    "tail", "uniq", "wc",
];

/// Whether `first` starts a reader pipeline this module plans.
pub(super) fn starts_reader(first: &str) -> bool {
    matches!(
        first,
        "find"
            | "grep"
            | "rg"
            | "sed"
            | "wc"
            | "head"
            | "tail"
            | "nl"
            | "cat"
            | "sort"
            | "uniq"
            | "ls"
    )
}

/// A reader pipeline run on the private copy, with any bounded output filter
/// after it applied by the sink, or `None` for any other shape.
pub(super) fn reader(tokens: &[Token], current: &Path, root: &Path) -> Option<Run> {
    reader_at(tokens, current, depth_below(current, root)?)
}

/// Whether [`reader`] could plan `tokens` from some directory: its grammar is
/// held as written, with any relative path taken as inside the copy. A
/// pipeline [`reader`] plans always passes, so a reader this refuses is never
/// planned into the sandbox.
pub(super) fn may_plan(tokens: &[Token]) -> bool {
    reader_at(tokens, Path::new("."), usize::MAX / 2).is_some()
}

fn reader_at(tokens: &[Token], current: &Path, depth: usize) -> Option<Run> {
    let mut groups: Vec<&[Token]> = Vec::new();
    let mut start = 0;
    for (index, token) in tokens.iter().enumerate() {
        if operator(token) == Some("|") {
            groups.push(&tokens[start..index]);
            start = index + 1;
        }
    }
    groups.push(&tokens[start..]);
    let (first, rest) = groups.split_first()?;
    let (first, redirect) = stderr_redirect(first);
    let stderr = match redirect {
        Some("2>/dev/null") => Stderr::Discard,
        Some("2>&1") => Stderr::Merge,
        _ => Stderr::Keep,
    };
    let mut stages = vec![plain_words(first)?];
    // Stages up to the last `xargs` run on the copy; what follows is an
    // output filter the sink applies to the captured text.
    let last_xargs = rest
        .iter()
        .rposition(|group| plain_words(group).is_some_and(|words| words[0] == "xargs"));
    let (piped, filters) = match last_xargs {
        Some(index) => rest.split_at(index + 1),
        None => rest.split_at(0),
    };
    // The shell sends a merged stderr down the pipe to the next stage. The
    // reader applies a merge only to the captured text after its last stage,
    // so a merge is admitted only where that is the next stage.
    if stderr == Stderr::Merge && !piped.is_empty() {
        return None;
    }
    for group in piped {
        stages.push(plain_words(group)?);
    }
    if stages.len() > MAX_STAGES || !admits(&stages, |word| inside_or_pattern(word, depth)) {
        return None;
    }
    let output = if filters.is_empty() {
        None
    } else {
        let joined: Vec<Token> = filters
            .iter()
            .enumerate()
            .flat_map(|(index, group)| {
                let pipe = (index > 0).then(|| ("|".to_owned(), true));
                pipe.into_iter().chain(group.iter().cloned())
            })
            .collect();
        let chain = filter_chain(&joined).ok()?;
        Some(super::run_step::output(chain, stderr == Stderr::Merge))
    };
    Some(Run {
        cwd: python_resolved(current, current.to_path_buf()),
        program: Program::Reader { stages },
        arguments: Vec::new(),
        stderr: if output.is_some() && stderr == Stderr::Merge {
            Stderr::Keep
        } else {
            stderr
        },
        output,
        redirect: None,
    })
}

/// The words of one stage, or `None` when it holds an operator or a word the
/// GNU runtime would not receive byte for byte.
fn plain_words(tokens: &[Token]) -> Option<Vec<String>> {
    if tokens.is_empty() || tokens.iter().any(|token| token.1) {
        return None;
    }
    let words: Vec<String> = tokens.iter().map(|token| token.0.clone()).collect();
    words.iter().all(|word| carried(word)).then_some(words)
}

/// A word the Windows command line hands an MSYS program unchanged: no quote
/// it would read as quoting, no control character, no trailing backslash
/// that would escape the closing quote, no leading `@` it would read as a
/// file of more words, and not the bare `|` the plan separates stages with.
pub fn carried(word: &str) -> bool {
    !word.is_empty()
        && word != "|"
        && !word.starts_with('@')
        && !word.ends_with('\\')
        && !word
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\'' | '`'))
}

/// How many directories `current` lies below `root`.
fn depth_below(current: &Path, root: &Path) -> Option<usize> {
    let inside = current.strip_prefix(root).ok()?;
    inside
        .components()
        .all(|part| matches!(part, Component::Normal(_)))
        .then(|| inside.components().count())
}

/// Whether `word`, a path relative to a directory `depth` levels inside the
/// copy, names a place inside it.
pub fn inside(word: &str, depth: usize) -> bool {
    if word.starts_with(['/', '-', '~'])
        || word.contains(['\\', ':', '*', '?'])
        || word.starts_with('[')
    {
        return false;
    }
    let mut level = depth;
    for part in word.split('/') {
        match part {
            "" | "." => {}
            ".." => match level.checked_sub(1) {
                Some(up) => level = up,
                None => return false,
            },
            _ => level += 1,
        }
    }
    true
}

/// [`inside`], or a pattern such as `handlers_*.ts` with `*` or `?` only in
/// its last part. The reader takes such a word as the literal name the shell
/// hands over when the pattern matches nothing, and no Windows file name
/// holds `*` or `?`, so it names a missing file and reads nothing. The
/// planner admits an unquoted pattern only once it has seen it match nothing.
pub fn inside_or_pattern(word: &str, depth: usize) -> bool {
    let (directory, last) = word.rsplit_once('/').unwrap_or(("", word));
    if inside(word, depth) {
        return true;
    }
    !directory.contains(['*', '?'])
        && last.contains(['*', '?'])
        && !last.contains(['[', ']'])
        && inside(&word.replace(['*', '?'], "x"), depth)
}

/// Whether every stage of a reader pipeline keeps to the read-only grammar,
/// with `path` judging each word that names a file. Shared with the runtime,
/// which checks a plan again before it starts anything.
pub fn admits(stages: &[Vec<String>], path: impl Fn(&str) -> bool) -> bool {
    let Some((first, rest)) = stages.split_first() else {
        return false;
    };
    if !source(first, &path) {
        return false;
    }
    // `xargs` turns the text before it into file names, so that text must be
    // names a search printed, narrowed only by line filters.
    let mut names = lists_names(first);
    for stage in rest {
        let Some((program, words)) = stage.split_first() else {
            return false;
        };
        let admitted = match program.as_str() {
            "xargs" => {
                let admitted = names && xargs(words);
                names = false;
                admitted
            }
            "head" | "tail" => head_tail(words, &|_| false),
            "sort" => sort(words, &|_| false),
            "uniq" => uniq(words, &|_| false),
            "grep" => grep(words, &|_| false, false).is_some_and(|files| !files),
            _ => false,
        };
        if !admitted {
            return false;
        }
    }
    true
}

/// The first stage: a reader that names its own files.
fn source(stage: &[String], path: &impl Fn(&str) -> bool) -> bool {
    let Some((program, words)) = stage.split_first() else {
        return false;
    };
    match program.as_str() {
        "find" => find(words, path),
        "grep" => grep(words, path, true).is_some(),
        "rg" => rg(words, path),
        "sed" => sed(words, path),
        "wc" => flags_then_files(words, &["-l", "-w", "-c"], path),
        "cat" => flags_then_files(words, &["-n"], path),
        "nl" => flags_then_files(words, &[], path),
        "head" | "tail" => head_tail(words, path),
        "sort" => sort(words, path),
        "uniq" => uniq(words, path),
        "ls" => ls(words, path),
        _ => false,
    }
}

/// `ls` with the name-only flags, naming entries inside the root.
fn ls(words: &[String], path: &impl Fn(&str) -> bool) -> bool {
    const SHORT: &str = "1aA";
    let mut operands = false;
    for word in words {
        if !operands && word.starts_with('-') && word.len() > 1 {
            if !word[1..].chars().all(|c| SHORT.contains(c)) {
                return false;
            }
        } else {
            operands = true;
            if !path(word) {
                return false;
            }
        }
    }
    true
}

/// Whether a first stage prints only names of files it found. Options are
/// read as the program reads them: the word after `-e` is a pattern, not a
/// flag, and `--` ends the options.
fn lists_names(stage: &[String]) -> bool {
    let Some((program, words)) = stage.split_first() else {
        return false;
    };
    if program == "find" {
        return !words.iter().any(|word| word == "-exec");
    }
    if program != "grep" && program != "rg" {
        return false;
    }
    let mut lists = false;
    let mut iter = words.iter();
    while let Some(word) = iter.next() {
        match word.as_str() {
            "--" => break,
            "-e" | "--regexp" | "-m" | "--max-count" | "-g" | "--glob" => {
                iter.next();
            }
            "--files-with-matches" => lists = true,
            "--files-without-match" if program == "grep" => lists = true,
            "--files" if program == "rg" => lists = true,
            flag if flag.starts_with('-') && !flag.starts_with("--") && flag.len() > 1 => {
                let letters = &flag[1..];
                lists |= letters.contains('l') || (program == "grep" && letters.contains('L'));
            }
            _ => {}
        }
    }
    lists
}

fn number(word: &str) -> bool {
    !word.is_empty() && word.len() <= 9 && word.bytes().all(|byte| byte.is_ascii_digit())
}

/// Known flags, then file operands only.
fn flags_then_files(words: &[String], flags: &[&str], path: &impl Fn(&str) -> bool) -> bool {
    let mut operands = false;
    for word in words {
        if !operands && word.starts_with('-') {
            if !flags.contains(&word.as_str()) {
                return false;
            }
        } else {
            operands = true;
            if !path(word) {
                return false;
            }
        }
    }
    true
}

fn head_tail(words: &[String], path: &impl Fn(&str) -> bool) -> bool {
    let mut iter = words.iter().peekable();
    let mut rest = Vec::new();
    while let Some(word) = iter.next() {
        match word.as_str() {
            "-n" | "-c" => {
                if !iter.next().is_some_and(|count| number(count)) {
                    return false;
                }
            }
            flag if flag.starts_with('-') => {
                if !number(&flag[1..]) && !flag.strip_prefix("-n").is_some_and(number) {
                    return false;
                }
            }
            _ => rest.push(word.clone()),
        }
    }
    rest.iter().all(|word| path(word))
}

fn sort(words: &[String], path: &impl Fn(&str) -> bool) -> bool {
    for word in words {
        match word.as_str() {
            flag if flag.starts_with('-') => {
                if flag.len() < 2 || !flag[1..].chars().all(|c| "nruf".contains(c)) {
                    return false;
                }
            }
            file => {
                if !path(file) {
                    return false;
                }
            }
        }
    }
    true
}

/// `uniq [flags] [input]`: a second operand would be a file it writes.
fn uniq(words: &[String], path: &impl Fn(&str) -> bool) -> bool {
    let mut files = 0;
    for word in words {
        match word.as_str() {
            "-c" | "-d" | "-u" | "-i" => {}
            flag if flag.starts_with('-') => return false,
            file => {
                files += 1;
                if files > 1 || !path(file) {
                    return false;
                }
            }
        }
    }
    true
}

/// `sed -n` with line-printing scripts only: no `w`, `e` or `s` command.
fn sed(words: &[String], path: &impl Fn(&str) -> bool) -> bool {
    let printing = |script: &str| {
        let Some(range) = script.strip_suffix('p') else {
            return false;
        };
        range.split(',').all(|part| part == "$" || number(part)) && range.split(',').count() <= 2
    };
    let mut quiet = false;
    let mut script = false;
    let mut iter = words.iter();
    while let Some(word) = iter.next() {
        match word.as_str() {
            "-n" => quiet = true,
            "-e" => {
                if !iter.next().is_some_and(|text| printing(text)) {
                    return false;
                }
                script = true;
            }
            flag if flag.starts_with('-') => return false,
            text if !script => {
                if !printing(text) {
                    return false;
                }
                script = true;
            }
            file => {
                if !path(file) {
                    return false;
                }
            }
        }
    }
    quiet && script
}

/// `grep`: known read flags, a pattern and files. `Some(true)` when it names
/// files of its own (or searches recursively), `Some(false)` when it reads
/// only its input.
fn grep(words: &[String], path: &impl Fn(&str) -> bool, first: bool) -> Option<bool> {
    const SHORT: &str = "nlLirchHwxvosqEFI";
    let mut pattern = false;
    let mut recursive = false;
    let mut files = false;
    let mut ended = false;
    let mut iter = words.iter();
    while let Some(word) = iter.next() {
        if ended {
            if !pattern {
                pattern = true;
            } else if !path(word) {
                return None;
            } else {
                files = true;
            }
            continue;
        }
        if let Some(value) = word
            .strip_prefix("--include=")
            .or_else(|| word.strip_prefix("--exclude="))
            .or_else(|| word.strip_prefix("--exclude-dir="))
        {
            if value.is_empty() {
                return None;
            }
            continue;
        }
        match word.as_str() {
            "-e" => {
                iter.next()?;
                pattern = true;
            }
            "-m" => {
                if !iter.next().is_some_and(|count| number(count)) {
                    return None;
                }
            }
            "--" => ended = true,
            flag if flag.starts_with("--") => return None,
            flag if flag.starts_with('-') && flag.len() > 1 => {
                if !flag[1..].chars().all(|c| SHORT.contains(c)) {
                    return None;
                }
                recursive |= flag.contains('r');
            }
            _ if !pattern => pattern = true,
            file => {
                if !path(file) {
                    return None;
                }
                files = true;
            }
        }
    }
    if !pattern || (!first && (files || recursive)) {
        return None;
    }
    Some(files || recursive)
}

/// `rg`: known read flags only. `--pre`, archive search and ignore files
/// named outside the defaults are refused, since they start programs or read
/// a file the grammar does not hold.
fn rg(words: &[String], path: &impl Fn(&str) -> bool) -> bool {
    const SHORT: &str = "nliSwcFHNua";
    let files = words.iter().any(|word| word == "--files");
    let mut pattern = files;
    let mut iter = words.iter();
    while let Some(word) = iter.next() {
        if word
            .strip_prefix("--glob=")
            .is_some_and(|glob| !glob.is_empty())
        {
            continue;
        }
        match word.as_str() {
            "--files"
            | "--hidden"
            | "--no-ignore"
            | "--no-heading"
            | "--with-filename"
            | "--line-number"
            | "--ignore-case"
            | "--smart-case"
            | "--fixed-strings"
            | "--files-with-matches"
            | "--count"
            | "--word-regexp" => {}
            "-g" | "--glob" => {
                if iter.next().is_none() {
                    return false;
                }
            }
            "-e" | "--regexp" => {
                if iter.next().is_none() {
                    return false;
                }
                pattern = true;
            }
            "-m" | "--max-count" => {
                if !iter.next().is_some_and(|count| number(count)) {
                    return false;
                }
            }
            flag if flag.starts_with("--") => return false,
            flag if flag.starts_with('-') && flag.len() > 1 => {
                if !flag[1..].chars().all(|c| SHORT.contains(c)) {
                    return false;
                }
            }
            _ if !pattern => pattern = true,
            file => {
                if !path(file) {
                    return false;
                }
            }
        }
    }
    pattern
}

/// `find` with start paths inside the copy, tests that only read, and an
/// `-exec` that runs a reader on what it found.
fn find(words: &[String], path: &impl Fn(&str) -> bool) -> bool {
    let start = words
        .iter()
        .position(|word| word.starts_with('-') || word == "(" || word == "!")
        .unwrap_or(words.len());
    if !words[..start].iter().all(|word| path(word)) {
        return false;
    }
    let mut iter = words[start..].iter();
    while let Some(word) = iter.next() {
        match word.as_str() {
            "(" | ")" | "!" | "-not" | "-o" | "-or" | "-a" | "-and" | "-print" | "-empty" => {}
            "-maxdepth" | "-mindepth" => {
                if !iter.next().is_some_and(|depth| number(depth)) {
                    return false;
                }
            }
            "-type" => {
                if !iter
                    .next()
                    .is_some_and(|kind| matches!(kind.as_str(), "f" | "d"))
                {
                    return false;
                }
            }
            "-name" | "-iname" | "-path" | "-ipath" => {
                if iter.next().is_none() {
                    return false;
                }
            }
            "-exec" => {
                let mut command = Vec::new();
                let mut ended = false;
                for part in iter.by_ref() {
                    if part == ";"
                        || (part == "+" && command.last().is_some_and(|last| last == "{}"))
                    {
                        ended = true;
                        break;
                    }
                    command.push(part.clone());
                }
                if !ended || !exec(&command) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

/// The program `find -exec` starts on each name: a reader whose only file
/// words are the `{}` find fills in.
fn exec(command: &[String]) -> bool {
    let Some((program, words)) = command.split_first() else {
        return false;
    };
    let named = |word: &str| word == "{}";
    match program.as_str() {
        "basename" | "dirname" => words.len() == 1 && words[0] == "{}",
        "echo" => words.iter().all(|word| !word.starts_with('-')),
        "grep" => grep(words, &named, true).is_some(),
        "wc" => flags_then_files(words, &["-l", "-w", "-c"], &named),
        "head" | "tail" => head_tail(words, &named),
        "cat" => flags_then_files(words, &[], &named),
        _ => false,
    }
}

/// `xargs [-r] [-n N] <reader>`: the reader reads the names it is handed.
fn xargs(words: &[String]) -> bool {
    let mut index = 0;
    while let Some(word) = words.get(index) {
        match word.as_str() {
            "-r" | "--no-run-if-empty" => index += 1,
            "-n" if words.get(index + 1).is_some_and(|count| number(count)) => index += 2,
            _ => break,
        }
    }
    let Some((program, rest)) = words[index..].split_first() else {
        return false;
    };
    let none = |_: &str| false;
    match program.as_str() {
        "grep" => grep(rest, &none, true).is_some_and(|files| !files),
        "rg" => rg(rest, &none),
        "wc" => flags_then_files(rest, &["-l", "-w", "-c"], &none),
        "head" | "tail" => head_tail(rest, &none),
        "cat" => flags_then_files(rest, &["-n"], &none),
        _ => false,
    }
}
