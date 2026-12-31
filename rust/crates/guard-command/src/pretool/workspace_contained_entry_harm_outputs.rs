//! The files a program would delete or write over (D5), read from its
//! arguments. `None` means which files cannot be told.

use super::super::super::started::names::{cut_short, edited_in_place};
use super::paths::unquoted;
use super::programs::git_command;
use std::path::{Path, PathBuf};

/// The operands `name` would delete or replace. Whether each exists is for
/// the caller to see, so a new target costs nothing.
pub(super) fn lost(name: &str, arguments: &[&str], folders: &[PathBuf]) -> Option<Vec<String>> {
    // Past `--` a word that starts with a dash is a name.
    let mut named = false;
    let operands: Vec<&str> = arguments
        .iter()
        .copied()
        .filter(|word| {
            let operand = named || !word.starts_with('-');
            named |= *word == "--";
            operand && *word != "--"
        })
        .collect();
    let flag = |short: char, long: &str| {
        arguments.iter().any(|word| {
            word.starts_with(long)
                || (word.starts_with('-') && !word.starts_with("--") && word.contains(short))
        })
    };
    let mut lost: Vec<&str> = Vec::new();
    match name {
        "rm" | "rmdir" | "unlink" | "shred" | "srm" | "truncate" | "wipe" => lost = operands,
        "tee" if !flag('a', "--append") => lost = operands,
        "sed" => {
            lost = edited_in_place(name, arguments).unwrap_or_default();
            lost.extend(written_by_sed(arguments));
        }
        "perl" | "ruby" => lost = edited_in_place(name, arguments).unwrap_or_default(),
        "hyperfine" => {
            for option in [
                "--export-asciidoc",
                "--export-csv",
                "--export-json",
                "--export-markdown",
                "--export-orgmode",
                "--output",
            ] {
                lost.extend(values(arguments, option, option));
            }
        }
        "script" => lost = recorded(arguments),
        "time" => lost = timed(arguments),
        "awk" | "gawk" | "mawk" | "nawk" => return super::awk::written(arguments),
        "cp" | "mv" | "ln" | "install" => return moved(name, arguments, &operands, folders),
        "dd" => lost.extend(arguments.iter().filter_map(|word| word.strip_prefix("of="))),
        "find" if arguments.contains(&"-delete") => return None,
        "find" => {
            let outputs = ["-fls", "-fprint", "-fprint0", "-fprintf"];
            lost.extend(
                arguments
                    .windows(2)
                    .filter(|pair| outputs.contains(&pair[0]))
                    .map(|pair| pair[1]),
            );
        }
        "rsync"
            if arguments
                .iter()
                .any(|word| word.starts_with("--del") || word.starts_with("--remove-s")) =>
        {
            return None
        }
        "rsync" => return copied(&operands, folders),
        "patch" => return None,
        "sort" | "shuf" | "iconv" => lost = values(arguments, "-o", "--output"),
        "xxd" => lost.extend(xxd_target(arguments)),
        name if super::archives::archives(name) => {
            return super::archives::lost(name, arguments, &operands, folders)
        }
        "git" => {
            let (verb, rest) = git_command(arguments)?;
            match verb {
                "archive" | "diff" | "diff-files" | "diff-index" | "diff-tree" | "log"
                | "range-diff" | "reflog" | "show" | "stash" | "whatchanged" => {
                    lost = values(rest, "-o", "--output");
                    // A history read prints only into a file that is not there
                    // yet. An ignored one may hold the only copy of its text.
                    let there = |file: &&str| {
                        folders
                            .iter()
                            .any(|folder| folder.join(unquoted(file)).symlink_metadata().is_ok())
                    };
                    let led = |file: &&str| {
                        folders
                            .iter()
                            .any(|folder| led_elsewhere(folder, unquoted(file)))
                    };
                    let prints = matches!(verb, "diff" | "log" | "show");
                    if prints && lost.iter().any(|file| there(file) || led(file)) {
                        return None;
                    }
                }
                "bundle" if rest.first() == Some(&"create") => {
                    lost.extend(rest.iter().skip(1).find(|word| !word.starts_with('-')));
                }
                "format-patch" => {
                    let into = values(rest, "-o", "--output-directory");
                    let into = into.first().copied().unwrap_or(".");
                    let patches = folders.iter().any(|folder| {
                        folder.join(unquoted(into)).read_dir().is_ok_and(|entries| {
                            entries.flatten().any(|entry| {
                                entry.path().extension().is_some_and(|kind| kind == "patch")
                            })
                        })
                    });
                    if patches {
                        return None;
                    }
                }
                _ => {}
            }
        }
        _ => {}
    }
    Some(lost.into_iter().map(str::to_owned).collect())
}

/// Whether a folder on the way from `folder` to `file` is a link, or the file
/// lands among Git's own records. The name does not show where that writes.
fn led_elsewhere(folder: &Path, file: &str) -> bool {
    let target = folder.join(file);
    let mut above = target.ancestors().skip(1);
    above
        .by_ref()
        .take_while(|at| *at != folder && at.starts_with(folder))
        .any(Path::is_symlink)
        || target
            .parent()
            .and_then(|parent| parent.canonicalize().ok())
            .is_some_and(|parent| parent.iter().any(|part| part.eq_ignore_ascii_case(".git")))
}

/// The files `rsync` would write over. A folder's contents merged into one
/// that holds files cannot be listed.
fn copied(operands: &[&str], folders: &[PathBuf]) -> Option<Vec<String>> {
    let Some((target, sources)) = operands.split_last() else {
        return Some(Vec::new());
    };
    let merges = sources.iter().any(|source| unquoted(source).ends_with('/'));
    let holds_files = folders.iter().any(|folder| {
        folder
            .join(unquoted(target))
            .read_dir()
            .is_ok_and(|mut entries| entries.next().is_some())
    });
    if merges && holds_files {
        return None;
    }
    if merges {
        return Some(Vec::new());
    }
    moved("cp", &[], operands, folders)
}

/// The files the `w` and `W` commands or the `w` flag of a `sed` script write.
/// The name runs to the end of the line, so a `}` or `;` and spaces at its end
/// are part of it. The shorter readings count as well. A pattern can hold text
/// that looks like a write, so each later one on the line is read too.
fn written_by_sed<'a>(arguments: &[&'a str]) -> Vec<&'a str> {
    static WRITE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r#"(?:^['"]?|[;{}\n]\s*|[0-9$!]|[/|#,@:%~][0-9gpIiMm]*)[wW]\s+(?P<file>[^'"\n]+)"#,
        )
        .expect("static pattern")
    });
    let mut names = Vec::new();
    for word in arguments {
        let mut from = 0;
        while let Some(file) = WRITE
            .captures_at(word, from)
            .and_then(|found| found.name("file"))
        {
            let whole = file.as_str();
            let short = whole.split([';', '}']).next().unwrap_or(whole);
            for name in [short.trim(), whole.trim(), whole] {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
            from = file.start();
        }
    }
    names
}

/// The files `script` records into: its first operand, `typescript` without
/// one, and those of its log options. With `-a` it only adds to them.
fn recorded<'a>(arguments: &[&'a str]) -> Vec<&'a str> {
    const FILES: &str = "BIOT";
    let (mut files, mut target) = (Vec::new(), None);
    let mut words = arguments.iter().copied().peekable();
    while let Some(word) = words.next() {
        if word.starts_with("--") {
            if cut_short(word, "--append") {
                return Vec::new();
            }
            let logs = word.starts_with("--log-");
            let takes = logs
                || ["--command", "--echo", "--output-limit"]
                    .iter()
                    .any(|long| cut_short(word, long));
            let value = match word.split_once('=') {
                Some((_, value)) => Some(value),
                None if takes => words.next(),
                None => None,
            };
            files.extend(value.filter(|_| logs));
        } else if let Some(cluster) = word.strip_prefix('-').filter(|rest| !rest.is_empty()) {
            for (at, letter) in cluster.char_indices() {
                if letter == 'a' {
                    return Vec::new();
                }
                let attached = &cluster[at + 1..];
                // `-t` takes a number on a Mac, and only an attached file elsewhere.
                if letter == 't' {
                    if attached.is_empty() {
                        words.next_if(|next| next.bytes().all(|byte| byte.is_ascii_digit()));
                    } else {
                        files.push(attached.trim_start_matches('='));
                    }
                    break;
                }
                if FILES.contains(letter) || "Ecmo".contains(letter) {
                    let value = Some(attached).filter(|value| !value.is_empty());
                    let value = value.or_else(|| words.next());
                    files.extend(value.filter(|_| FILES.contains(letter)));
                    break;
                }
            }
        } else {
            // What follows is the command, on a Mac.
            target = Some(word);
            break;
        }
    }
    files.push(target.unwrap_or("typescript"));
    files
}

/// The file `time -o` writes, read up to the command it times.
fn timed<'a>(arguments: &[&'a str]) -> Vec<&'a str> {
    let mut files = Vec::new();
    let mut words = arguments.iter().copied();
    while let Some(word) = words.next().filter(|word| word.starts_with('-')) {
        if cut_short(word, "--append") {
            return Vec::new();
        }
        if cut_short(word, "--output") {
            let value = word.split_once('=').map(|(_, value)| value);
            files.extend(value.or_else(|| words.next()));
        } else if cut_short(word, "--format") {
            if !word.contains('=') {
                words.next();
            }
        } else if !word.starts_with("--") {
            let letters = &word[1..];
            let Some(at) = letters.find(['a', 'f', 'o']) else {
                continue;
            };
            if letters[at..].starts_with('a') {
                return Vec::new();
            }
            let attached = Some(&letters[at + 1..]).filter(|value| !value.is_empty());
            let value = attached.or_else(|| words.next());
            files.extend(value.filter(|_| letters[at..].starts_with('o')));
        }
    }
    files
}

/// The values of an output option, separate, attached or after `=`.
pub(super) fn values<'a>(arguments: &[&'a str], short: &str, long: &str) -> Vec<&'a str> {
    let mut found = Vec::new();
    for (at, word) in arguments.iter().enumerate() {
        if *word == short || *word == long {
            found.extend(arguments.get(at + 1).copied());
        } else if cut_short(word, long) {
            match word.split_once('=') {
                Some((_, value)) => found.push(value),
                None => found.extend(arguments.get(at + 1).copied()),
            }
        } else if let Some(value) = word.strip_prefix(short).filter(|_| !word.starts_with("--")) {
            found.push(value);
        }
    }
    found
}

/// The second operand of `xxd`, which it writes.
fn xxd_target<'a>(arguments: &[&'a str]) -> Option<&'a str> {
    const TAKES_VALUE: [&str; 11] = [
        "-c",
        "-cols",
        "-l",
        "-len",
        "-s",
        "-seek",
        "-g",
        "-groupsize",
        "-o",
        "-n",
        "-R",
    ];
    let mut operands = Vec::new();
    let mut words = arguments.iter().copied();
    while let Some(word) = words.next() {
        if TAKES_VALUE.contains(&word) {
            words.next();
        } else if !word.starts_with('-') {
            operands.push(word);
        }
    }
    operands.get(1).copied()
}

fn moved(
    name: &str,
    arguments: &[&str],
    operands: &[&str],
    folders: &[PathBuf],
) -> Option<Vec<String>> {
    let into_option = arguments.iter().any(|word| {
        cut_short(word, "--target-directory")
            || (word.starts_with('-') && !word.starts_with("--") && word.contains('t'))
    });
    if into_option {
        return None;
    }
    let Some((target, sources)) = operands.split_last() else {
        return Some(Vec::new());
    };
    let mut lost = Vec::new();
    if name == "mv" {
        lost.extend(sources.iter().map(|word| (*word).to_owned()));
    }
    // A target spelled with a slash at its end can only be a folder.
    let directory = unquoted(target).ends_with('/')
        || folders
            .iter()
            .any(|folder| folder.join(unquoted(target)).is_dir());
    for source in sources {
        let kept = source
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or(source);
        lost.push(if directory {
            format!("{}/{kept}", target.trim_end_matches('/'))
        } else {
            (*target).to_owned()
        });
    }
    Some(lost)
}
