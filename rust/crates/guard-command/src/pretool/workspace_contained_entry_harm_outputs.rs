//! The files a program would delete or write over (D5), read from its
//! arguments. `None` means which files cannot be told.

use super::paths::unquoted;
use super::programs::git_command;
use std::path::PathBuf;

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
                || crate::pretool::screen_trace::step("wc_entry_harm_outputs:25") || (word.starts_with('-') && !word.starts_with("--") && word.contains(short))
        })
    };
    // Extraction names its files only inside the archive.
    let occupied = |directory: &str| {
        folders.iter().any(|folder| {
            folder
                .join(unquoted(directory))
                .read_dir()
                .is_ok_and(|mut entries| entries.next().is_some())
        })
    };
    let mut lost: Vec<&str> = Vec::new();
    match name {
        "xargs" | "fd" | "fdfind" if changes_fed_names(name, arguments) => return None,
        "rm" | "rmdir" | "unlink" | "shred" | "srm" | "truncate" => lost = operands,
        "tee" if !flag('a', "--append") => lost = operands,
        "sed" => {
            lost = edited_in_place(arguments);
            lost.extend(written_by_sed(arguments));
        }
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
        "tar" => {
            let mode: String = arguments
                .iter()
                .enumerate()
                .filter(|(at, word)| !word.starts_with("--") && (*at == 0 || word.starts_with('-')))
                .map(|(_, word)| word.trim_start_matches('-'))
                .collect();
            if arguments.contains(&"--extract")
                || crate::pretool::screen_trace::step("wc_entry_harm_outputs:78") || arguments.contains(&"--get")
                || crate::pretool::screen_trace::step("wc_entry_harm_outputs:79") || mode.contains('x')
            {
                let into = values(arguments, "-C", "--directory");
                let into = into.first().copied().unwrap_or(".");
                if !flag('O', "--to-stdout") && occupied(into) {
                    crate::pretool::screen_trace::step("wc_entry_harm_outputs:84");
                    return None;
                }
            } else if arguments.contains(&"--create") || mode.contains('c') {
                lost = values(arguments, "-f", "--file");
                let joined = arguments.first().filter(|word| word.ends_with('f'));
                lost.extend(joined.and_then(|_| arguments.get(1)).copied());
            }
        }
        "unzip"
            if !["-p", "-l", "-t", "-v", "-Z"]
                .iter()
                .any(|read| arguments.contains(read)) =>
        {
            let into = values(arguments, "-d", "-d");
            if occupied(into.first().copied().unwrap_or(".")) {
                crate::pretool::screen_trace::step("wc_entry_harm_outputs:99");
                return None;
            }
        }
        "git" => {
            let (verb, rest) = git_command(arguments)?;
            match verb {
                "archive" | "diff" | "log" | "show" => lost = values(rest, "-o", "--output"),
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
                        crate::pretool::screen_trace::step("wc_entry_harm_outputs:120");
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

/// Whether `xargs` or `fd` hands names it does not show to a program that
/// edits, replaces or moves them.
fn changes_fed_names(launcher: &str, arguments: &[&str]) -> bool {
    let mut words = arguments.iter().copied();
    if launcher == "xargs" {
        const TAKES_VALUE: [&str; 8] = ["-E", "-I", "-L", "-P", "-a", "-d", "-n", "-s"];
        let mut command = None;
        while let Some(word) = words.next() {
            if TAKES_VALUE.contains(&word) {
                words.next();
            } else if !word.starts_with('-') {
                command = Some(word);
                break;
            }
        }
        return command.is_some_and(|command| changes_its_files(command, words));
    }
    words.any(|word| matches!(word, "-x" | "-X" | "--exec" | "--exec-batch"))
        && words
            .next()
            .is_some_and(|command| changes_its_files(command, words))
}

fn changes_its_files<'a>(command: &str, mut rest: impl Iterator<Item = &'a str>) -> bool {
    match crate::pretool::executable_basename(command) {
        "cp" | "install" | "ln" | "mv" | "tee" => true,
        "sed" | "perl" | "ruby" => rest.any(|word| {
            word.starts_with("--in-place")
                || crate::pretool::screen_trace::step("wc_entry_harm_outputs:159") || (word.starts_with('-') && !word.starts_with("--") && word.contains('i'))
        }),
        _ => false,
    }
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
        crate::pretool::screen_trace::step("wc_entry_harm_outputs:179");
        return None;
    }
    if merges {
        return Some(Vec::new());
    }
    moved("cp", &[], operands, folders)
}

/// The files the `w` and `W` commands or the `w` flag of a `sed` script write.
fn written_by_sed<'a>(arguments: &[&'a str]) -> Vec<&'a str> {
    static WRITE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r#"(?:^['"]?|[;{}\n]\s*|[0-9$!]|[/|#,@:][0-9gpIiMm]*)[wW]\s+(?P<file>[^'";}\n]+)"#,
        )
        .expect("static pattern")
    });
    arguments
        .iter()
        .flat_map(|word| WRITE.captures_iter(word))
        .filter_map(|found| found.name("file"))
        .map(|file| file.as_str().trim())
        .collect()
}

/// The values of an output option, separate, attached or after `=`.
fn values<'a>(arguments: &[&'a str], short: &str, long: &str) -> Vec<&'a str> {
    let mut found = Vec::new();
    for (at, word) in arguments.iter().enumerate() {
        if *word == short || *word == long {
            found.extend(arguments.get(at + 1).copied());
        } else if let Some(value) = word
            .strip_prefix(long)
            .and_then(|value| value.strip_prefix('='))
        {
            found.push(value);
        } else if let Some(value) = word.strip_prefix(short).filter(|_| !word.starts_with("--")) {
            found.push(value);
        }
    }
    found
}

/// The files `sed` edits in place, or none without that option.
fn edited_in_place<'a>(arguments: &[&'a str]) -> Vec<&'a str> {
    let (mut in_place, mut scripted, mut operands) = (false, false, Vec::new());
    let mut words = arguments.iter().copied();
    while let Some(word) = words.next() {
        if let Some(long) = word.strip_prefix("--") {
            in_place |= long.starts_with("in-place");
            if long.starts_with("expression") || long.starts_with("file") {
                scripted = true;
                if !long.contains('=') {
                    words.next();
                }
            }
        } else if let Some(cluster) = word.strip_prefix('-').filter(|rest| !rest.is_empty()) {
            for (at, letter) in cluster.char_indices() {
                match letter {
                    // What follows is the backup suffix.
                    'i' | 'I' => {
                        in_place = true;
                        break;
                    }
                    // What follows, or the next word, is the script.
                    'e' | 'f' => {
                        scripted = true;
                        if at + 1 == cluster.len() {
                            words.next();
                        }
                        break;
                    }
                    _ => {}
                }
            }
        } else if !unquoted(word).is_empty() {
            operands.push(word);
        }
    }
    if !in_place {
        return Vec::new();
    }
    operands.split_off(usize::from(!scripted && !operands.is_empty()))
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
        word.starts_with("--target-directory")
            || crate::pretool::screen_trace::step("wc_entry_harm_outputs:298") || (word.starts_with('-') && !word.starts_with("--") && word.contains('t'))
    });
    if into_option {
        crate::pretool::screen_trace::step("wc_entry_harm_outputs:301");
        return None;
    }
    let Some((target, sources)) = operands.split_last() else {
        return Some(Vec::new());
    };
    let mut lost = Vec::new();
    if name == "mv" {
        lost.extend(sources.iter().map(|word| (*word).to_owned()));
    }
    let directory = folders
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
