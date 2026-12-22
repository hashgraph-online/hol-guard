//! The options of each program that runs another one. An option that is not
//! listed here makes the command unknown, since it may take the next word.

/// The options one program takes ahead of the command it runs.
pub(super) struct Options {
    /// Options that stand alone.
    pub(super) flags: &'static [&'static str],
    /// Options that take a value, in the same word or the next.
    pub(super) values: &'static [&'static str],
    /// Options whose value, when given, is in the same word.
    pub(super) attached: &'static [&'static str],
    /// Whether `-5` is an option.
    pub(super) numeric: bool,
}

const NONE: Options = Options {
    flags: &[],
    values: &[],
    attached: &[],
    numeric: false,
};

/// Wrappers that run the program their first operand names.
pub(super) fn wrapper(program: &str) -> Option<Options> {
    Some(match program {
        "builtin" | "nohup" => NONE,
        "command" => Options {
            flags: &["-p", "-v", "-V"],
            ..NONE
        },
        "exec" => Options {
            flags: &["-c", "-l"],
            values: &["-a"],
            ..NONE
        },
        "nice" => Options {
            values: &["-n", "--adjustment"],
            numeric: true,
            ..NONE
        },
        "setsid" => Options {
            flags: &["-c", "-f", "-w", "--ctty", "--fork", "--wait"],
            ..NONE
        },
        "stdbuf" => Options {
            values: &["-i", "-o", "-e", "--input", "--output", "--error"],
            ..NONE
        },
        "time" => Options {
            flags: &[
                "-p",
                "-v",
                "-a",
                "-l",
                "-h",
                "--verbose",
                "--append",
                "--portability",
            ],
            values: &["-o", "-f", "--output", "--format"],
            ..NONE
        },
        "timeout" => Options {
            flags: &["-v", "--verbose", "--foreground", "--preserve-status"],
            values: &["-s", "-k", "--signal", "--kill-after"],
            ..NONE
        },
        _ => return None,
    })
}

pub(super) const XARGS: Options = Options {
    flags: &[
        "-0",
        "-r",
        "-t",
        "-x",
        "-p",
        "-o",
        "--null",
        "--no-run-if-empty",
        "--verbose",
        "--exit",
        "--interactive",
        "--open-tty",
    ],
    values: &[
        "-a",
        "-d",
        "-E",
        "-I",
        "-J",
        "-L",
        "-n",
        "-P",
        "-R",
        "-s",
        "-S",
        "--arg-file",
        "--delimiter",
        "--max-args",
        "--max-procs",
        "--max-chars",
        "--process-slot-var",
    ],
    attached: &["-i", "-l", "-e", "--replace", "--eof", "--max-lines"],
    numeric: false,
};

pub(super) const PARALLEL: Options = Options {
    flags: &[
        "-0",
        "-k",
        "-u",
        "-t",
        "-m",
        "-X",
        "--null",
        "--keep-order",
        "--ungroup",
        "--line-buffer",
        "--will-cite",
        "--no-notice",
        "--bar",
        "--eta",
        "--progress",
        "--dry-run",
    ],
    values: &[
        "-a",
        "-j",
        "-n",
        "-N",
        "-I",
        "--arg-file",
        "--jobs",
        "--max-args",
        "--delay",
        "--timeout",
        "--colsep",
        "--joblog",
        "--retries",
        "--halt",
    ],
    attached: &[],
    numeric: false,
};

/// Where the command starts in `words`, past the options of `spec`. `None`
/// when one of them is not known.
pub(super) fn operands(words: &[&str], spec: &Options) -> Option<usize> {
    let mut at = 0;
    while let Some(word) = words.get(at) {
        at += 1;
        if *word == "--" {
            return Some(at);
        }
        if !word.starts_with('-') || word.len() == 1 {
            return Some(at - 1);
        }
        if word.starts_with("--") {
            let (name, value) = match word.split_once('=') {
                Some((name, _)) => (name, true),
                None => (*word, false),
            };
            if spec.values.contains(&name) {
                at += usize::from(!value);
            } else if !(spec.attached.contains(&name) || !value && spec.flags.contains(&name)) {
                return None;
            }
            continue;
        }
        let cluster = &word[1..];
        if spec.numeric && cluster.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        for (index, letter) in cluster.char_indices() {
            let option = format!("-{letter}");
            let option = option.as_str();
            if spec.values.contains(&option) {
                at += usize::from(index + letter.len_utf8() == cluster.len());
                break;
            }
            if spec.attached.contains(&option) {
                break;
            }
            if !spec.flags.contains(&option) {
                return None;
            }
        }
    }
    Some(words.len())
}

/// What `env` does ahead of its command.
pub(super) enum EnvStep<'a> {
    /// `-C` moves to a folder.
    Chdir(&'a str),
    /// `-S` splits one string into the command, followed by these words.
    Split(&'a str, usize),
}

/// Read the `env` option or assignment at `words[at]`, and the index after it.
/// `None` when it is not known.
pub(super) fn env_word<'a>(words: &[&'a str], at: usize) -> Option<(Option<EnvStep<'a>>, usize)> {
    let word = *words.get(at)?;
    let next = at + 1;
    if word == "-" {
        return Some((None, next));
    }
    if let Some(long) = word.strip_prefix("--") {
        let (name, value) = match long.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (long, None),
        };
        let (value, after) = match value {
            Some(value) => (Some(value), next),
            None => (words.get(next).copied(), next + 1),
        };
        return Some(match name {
            "" | "ignore-environment" | "null" | "debug" => (None, next),
            "unset" => (None, after),
            "chdir" => (Some(EnvStep::Chdir(value?)), after),
            "split-string" => (Some(EnvStep::Split(value?, after)), after),
            _ => return None,
        });
    }
    let cluster = word.strip_prefix('-')?;
    for (index, letter) in cluster.char_indices() {
        let rest = &cluster[index + letter.len_utf8()..];
        let (value, after) = if rest.is_empty() {
            (words.get(next).copied(), next + 1)
        } else {
            (Some(rest), next)
        };
        match letter {
            'i' | '0' | 'v' => {}
            'u' => return Some((None, after)),
            'C' => return Some((Some(EnvStep::Chdir(value?)), after)),
            'S' => return Some((Some(EnvStep::Split(value?, after)), after)),
            _ => return None,
        }
    }
    Some((None, next))
}

/// The text a shell is handed with `-c`: `Some(None)` when it takes none, and
/// `None` when its options cannot be read.
pub(super) fn shell_text<'a>(words: &[&'a str]) -> Option<Option<&'a str>> {
    let mut reads_text = false;
    let mut words = words.iter();
    while let Some(word) = words.next() {
        if matches!(*word, "--rcfile" | "--init-file") {
            words.next();
        } else if let Some(long) = word.strip_prefix("--") {
            let known = [
                "",
                "norc",
                "noprofile",
                "posix",
                "login",
                "noediting",
                "version",
                "help",
            ];
            if !known.contains(&long) {
                return None;
            }
        } else if let Some(cluster) = word.strip_prefix(['-', '+']) {
            if !cluster.chars().all(|c| c.is_ascii_alphabetic()) {
                return None;
            }
            reads_text |= word.starts_with('-') && cluster.contains('c');
            if cluster.ends_with(['o', 'O']) {
                words.next();
            }
        } else {
            return Some(reads_text.then_some(*word));
        }
    }
    if reads_text {
        None
    } else {
        Some(None)
    }
}

/// The folders `git`, `make` or `tar` is told to work in, in order. `None`
/// when a `git` option ahead of the subcommand is not known.
pub(super) fn folders<'a>(program: &str, words: &[&'a str]) -> Option<Vec<&'a str>> {
    match program {
        "git" => git_folders(words),
        "tar" => Some(tar_folders(words)),
        _ => Some(make_folders(words)),
    }
}

fn git_folders<'a>(words: &[&'a str]) -> Option<Vec<&'a str>> {
    let mut found = Vec::new();
    let mut words = words.iter().copied();
    while let Some(word) = words.next() {
        let (name, value) = match word.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value)),
            _ => (word, None),
        };
        match name {
            _ if !name.starts_with('-') => break,
            "-C" | "--git-dir" | "--work-tree" => found.extend(value.or_else(|| words.next())),
            "-c" | "--namespace" | "--config-env" | "--attr-source" | "--super-prefix" => {
                if value.is_none() {
                    words.next();
                }
            }
            "-p"
            | "-P"
            | "-h"
            | "-v"
            | "--paginate"
            | "--no-pager"
            | "--no-replace-objects"
            | "--bare"
            | "--literal-pathspecs"
            | "--glob-pathspecs"
            | "--noglob-pathspecs"
            | "--icase-pathspecs"
            | "--no-optional-locks"
            | "--no-lazy-fetch"
            | "--no-advice"
            | "--version"
            | "--help"
            | "--html-path"
            | "--man-path"
            | "--info-path"
            | "--exec-path"
            | "--list-cmds" => {}
            _ => return None,
        }
    }
    Some(found)
}

/// Whether `name` is `directory` or a shortened form both tools accept.
fn names_directory(name: &str) -> bool {
    name.len() > 1 && "directory".starts_with(name)
}

fn tar_folders<'a>(words: &[&'a str]) -> Vec<&'a str> {
    let mut found = Vec::new();
    let mut at = 0;
    // The first word may be a bundle without a dash, whose values follow in order.
    if let Some(bundle) = words.first().filter(|word| !word.starts_with('-')) {
        at = 1;
        for letter in bundle.chars() {
            if "CfbFHIKLNTVXg".contains(letter) {
                if letter == 'C' {
                    found.extend(words.get(at));
                }
                at += 1;
            }
        }
    }
    while let Some(word) = words.get(at) {
        at += 1;
        if let Some(long) = word.strip_prefix("--") {
            match long.split_once('=') {
                Some((name, value)) if names_directory(name) => found.push(value),
                None if names_directory(long) => {
                    found.extend(words.get(at));
                    at += 1;
                }
                _ => {}
            }
        } else if let Some(cluster) = word.strip_prefix('-') {
            if let Some(index) = cluster.find(|c| "CfbFHIKLNTVXg".contains(c)) {
                let value = &cluster[index + 1..];
                let value = if value.is_empty() {
                    at += 1;
                    words.get(at - 1).copied()
                } else {
                    Some(value)
                };
                if cluster[index..].starts_with('C') {
                    found.extend(value);
                }
            }
        }
    }
    found
}

fn make_folders<'a>(words: &[&'a str]) -> Vec<&'a str> {
    let mut found = Vec::new();
    let mut words = words.iter().copied();
    while let Some(word) = words.next() {
        if let Some(long) = word.strip_prefix("--") {
            match long.split_once('=') {
                Some((name, value)) if names_directory(name) => found.push(value),
                None if names_directory(long) => found.extend(words.next()),
                _ => {}
            }
        } else if let Some(cluster) = word.strip_prefix('-') {
            // These take the rest of the word as their own value.
            if let Some(index) = cluster.find(|c| "CfIoWjlOE".contains(c)) {
                let value = &cluster[index + 1..];
                if cluster[index..].starts_with('C') {
                    found.extend(
                        (!value.is_empty())
                            .then_some(value)
                            .or_else(|| words.next()),
                    );
                }
            }
        }
    }
    found
}

/// The words that open a `find` expression.
const FIND_PRIMARIES: [&str; 40] = [
    "-amin",
    "-anewer",
    "-atime",
    "-cmin",
    "-cnewer",
    "-ctime",
    "-daystart",
    "-delete",
    "-depth",
    "-empty",
    "-exec",
    "-execdir",
    "-executable",
    "-follow",
    "-fstype",
    "-group",
    "-iname",
    "-ipath",
    "-iregex",
    "-maxdepth",
    "-mindepth",
    "-mmin",
    "-mount",
    "-mtime",
    "-name",
    "-newer",
    "-not",
    "-ok",
    "-okdir",
    "-path",
    "-perm",
    "-print",
    "-print0",
    "-prune",
    "-readable",
    "-regex",
    "-size",
    "-type",
    "-user",
    "-xdev",
];

/// The starting points of a `find`. `None` when an option ahead of them is
/// not known, since one of them may be read as its value.
pub(super) fn find_starts<'a>(words: &[&'a str]) -> Option<Vec<&'a str>> {
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(word) = words.get(at) {
        match *word {
            "-H" | "-L" | "-P" | "-E" | "-X" | "-s" | "-d" | "-x" => at += 1,
            "-D" => at += 2,
            "-f" => {
                found.extend(words.get(at + 1));
                at += 2;
            }
            "--" => {
                at += 1;
                break;
            }
            level
                if level
                    .strip_prefix("-O")
                    .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit())) =>
            {
                at += 1;
            }
            _ => break,
        }
    }
    while let Some(word) = words.get(at) {
        if word.starts_with(['-', '!', '(', '\\']) {
            if found.is_empty() && word.starts_with('-') && !FIND_PRIMARIES.contains(word) {
                return None;
            }
            break;
        }
        found.push(*word);
        at += 1;
    }
    Some(found)
}
