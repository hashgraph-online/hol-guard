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

pub(super) const NONE: Options = Options {
    flags: &[],
    values: &[],
    attached: &[],
    numeric: false,
};

/// Wrappers that run the program their first operand names.
pub(super) fn wrapper(program: &str) -> Option<Options> {
    Some(match program {
        "builtin" | "nohup" => NONE,
        // The applet comes first; what they list runs nothing.
        "busybox" | "toybox" => Options {
            flags: &["--help", "--list", "--list-full"],
            ..NONE
        },
        "caffeinate" => Options {
            flags: &["-d", "-i", "-m", "-s", "-u"],
            values: &["-t", "-w"],
            ..NONE
        },
        "chronic" => Options {
            flags: &["-e", "-v"],
            ..NONE
        },
        "command" => Options {
            flags: &["-p", "-v", "-V"],
            ..NONE
        },
        "exec" => Options {
            flags: &["-c", "-l"],
            values: &["-a"],
            ..NONE
        },
        "ionice" => Options {
            flags: &["-t", "--ignore"],
            values: &[
                "-P",
                "-c",
                "-n",
                "-p",
                "-u",
                "--class",
                "--classdata",
                "--pgid",
                "--pid",
                "--uid",
            ],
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
        "taskpolicy" => Options {
            flags: &["-B", "-a", "-b", "-s"],
            values: &["-c", "-d", "-g", "-l", "-p", "-t"],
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
        "unbuffer" => Options {
            flags: &["-p"],
            ..NONE
        },
        "xcrun" => Options {
            flags: &[
                "-f",
                "-k",
                "-l",
                "-n",
                "-r",
                "-v",
                "-find",
                "-kill-cache",
                "-log",
                "-no-cache",
                "-run",
                "-show-sdk-build-version",
                "-show-sdk-path",
                "-show-sdk-platform-path",
                "-show-sdk-platform-version",
                "-show-sdk-version",
                "-show-toolchain-path",
                "-verbose",
                "--find",
                "--kill-cache",
                "--log",
                "--no-cache",
                "--run",
                "--show-sdk-build-version",
                "--show-sdk-path",
                "--show-sdk-platform-path",
                "--show-sdk-platform-version",
                "--show-sdk-version",
                "--show-toolchain-path",
                "--verbose",
                "--version",
            ],
            values: &["-sdk", "-toolchain", "--sdk", "--toolchain"],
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
        // One dash and a whole name, as Apple's tools spell their options.
        if spec.flags.contains(word) {
            continue;
        }
        if spec.values.contains(word) {
            at += 1;
            continue;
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
/// `None` when its options cannot be read or name a start-up file.
pub(super) fn shell_text<'a>(words: &[&'a str]) -> Option<Option<&'a str>> {
    let mut reads_text = false;
    let mut words = words.iter();
    while let Some(word) = words.next() {
        // Bash also takes its long options with one dash.
        if matches!(*word, "--rcfile" | "--init-file" | "-rcfile" | "-init-file") {
            // An interactive shell runs this file first, and nothing here reads it.
            if words.next().copied() != Some("/dev/null") {
                return None;
            }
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

#[cfg(test)]
mod tests {
    use super::shell_text;

    #[test]
    fn a_start_up_file_leaves_the_shell_unread() {
        for option in ["--rcfile", "--init-file", "-rcfile", "-init-file"] {
            assert_eq!(shell_text(&["-i", option, "init.sh", "-c", "true"]), None);
            assert_eq!(shell_text(&["-i", option]), None);
            assert_eq!(
                shell_text(&[option, "/dev/null", "-c", "true"]),
                Some(Some("true"))
            );
        }
    }
}
