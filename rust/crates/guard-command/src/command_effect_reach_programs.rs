//! Whether a program the reach table treats as local starts another program
//! from its own arguments, which would let it reach anything.

/// Whether a local program's own arguments make it start another program,
/// which may reach anything: `find -exec`, an awk `system` call or pipe, a
/// sed `e` command or flag, and the options of tar, rg, sort and zip that
/// name a program to run.
pub(crate) fn runs_other_programs(program: &str, args: &[&str]) -> bool {
    let option = |names: &[&str]| {
        args.iter().any(|word| {
            names
                .iter()
                .any(|name| *word == *name || word.starts_with(&format!("{name}=")))
        })
    };
    match program {
        "find" => option(&["-exec", "-execdir", "-ok", "-okdir"]),
        // A script file is not read here, so it may do either.
        "awk" => args.iter().any(|word| {
            word.contains("system")
                || word.contains('|')
                || short_cluster(word).is_some_and(|letters| letters.contains(['f', 'E']))
                || word.starts_with("--file")
                || word.starts_with("--exec")
        }),
        "sed" => sed_runs_programs(args),
        "tar" => {
            option(&[
                "--to-command",
                "--use-compress-program",
                "--checkpoint-action",
                "--rsh-command",
                "--info-script",
                "--new-volume-script",
                "-I",
                "-F",
            ]) || args.iter().enumerate().any(|(at, word)| {
                // `-I` and `-F` name a program, attached or in a cluster, as
                // do the letters of tar's old bundled first word.
                let letters = short_cluster(word).or((at == 0).then_some(*word));
                letters.is_some_and(|letters| letters.contains(['I', 'F']))
                    || (!word.starts_with('-') && word.contains(':'))
            })
        }
        "rg" => option(&["--pre"]),
        "sort" => option(&["--compress-program"]),
        "zip" => option(&["-TT", "--unzip-command"]),
        _ => false,
    }
}

/// A sed command without the line numbers, `$`, ranges, negation, braces
/// and `/regex/` or `\cregexc` addresses before it.
fn without_address(mut command: &str) -> &str {
    loop {
        command = command.trim_start_matches(|c: char| {
            c.is_whitespace() || c.is_ascii_digit() || ",$~+!{".contains(c)
        });
        let (delimiter, regex) = match command.strip_prefix('\\') {
            Some(custom) => {
                let Some(delimiter) = custom.chars().next() else {
                    return command;
                };
                (delimiter, &custom[delimiter.len_utf8()..])
            }
            None => match command.strip_prefix('/') {
                Some(regex) => ('/', regex),
                None => return command,
            },
        };
        let mut escaped = false;
        let end = regex.char_indices().find(|&(_, c)| {
            let close = c == delimiter && !escaped;
            escaped = c == '\\' && !escaped;
            close
        });
        let Some((end, _)) = end else {
            return "";
        };
        command = &regex[end + delimiter.len_utf8()..];
    }
}

/// Whether a sed invocation can run a program: a script file it cannot see,
/// or a script with the `e` command or an `s` command's `e` flag.
fn sed_runs_programs(args: &[&str]) -> bool {
    let mut scripts = Vec::new();
    let mut words = args.iter().copied();
    let mut named = false;
    while let Some(word) = words.next() {
        match word {
            "--file" => return true,
            _ if word.starts_with("--file=") => return true,
            "--expression" => {
                named = true;
                scripts.extend(words.next());
            }
            _ if word.starts_with("--expression=") => {
                named = true;
                scripts.push(&word["--expression=".len()..]);
            }
            "--line-length" => {
                words.next();
            }
            _ if word.starts_with("--") => {}
            _ => match short_cluster(word) {
                // In a cluster `-f` and `-e` take the rest of the word, or the
                // next word, as do `-l` and `-i`'s suffix.
                Some(letters) => {
                    for (at, letter) in letters.char_indices() {
                        let attached = &letters[at + letter.len_utf8()..];
                        match letter {
                            'f' => return true,
                            'e' => {
                                named = true;
                                if attached.is_empty() {
                                    scripts.extend(words.next());
                                } else {
                                    scripts.push(attached);
                                }
                                break;
                            }
                            'l' => {
                                if attached.is_empty() {
                                    words.next();
                                }
                                break;
                            }
                            'i' => break,
                            _ => {}
                        }
                    }
                }
                None if !named && scripts.is_empty() => scripts.push(word),
                None => {}
            },
        }
    }
    scripts
        .iter()
        .flat_map(|script| script.split([';', '\n']))
        .map(without_address)
        .any(|command| {
            command.starts_with('e')
                || command.strip_prefix('s').is_some_and(|body| {
                    !only_writes_a_file(body)
                        && body.chars().next().is_some_and(|delimiter| {
                            body.rsplit(delimiter)
                                .next()
                                .is_some_and(|flags| flags.contains('e'))
                        })
                })
        })
}

/// Whether the flags of an `s` command, given from its delimiter on, end in a
/// `w` before any `e`: the rest of the line is then the name of a file, and an
/// `e` in that name runs nothing. Seds differ on a delimiter in brackets, so a
/// pattern that holds one is left to the caller, and so is a name with a
/// character that ends a command in some seds and is part of the name in others.
fn only_writes_a_file(body: &str) -> bool {
    let mut characters = body.chars();
    // The delimiters the harm screen reads a written file's name after.
    let Some(delimiter) = characters.next().filter(|c| "/|#,@:".contains(*c)) else {
        return false;
    };
    for _ in 0..2 {
        loop {
            match characters.next() {
                None | Some('[') => return false,
                Some('\\') if characters.next().is_none() => return false,
                Some(c) if c == delimiter => break,
                Some(_) => {}
            }
        }
    }
    let flags = characters.as_str();
    flags
        .trim_start_matches(|c: char| c.is_ascii_digit() || "gpIiMm".contains(c))
        .strip_prefix('w')
        .is_some_and(|name| {
            name.starts_with([' ', '\t']) && !name.contains([';', '{', '}', '\'', '"', '\\'])
        })
}

/// The letters of a single-dash option word, `-nf` giving `nf`.
pub(super) fn short_cluster(word: &str) -> Option<&str> {
    word.strip_prefix('-')
        .filter(|letters| !letters.is_empty() && !letters.starts_with('-'))
}

/// The value of `--name=value` or `-Xvalue` for option `name`.
pub(super) fn option_value<'a>(word: &'a str, name: &str) -> Option<&'a str> {
    let rest = word.strip_prefix(name)?;
    if name.starts_with("--") {
        rest.strip_prefix('=')
    } else {
        (!rest.is_empty()).then_some(rest)
    }
}

/// Programs whose effects stay in the box.
pub(super) const LOCAL_PROGRAMS: &[&str] = &[
    "awk",
    "basename",
    "cat",
    "cd",
    "chmod",
    "cmp",
    "comm",
    "cp",
    "cut",
    "date",
    "diff",
    "dirname",
    "du",
    "echo",
    "env",
    "expr",
    "false",
    "file",
    "find",
    "grep",
    "gunzip",
    "gzip",
    "head",
    "jq",
    "less",
    "ln",
    "ls",
    "md5sum",
    "mkdir",
    "mktemp",
    "mv",
    "nl",
    "od",
    "paste",
    "printf",
    "pwd",
    "readlink",
    "realpath",
    "rg",
    "rm",
    "rmdir",
    "sed",
    "seq",
    "sha256sum",
    "shasum",
    "sort",
    "stat",
    "tail",
    "tar",
    "tee",
    "test",
    "touch",
    "tr",
    "tree",
    "true",
    "uniq",
    "unzip",
    "wc",
    "which",
    "xxd",
    "yq",
    "zip",
    "[",
];
pub(super) const PACKAGE_MANAGERS: &[&str] = &[
    "bun", "cargo", "composer", "gem", "go", "npm", "pip", "pip3", "pnpm", "poetry", "uv", "yarn",
];
pub(super) const CLOUD_CLIS: &[&str] = &["aws", "az", "gcloud", "gsutil", "kubectl", "terraform"];
pub(super) const DATABASE_CLIS: &[&str] = &["mongosh", "mysql", "psql", "redis-cli"];
pub(super) const WEB_CLIS: &[&str] = &["curl", "http", "https", "wget", "xh"];

/// Whether the reach of a program called `name` is read from its name.
pub(crate) fn known_by_name(name: &str) -> bool {
    [
        LOCAL_PROGRAMS,
        PACKAGE_MANAGERS,
        CLOUD_CLIS,
        DATABASE_CLIS,
        WEB_CLIS,
        &["git", "gh", "glab", "twine", "command", "nohup", "time"],
    ]
    .iter()
    .any(|names| names.contains(&name))
}
