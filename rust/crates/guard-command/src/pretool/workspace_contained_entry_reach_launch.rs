//! What a segment's program starts: wrappers, folder options, `xargs`,
//! `find -exec`, `fd -x` and shell text.

use super::{assignment, redirection, Launched, Walk};
use std::path::Path;

/// Programs that run the program their operands name, with the options of
/// each that take the next word as a value.
const WRAPPERS: [(&str, &[&str]); 10] = [
    ("builtin", &[]),
    ("command", &[]),
    ("env", &["-C", "--chdir", "-u", "--unset", "-S"]),
    ("exec", &["-a"]),
    ("nice", &["-n", "--adjustment"]),
    ("nohup", &[]),
    ("setsid", &[]),
    ("stdbuf", &["-i", "-o", "-e"]),
    ("time", &["-o", "-f"]),
    ("timeout", &["-s", "--signal", "-k", "--kill-after"]),
];
/// `xargs` options that take the next word as their value.
const XARGS_VALUES: [&str; 14] = [
    "-a",
    "-d",
    "-E",
    "-I",
    "-L",
    "-n",
    "-P",
    "-s",
    "-S",
    "--arg-file",
    "--delimiter",
    "--max-args",
    "--max-procs",
    "--max-lines",
];
const SHELLS: [&str; 5] = ["ash", "bash", "dash", "sh", "zsh"];
/// Programs that lose work on names the command does not spell.
const DESTROYERS: [&str; 6] = ["dd", "mv", "rm", "shred", "srm", "truncate"];
/// How deep one launched command may launch another.
const MAX_LAUNCHES: usize = 4;

impl Walk<'_> {
    /// Read the command `words` runs from `folder`: peel wrappers and note
    /// what it launches.
    pub(super) fn command(&mut self, words: &[&str], folder: &Path, depth: usize) -> Option<()> {
        let Some((first, rest)) = words.split_first() else {
            return Some(());
        };
        let program = crate::executable_basename(first.trim_start_matches('('));
        if depth > MAX_LAUNCHES {
            return None;
        }
        if let Some((_, values)) = WRAPPERS.iter().find(|(name, _)| *name == program) {
            return self.wrapped(program, values, rest, folder, depth);
        }
        match program {
            "git" | "make" | "gmake" | "tar" => self.folder_option(program, rest, folder),
            "xargs" | "parallel" => {
                let mut at = 0;
                while let Some(word) = rest.get(at) {
                    if XARGS_VALUES.contains(word) {
                        at += 2;
                    } else if word.starts_with('-') {
                        at += 1;
                    } else {
                        break;
                    }
                }
                let inner = rest.get(at..).unwrap_or_default();
                if inner
                    .first()
                    .is_some_and(|word| DESTROYERS.contains(&crate::executable_basename(word)))
                {
                    return None;
                }
                self.launch(inner, folder, depth)
            }
            "find" => self.find(rest, folder, depth),
            "fd" | "fdfind" => {
                match rest
                    .iter()
                    .position(|word| matches!(*word, "-x" | "-X" | "--exec" | "--exec-batch"))
                {
                    Some(at) => {
                        let inner = until_terminator(&rest[at + 1..]);
                        if inner.first().is_some_and(|word| {
                            DESTROYERS.contains(&crate::executable_basename(word))
                        }) {
                            return None;
                        }
                        self.launch(inner, folder, depth)
                    }
                    None => Some(()),
                }
            }
            "eval" => self.script(&rest.join(" "), folder),
            shell if SHELLS.contains(&shell) => {
                let flag = rest.iter().position(|word| {
                    word.starts_with('-') && !word.starts_with("--") && word.ends_with('c')
                });
                match flag {
                    Some(at) => self.script(rest.get(at + 1)?, folder),
                    None => Some(()),
                }
            }
            _ => Some(()),
        }
    }

    /// Step past `env`, `timeout` and the like to the program they run.
    fn wrapped(
        &mut self,
        program: &str,
        values: &[&str],
        rest: &[&str],
        folder: &Path,
        depth: usize,
    ) -> Option<()> {
        let mut folder = folder.to_path_buf();
        let mut at = 0;
        let mut duration = program == "timeout";
        while let Some(word) = rest.get(at) {
            let chdir = (program == "env")
                .then(|| word.strip_prefix("--chdir="))
                .flatten();
            if let Some(target) = chdir {
                folder = self.resolve(&folder, target)?;
                self.note(&folder);
            } else if program == "env" && matches!(*word, "-C" | "--chdir") {
                folder = self.resolve(&folder, rest.get(at + 1)?)?;
                self.note(&folder);
                at += 1;
            } else if program == "env" && *word == "-S" {
                return self.script(rest.get(at + 1)?, &folder);
            } else if values.contains(word) {
                at += 1;
            } else if word.starts_with('-') || assignment(word) {
            } else if duration {
                duration = false;
            } else {
                break;
            }
            at += 1;
        }
        self.launch(rest.get(at..).unwrap_or_default(), &folder, depth)
    }

    /// `git -C`, `make -C` and `tar -C`. Git's folder has to be in the
    /// workspace. The others may name a folder beside it, which the screens
    /// then judge, but not one of the user's own.
    fn folder_option(&mut self, program: &str, rest: &[&str], folder: &Path) -> Option<()> {
        let git = program == "git";
        let mut at_folder = folder.to_path_buf();
        let mut words = rest.iter();
        while let Some(word) = words.next() {
            if git && !word.starts_with('-') {
                break;
            }
            let target = match *word {
                "-C" => words.next().copied(),
                "--directory" if !git => words.next().copied(),
                "-c" if git => {
                    words.next();
                    None
                }
                _ if !git => word
                    .strip_prefix("--directory=")
                    .or_else(|| word.strip_prefix("-C")),
                _ => None,
            };
            let Some(target) = target else {
                continue;
            };
            let next = self.spelled(&at_folder, target)?;
            if !self.inside(&next)? && (git || self.private(&next)) {
                return None;
            }
            at_folder = next;
            self.note(&at_folder);
        }
        Some(())
    }

    /// The commands a `find` runs on what it finds. Its starting points must
    /// stay in the workspace, since the commands run over them.
    fn find(&mut self, rest: &[&str], folder: &Path, depth: usize) -> Option<()> {
        let actions: Vec<usize> = rest
            .iter()
            .enumerate()
            .filter(|(_, word)| matches!(**word, "-exec" | "-execdir" | "-ok" | "-okdir"))
            .map(|(at, _)| at)
            .collect();
        if actions.is_empty() {
            return Some(());
        }
        for start in rest
            .iter()
            .skip_while(|word| matches!(**word, "-H" | "-L" | "-P"))
            .take_while(|word| !word.starts_with(['-', '!', '(', '\\']))
        {
            self.resolve(folder, start)?;
        }
        for at in actions {
            self.launch(until_terminator(&rest[at + 1..]), folder, depth)?;
        }
        Some(())
    }

    /// Record the command `words` that a launcher starts.
    fn launch(&mut self, words: &[&str], folder: &Path, depth: usize) -> Option<()> {
        let words = &without_redirections(words)[..];
        let Some(first) = words.first() else {
            return Some(());
        };
        if first.contains(['$', '`', '{', '*', '?']) {
            return None;
        }
        let text = words.iter().map(|word| quoted(word)).collect::<Vec<_>>();
        self.reach.launched.push(Launched {
            text: text.join(" "),
            folder: folder.to_path_buf(),
        });
        self.command(words, folder, depth + 1)
    }

    /// Record a command text that a shell is handed.
    fn script(&mut self, text: &str, folder: &Path) -> Option<()> {
        if text.contains(['$', '`']) || text.trim().is_empty() {
            return None;
        }
        self.reach.launched.push(Launched {
            text: text.to_owned(),
            folder: folder.to_path_buf(),
        });
        Some(())
    }
}

/// `words` without the launcher's own redirections, which the launched
/// command never sees.
fn without_redirections<'a>(words: &[&'a str]) -> Vec<&'a str> {
    let mut kept = Vec::with_capacity(words.len());
    let mut words = words.iter();
    while let Some(word) = words.next() {
        if !redirection(word) {
            kept.push(*word);
        } else if word.ends_with(['<', '>']) {
            words.next();
        }
    }
    kept
}

/// The words of one `-exec` action, up to its `;` or `+`.
fn until_terminator<'a, 'b>(words: &'a [&'b str]) -> &'a [&'b str] {
    let end = words
        .iter()
        .position(|word| matches!(*word, ";" | "\\;" | "+"))
        .unwrap_or(words.len());
    &words[..end]
}

/// `word` written so that a shell reads it back as one word. Wildcards stay
/// bare, so the screens still see them as patterns.
fn quoted(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-=:@+,{}~*?".contains(c));
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}
