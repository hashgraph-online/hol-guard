//! A move, copy or link into Git's own data. The macOS box refuses to make a
//! link there, but it cannot tell a folder moved in from one made in place,
//! so a folder of links could be carried in whole. The command keeps its
//! review instead. A script file or interpreter code that moves one is not
//! seen here.
//!
//! Nor may a move take away the folder Git runs hooks from: every later commit
//! would go through without them.

use super::executable_basename;
use crate::CanonicalCommandV1;
use hooks::Hooks;
use std::path::{Component, Path, PathBuf};

#[path = "git_data_moves_hooks.rs"]
mod hooks;

/// How many scripts deep a runner's own text is read.
const DEPTH: u8 = 3;
/// Programs that start another one named in their arguments.
const RUNNERS: &[&str] = &[
    "bash", "busybox", "command", "dash", "doas", "env", "exec", "find", "gtimeout", "gxargs",
    "ionice", "ksh", "nice", "nohup", "parallel", "script", "setsid", "sh", "stdbuf", "sudo",
    "time", "timeout", "xargs", "zsh",
];

/// A program that puts what it is given at a destination.
#[derive(Clone, Copy)]
struct Mover {
    /// Options that take the next word.
    valued: &'static [&'static str],
    /// Whether `-t` names the destination.
    targets: bool,
    /// Whether one operand alone is put in the current folder.
    lone: bool,
    /// Whether what it is given is gone from its old place.
    takes: bool,
}

fn mover(word: &str) -> Option<Mover> {
    let (valued, targets, lone): (&'static [&'static str], bool, bool) =
        match executable_basename(word) {
            "mv" | "gmv" | "cp" | "gcp" => (&["-S", "--suffix"], true, false),
            "ln" | "gln" => (&["-S", "--suffix"], true, true),
            "install" | "ginstall" => (
                &[
                    "-S", "--suffix", "-m", "--mode", "-o", "--owner", "-g", "--group", "-B", "-f",
                ],
                true,
                false,
            ),
            "rsync" => (
                &[
                    "-e",
                    "--rsh",
                    "-f",
                    "--filter",
                    "--exclude",
                    "--include",
                    "--exclude-from",
                    "--include-from",
                    "--files-from",
                    "--rsync-path",
                    "-B",
                    "-M",
                    "-T",
                ],
                false,
                false,
            ),
            "ditto" => (&["--arch", "--bom"], false, false),
            _ => return None,
        };
    Some(Mover {
        valued,
        targets,
        lone,
        takes: matches!(executable_basename(word), "mv" | "gmv"),
    })
}

/// Where the words run, `None` where the text does not say.
type Place = Option<PathBuf>;

struct Moves<'a> {
    workspace: &'a Path,
    /// Whether the command names Git's folder anywhere.
    mentions: bool,
    hooks: Hooks,
}

/// Whether the command puts something in Git's own data, or may.
pub(super) fn keeps_review(model: &CanonicalCommandV1, cwd: &Path, workspace: &Path) -> bool {
    let moves = Moves {
        workspace,
        mentions: names_git_folder(&model.normalized_text),
        hooks: Hooks::of(workspace, &model.normalized_text),
    };
    let mut place = Some(cwd.to_path_buf());
    if model.segments.is_empty() {
        return moves.script(&model.normalized_text, &mut place, DEPTH);
    }
    model.segments.iter().any(|segment| {
        let mut words: Vec<&str> = segment.executable.as_deref().into_iter().collect();
        words.extend(segment.arguments.iter().map(String::as_str));
        moves.judge(&words, &mut place, DEPTH)
    })
}

fn names_git_folder(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    text.match_indices(".git").any(|(index, name)| {
        !text[index + name.len()..]
            .starts_with(|next: char| next.is_ascii_alphanumeric() || "_-.".contains(next))
    })
}

pub(super) fn is_dot_git(component: Component<'_>) -> bool {
    matches!(component, Component::Normal(name) if name.eq_ignore_ascii_case(".git"))
}

impl Moves<'_> {
    /// A script's text, taken apart at the places a shell starts a command.
    fn script(&self, text: &str, place: &mut Place, depth: u8) -> bool {
        text.split([';', '&', '|', '\n', '(', ')', '`'])
            .any(|command| {
                let words: Vec<String> = command
                    .split_whitespace()
                    .map(|word| word.replace(['\'', '"', '\\'], ""))
                    .filter(|word| !word.is_empty())
                    .collect();
                let words: Vec<&str> = words.iter().map(String::as_str).collect();
                self.judge(&words, place, depth)
            })
    }

    fn judge(&self, words: &[&str], place: &mut Place, depth: u8) -> bool {
        // Assignments and a shell's own words come before the program.
        let start = words.iter().position(|word| {
            !(word.contains('=')
                || matches!(
                    *word,
                    "{" | "!" | "do" | "then" | "else" | "if" | "while" | "until"
                ))
        });
        let Some((program, arguments)) = start.and_then(|start| words[start..].split_first())
        else {
            return false;
        };
        let name = executable_basename(program);
        if matches!(name, "cd" | "pushd") {
            *place = place.take().and_then(|from| {
                let to = arguments.iter().rfind(|word| !word.starts_with('-'))?;
                (!hidden(to)).then(|| from.join(to))
            });
            return false;
        }
        if let Some(mover) = mover(program) {
            return self.lands(mover, arguments, place);
        }
        if name == "git" {
            return self.git_takes_hooks(arguments, place);
        }
        if !RUNNERS.contains(&name) && !super::workspace_contained::WRAPPERS.contains(&name) {
            return false;
        }
        let inner = depth > 0
            && arguments
                .iter()
                .filter(|argument| argument.contains(char::is_whitespace))
                .any(|script| self.script(script, &mut place.clone(), depth - 1));
        inner
            || arguments.iter().enumerate().any(|(index, word)| {
                let rest = arguments[index + 1..]
                    .split(|word| matches!(*word, ";" | "\\;" | "+"))
                    .next()
                    .unwrap_or_default();
                mover(word).is_some_and(|mover| self.lands(mover, rest, place))
                    || (executable_basename(word) == "git" && self.git_takes_hooks(rest, place))
            })
    }

    /// Whether what `arguments` hand to `mover` lands in Git's data.
    fn lands(&self, mover: Mover, arguments: &[&str], place: &Place) -> bool {
        let mut target = None;
        let mut operands = Vec::new();
        let mut words = without_redirects(arguments).into_iter();
        while let Some(word) = words.next() {
            if word == "--" {
                operands.extend(words.by_ref());
            } else if !word.starts_with('-') || word == "-" {
                operands.push(word);
            } else if mover.valued.contains(&word) {
                words.next();
            } else if let Some(named) = mover.targets.then(|| target_option(word)).flatten() {
                target = named.or_else(|| words.next());
            }
        }
        let sources = match target {
            None if operands.len() > 1 => &operands[..operands.len() - 1],
            _ => &operands[..],
        };
        if mover.takes && self.hooks.any_taken(sources, place.as_deref()) {
            return true;
        }
        let destination = target.or_else(|| match operands[..] {
            [_] if mover.lone => Some("."),
            [_, .., last] => Some(last),
            // `xargs mv .git` adds the rest itself.
            [only] => Some(only),
            [] => None,
        });
        destination.is_some_and(|destination| self.in_git_data(destination, place))
    }

    /// Whether a `git mv` takes the hooks away.
    fn git_takes_hooks(&self, arguments: &[&str], place: &Place) -> bool {
        let mut place = place.clone();
        let mut words = arguments.iter();
        while let Some(word) = words.next() {
            match *word {
                "-C" => {
                    let to = words.next().filter(|to| !hidden(to));
                    place = place.zip(to).map(|(from, to)| from.join(to));
                }
                "-c" | "--git-dir" | "--work-tree" | "--namespace" => {
                    words.next();
                }
                word if word.starts_with('-') => {}
                "mv" => {
                    let operands: Vec<&str> = without_redirects(words.as_slice())
                        .into_iter()
                        .filter(|word| !word.starts_with('-'))
                        .collect();
                    let sources = operands
                        .split_last()
                        .map_or(&[][..], |(_, sources)| sources);
                    return self.hooks.any_taken(sources, place.as_deref());
                }
                _ => return false,
            }
        }
        false
    }

    fn in_git_data(&self, destination: &str, place: &Place) -> bool {
        if Path::new(destination).components().any(is_dot_git) {
            return true;
        }
        let known = place.as_ref().filter(|_| !hidden(destination));
        let Some(directory) = known else {
            return self.mentions || patterns_dot_git(destination);
        };
        let path = resolved(&directory.join(destination));
        let workspace = self.workspace.canonicalize();
        let workspace = workspace.as_deref().unwrap_or(self.workspace);
        // The names above the workspace say nothing about what is in it.
        let below = path.strip_prefix(workspace).unwrap_or(&path);
        below.components().any(is_dot_git)
            || path
                .ancestors()
                .take_while(|folder| folder.starts_with(workspace) || !path.starts_with(workspace))
                // A work tree kept beside its bare repository is no Git data.
                .filter(|folder| *folder != workspace || !folder.join(".git").exists())
                .any(is_git_folder)
    }
}

/// `-t folder`, `-tfolder`, `-vt folder` and the long forms: the folder when
/// the word holds it, and `Some(None)` when the next word does.
fn target_option(word: &str) -> Option<Option<&str>> {
    if let Some(long) = word.strip_prefix("--") {
        let (name, value) = match long.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (long, None),
        };
        // GNU takes any unambiguous start of a long option.
        return (name.len() > 1 && "target-directory".starts_with(name)).then_some(value);
    }
    let (_, value) = word.split_once('t')?;
    Some(Some(value).filter(|value| !value.is_empty()))
}

/// `arguments` without `> file` and the like.
fn without_redirects<'a>(arguments: &[&'a str]) -> Vec<&'a str> {
    let mut kept = Vec::new();
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        if !word.contains(['<', '>']) {
            kept.push(*word);
        } else if word.ends_with(['<', '>']) {
            words.next();
        }
    }
    kept
}

/// Whether only the shell knows what `word` names.
pub(super) fn hidden(word: &str) -> bool {
    word == "-" || word.starts_with('~') || word.contains(['$', '`', '*', '?', '[', '{'])
}

/// A pattern the shell may turn into `.git`.
fn patterns_dot_git(word: &str) -> bool {
    word.split('/')
        .any(|part| (part.starts_with(['.', '[', '{'])) && part.contains(['*', '?', '[', '{']))
}

/// `path` with every link in the part of it that exists followed.
pub(super) fn resolved(path: &Path) -> PathBuf {
    path.ancestors()
        .find_map(|existing| {
            let real = existing.canonicalize().ok()?;
            Some(real.join(path.strip_prefix(existing).ok()?))
        })
        .unwrap_or_else(|| path.to_path_buf())
}

/// A bare repository, or a Git folder under another name.
pub(super) fn is_git_folder(folder: &Path) -> bool {
    #[cfg(unix)]
    {
        crate::restricted_pytest::is_git_folder_head(&folder.join("HEAD"))
    }
    #[cfg(not(unix))]
    {
        folder.join("HEAD").is_file() && folder.join("objects").is_dir()
    }
}

#[cfg(all(test, unix))]
#[path = "git_data_moves_tests.rs"]
mod tests;
