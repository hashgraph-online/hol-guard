//! Read the individual shell steps and render host commands.

use super::{
    bare, commands, host_stderr, lex, operator, python_resolved, reader_step, status, within, word,
    Action, Host, Link, Token,
};
use std::path::{Path, PathBuf};

/// The commands of `command` other than its Git steps, rendered as shell
/// text; empty when every command is a Git step.
pub(super) fn sandboxed_part(command: &str) -> Option<String> {
    let (tokens, exact) = lex(command).ok()?;
    if !exact || tokens.is_empty() {
        return None;
    }
    let mut kept = String::new();
    for (joiner, tokens) in commands(&tokens)? {
        // A reader the reader grammar plans runs in the sandbox's copy, so it
        // is judged with the sandboxed part.
        let planned_reader = tokens
            .first()
            .is_some_and(|first| reader_step::starts_reader(word(first)))
            && reader_step::may_plan(tokens);
        if is_host(tokens) && !planned_reader {
            continue;
        }
        if !kept.is_empty() {
            kept.push_str(if joiner == Link::Then { " ; " } else { " && " });
        }
        kept.push_str(&render(tokens));
    }
    Some(kept)
}

/// The tokens as shell text. A word the lexer read exactly and that holds
/// anything but plain characters is quoted whole.
fn render(tokens: &[Token]) -> String {
    tokens
        .iter()
        .map(|token| {
            if operator(token).is_some() || plain(&token.0) {
                token.0.clone()
            } else {
                format!("'{}'", token.0.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// A word a POSIX shell reads back byte for byte. A backslash is not one: the
/// Windows lexer keeps it, but a POSIX shell drops it unquoted, so a word
/// holding one is quoted by `render` and keeps `host` from running the step.
pub(super) fn plain(word: &str) -> bool {
    !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_./:=@%+,-".contains(c))
}

pub(super) fn is_git(tokens: &[Token]) -> bool {
    tokens.first().is_some_and(|token| bare(word(token), "git"))
}

/// Programs that print what they read and that the sink may start outside
/// the sandbox, like a Git step, once Guard allows the step on its own. Guard
/// judges every such step as the command it is, flags included, so a write
/// (`sed -i`, a `w` script) or a read past the workspace keeps its review.
pub(super) const READERS: [&str; 9] = [
    "cat", "grep", "head", "ls", "printf", "rg", "sed", "tail", "wc",
];

pub(super) fn is_reader(tokens: &[Token]) -> bool {
    tokens
        .first()
        .is_some_and(|token| READERS.iter().any(|name| bare(word(token), name)))
}

fn is_host(tokens: &[Token]) -> bool {
    is_git(tokens) || is_reader(tokens)
}


/// What an `echo` prints. `$?` in it is read when the reading is `wide`.
pub(super) fn printed(tokens: &[Token], wide: bool) -> Option<Action> {
    let text = print(tokens)?;
    Some(match wide.then(|| status::parts(&text)).flatten() {
        Some(parts) => Action::PrintStatus { parts },
        None => Action::Print { text },
    })
}

/// Characters an `echo` word may hold: nothing a shell expands or globs.
fn printable(word: &str) -> bool {
    !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " _./:=@%+,-#!".contains(c))
}

/// The line `echo <words>` prints. Options and words a shell would expand
/// are not read.
pub(super) fn print(tokens: &[Token]) -> Option<String> {
    let words = &tokens[1..];
    if words.iter().any(|token| operator(token).is_some()) {
        return None;
    }
    if words.first().is_some_and(|token| token.0.starts_with('-')) {
        return None;
    }
    if !words.iter().all(|token| printable(&token.0)) {
        return None;
    }
    let text: Vec<&str> = words.iter().map(|token| token.0.as_str()).collect();
    Some(format!("{}\n", text.join(" ")))
}

/// The directory `ls [-1] [directory]` lists, which must lie inside `root`.
pub(super) fn list(tokens: &[Token], current: &Path, root: &Path) -> Option<PathBuf> {
    let mut target: Option<&str> = None;
    for token in &tokens[1..] {
        if operator(token).is_some() {
            return None;
        }
        match token.0.as_str() {
            "-1" => {}
            word if word.starts_with('-') || target.is_some() || !plain(word) => return None,
            word => target = Some(word),
        }
    }
    let directory = match target {
        Some(target) => std::fs::canonicalize(current.join(target)).ok()?,
        None => current.to_path_buf(),
    };
    (directory.is_dir() && within(&directory, root)).then_some(directory)
}

/// The directory a host step's judged text names, as the user would write it: a
/// canonical drive path loses its `\\?\` prefix, which the hook would
/// otherwise judge as a device path rather than the workspace.
pub(super) fn host_directory(current: &Path) -> PathBuf {
    let cwd = python_resolved(current, current.to_path_buf());
    let text = cwd.to_string_lossy().into_owned();
    match text.strip_prefix(r"\\?\") {
        Some(rest)
            if rest.as_bytes().get(1) == Some(&b':')
                && rest.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) =>
        {
            PathBuf::from(rest)
        }
        _ => cwd,
    }
}

/// A reader step: the program and its words, with no pipe, expansion or
/// redirect other than a trailing `2>/dev/null` or `2>&1`. A word with other
/// than plain characters is single-quoted in the text Guard judges, which a
/// POSIX shell reads back as the same word the sink hands the program.
pub(super) fn reader(tokens: &[Token], current: &Path) -> Option<Host> {
    let (tokens, stderr) = host_stderr(tokens);
    if tokens.len() < 2
        || tokens
            .iter()
            .any(|token| operator(token).is_some() || token.0.is_empty() || token.0.contains('\n'))
    {
        return None;
    }
    let program = word(tokens.first()?).to_owned();
    // The host starts the reader with its words as written; an MSYS reader
    // takes a leading `@` as a file of more words, so each word must be one
    // the Windows command line carries to it unchanged.
    if !READERS.contains(&program.as_str())
        || !tokens
            .iter()
            .skip(1)
            .all(|token| reader_step::carried(&token.0))
    {
        return None;
    }
    let words: Vec<String> = tokens.iter().skip(1).map(|token| token.0.clone()).collect();
    let cwd = python_resolved(current, current.to_path_buf());
    let directory = host_directory(current).to_string_lossy().replace('\\', "/");
    if directory.contains('\'') {
        return None;
    }
    let text = format!("cd '{directory}' && {}", render(tokens));
    Some(Host {
        cwd,
        program,
        words,
        text,
        stderr,
        output: None,
    })
}

/// The existing directory the shell's `cd <target>` enters from `current`.
/// On Windows a target that starts with a separator and names no drive is one
/// folder to Git Bash and another to Windows, so it is not read.
pub(super) fn entered(current: &Path, target: &str) -> Option<PathBuf> {
    let target = crate::pretool::directory_targets::git_bash::drive_reading(target, Some(current));
    let named = Path::new(&*target);
    if named.has_root() && !named.is_absolute() {
        return None;
    }
    std::fs::canonicalize(current.join(named)).ok()
}

/// The directory a `cd` step moves to, which must stay inside `root`, and
/// whether the shell prints it.
pub(super) fn enter(
    tokens: &[Token],
    current: &Path,
    previous: Option<&Path>,
    root: &Path,
) -> Option<(PathBuf, bool)> {
    let [_, target] = tokens else {
        return None;
    };
    if target.1 {
        return None;
    }
    // `cd -` goes back to where the shell was before its last `cd`, which a
    // chain knows only once it has changed directory itself.
    let (directory, announce) = if target.0 == "-" {
        (previous?.to_path_buf(), true)
    } else {
        (entered(current, &target.0)?, false)
    };
    (directory.is_dir() && within(&directory, root)).then_some((directory, announce))
}
