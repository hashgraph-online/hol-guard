//! Bun named by its home install, `~/.bun/bin/bun`, as Bun's installer tells
//! users to run it. The workspace splitter refuses any other word that starts
//! with `~`.

use super::Link;
use crate::pretool::sink_peel::Token;
use std::path::{Path, PathBuf};

/// Bun as its installer's instructions spell it, from the home directory.
pub(super) const HOME_BUN: &str = "~/.bun/bin/bun";
/// What `HOME_BUN` reads as once the splitter has proved its `~`: a
/// private-use character no command text may hold, so only that rewrite
/// produces it.
pub(super) const HOME_BUN_MARK: char = '\u{E000}';
/// The characters the lexer reads as a break between words on one line.
const BLANK: [char; 2] = [' ', '\t'];

/// `command` with each `~/.bun/bin/bun` that starts a command read as Bun's
/// home install, or `None` when the text already holds the mark. The shell
/// expands only an unquoted `~` at the start of a word, and a command starts
/// the text or follows `&&`, `;` or a group opener and spaces or tabs; any
/// other `~` stays as written, which keeps the text unread.
pub(super) fn marked(command: &str, home: Option<&str>) -> Option<String> {
    if command.contains(HOME_BUN_MARK) {
        return None;
    }
    let Some(_) = home else {
        return Some(command.to_owned());
    };
    let mut marked = String::with_capacity(command.len());
    let mut rest = command;
    while let Some(index) = rest.find(HOME_BUN) {
        marked.push_str(&rest[..index]);
        rest = &rest[index + HOME_BUN.len()..];
        let before = marked.trim_end_matches(BLANK);
        let starts_command = before.is_empty()
            || (before.len() < marked.len()
                && ["&&", ";", "(", "{"]
                    .iter()
                    .any(|opener| before.ends_with(opener)));
        if starts_command && rest.starts_with(BLANK) {
            marked.push(HOME_BUN_MARK);
            marked.push_str(&HOME_BUN[1..]);
        } else {
            marked.push_str(HOME_BUN);
        }
    }
    marked.push_str(rest);
    Some(marked)
}

/// Whether the mark appears only as the first word of a command, spelling
/// Bun's home install. Inside quotes the rewrite cannot tell a command from
/// text, so a mark the lexer read anywhere else keeps the list unread.
pub(super) fn marks_only_start_commands(tokens: &[Token], commands: &[(Link, &[Token])]) -> bool {
    let marks = tokens
        .iter()
        .filter(|token| token.0.contains(HOME_BUN_MARK))
        .count();
    let launchers = commands
        .iter()
        .filter(|(_, tokens)| {
            tokens
                .first()
                .is_some_and(|first| first.0.strip_prefix(HOME_BUN_MARK) == Some(&HOME_BUN[1..]))
        })
        .count();
    marks == launchers
}

/// The Bun `~/.bun/bin/bun` starts: the installer's `bun.exe` in that
/// directory, as Git Bash finds it. A file named plain `bun` is not taken:
/// the planner launches only the `bun.exe` image, so such a list keeps its
/// review rather than reaching a sandbox that cannot start it.
pub(super) fn runtime(home: &str) -> Option<PathBuf> {
    let path = Path::new(home).join(".bun").join("bin").join("bun.exe");
    path.is_file()
        .then(|| std::fs::canonicalize(&path).ok())
        .flatten()
}
