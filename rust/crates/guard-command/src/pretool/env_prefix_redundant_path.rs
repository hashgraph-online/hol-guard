//! `export PATH="$HOME/.cargo/bin:$PATH"; cargo test` names folders the
//! session already searches. Agents write it out of habit, and any `PATH`
//! setting left the whole line unmodeled.
//!
//! A `PATH` setting is dropped here only when it is shown to change nothing:
//! it keeps `$PATH`, every folder it adds is already on the session's search
//! path, lies outside the project and the temporary folders, is not open for
//! everyone to write and is not named again on the line, and each word left
//! finds the same program in the new order as in the old. Any other `PATH`
//! setting keeps the verdict it had, and so does every one on Windows, where
//! the path is written and searched by other rules.

use super::heredoc::line_breaks_as_separators;
use super::words::assignment;
use super::{COMMAND_SEPARATORS, MAX_PROJECTED_CHARS};
use crate::cloud_scrub_shell::{shell_tokens, ShellToken};
use crate::pretool::PathContext;
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

const MAX_WORDS: usize = 512;
const MAX_FOLDERS: usize = 128;

/// The command without its redundant `PATH` settings, or `None` when it has
/// none or one of them could change which program runs.
pub(in crate::pretool) fn without_redundant_path(
    command: &str,
    context: PathContext<'_>,
) -> Option<String> {
    if cfg!(windows)
        || !command.contains("PATH=")
        || command.len() > MAX_PROJECTED_CHARS
        || command.contains(['\r', '\0'])
    {
        return None;
    }
    let session = crate::pretool::which_on_path::session_path()
        .or_else(|| std::env::var("PATH").ok())
        .and_then(|path| folders(&path))?;
    let chars: Vec<char> = command.chars().collect();
    let tokens = shell_tokens(&line_breaks_as_separators(&chars)?)?;
    let mut removed: Vec<(usize, usize)> = Vec::new();
    let mut orders = Vec::new();
    let mut added = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        let starts = index == 0
            || tokens[index - 1].is_control
                && COMMAND_SEPARATORS.contains(&tokens[index - 1].value.as_str());
        if !starts {
            index += 1;
            continue;
        }
        // Settings of other names may stand ahead of it.
        let mut at = index;
        while is_setting(tokens.get(at)) && !is_path_setting(&chars, tokens.get(at)) {
            at += 1;
        }
        let exported = at == index && tokens.get(at).is_some_and(|token| token.value == "export");
        let setting = at + usize::from(exported);
        if !is_path_setting(&chars, tokens.get(setting)) {
            index += 1;
            continue;
        }
        let word: String = chars[tokens[setting].start..tokens[setting].end]
            .iter()
            .collect();
        orders.push(search_order(
            &word["PATH=".len()..],
            &session,
            context,
            &mut added,
        )?);
        let next = tokens.get(setting + 1)?;
        if !next.is_control {
            // `PATH=... cargo test`, but not `export PATH=... OTHER=...`.
            if exported {
                return None;
            }
            removed.push((tokens[setting].start, next.start));
        } else {
            // A setting of its own always succeeds, so it goes together with
            // the separator behind it, where that leaves the rest of the
            // list running under the same conditions.
            let before = index.checked_sub(1).map(|at| tokens[at].value.as_str());
            let kept = match before {
                None | Some(";") => matches!(next.value.as_str(), ";" | "&&"),
                Some("&&") => next.value == "&&",
                _ => false,
            };
            if !kept || at != index {
                return None;
            }
            removed.push((tokens[index].start, tokens.get(setting + 2)?.start));
        }
        index = setting + 1;
    }
    if removed.is_empty() {
        return None;
    }
    let mut rest = String::with_capacity(command.len());
    let mut cursor = 0;
    for (start, end) in removed {
        rest.extend(&chars[cursor..start]);
        cursor = end;
    }
    rest.extend(&chars[cursor..]);
    let rest = rest.trim().to_owned();
    // Text that reads the value, sets it again, or moves the home the value
    // was read against is not the same text without the setting.
    if rest.is_empty() || names(&rest, "PATH") || rest.contains("HOME=") {
        return None;
    }
    // A step that fills an added folder decides what the next one finds.
    if added.iter().any(|written| rest.contains(written.as_str())) {
        return None;
    }
    let words = program_words(&rest)?;
    orders
        .iter()
        .all(|order| {
            words
                .iter()
                .all(|word| found(order, word) == found(&session, word))
        })
        .then_some(rest)
}

fn is_setting(token: Option<&ShellToken>) -> bool {
    token.is_some_and(|token| !token.is_control && assignment(token).is_some())
}

/// Whether the word sets `PATH` with the name and `=` spelled unquoted.
fn is_path_setting(chars: &[char], token: Option<&ShellToken>) -> bool {
    token.is_some_and(|token| {
        !token.is_control && chars[token.start..token.end].starts_with(&['P', 'A', 'T', 'H', '='])
    })
}

/// The folders searched after a setting whose value is spelled `raw`, or
/// `None` when it does more than put session folders in another order. Each
/// folder it names goes to `added`, spelled from the home or the root.
fn search_order(
    raw: &str,
    session: &[PathBuf],
    context: PathContext<'_>,
    added: &mut Vec<String>,
) -> Option<Vec<PathBuf>> {
    let quoted = raw
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'));
    let value = quoted.unwrap_or(raw);
    let mut order = Vec::new();
    let mut inherited = 0;
    for entry in value.split(':') {
        if matches!(entry, "$PATH" | "${PATH}") {
            inherited += 1;
            order.extend_from_slice(session);
            continue;
        }
        let home = ["$HOME/", "${HOME}/", "~/"]
            .iter()
            .find_map(|prefix| entry.strip_prefix(prefix))
            // Quotes keep `~` as it is written.
            .filter(|_| quoted.is_none() || !entry.starts_with('~'));
        let folder = match home {
            Some(below) => format!("{}/{below}", context.home_dir?.trim_end_matches('/')),
            None => entry.to_owned(),
        };
        let written = home.unwrap_or(entry);
        let plain = written
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/+@".contains(c));
        let folder = PathBuf::from(folder.trim_end_matches('/'));
        if !plain || !session.contains(&folder) || !outside_work(&folder, context) {
            return None;
        }
        added.push(written.trim_end_matches('/').to_owned());
        order.push(folder);
    }
    (inherited == 1).then_some(order)
}

/// Whether the folder is one neither the project nor a temporary folder
/// holds, so nothing the session writes there without a review fills it.
fn outside_work(folder: &Path, context: PathContext<'_>) -> bool {
    let climbs = folder
        .components()
        .any(|part| matches!(part, Component::ParentDir));
    let Ok(real) = std::fs::canonicalize(folder) else {
        return false;
    };
    let project = context
        .cwd
        .and_then(|cwd| std::fs::canonicalize(cwd).ok())
        .is_some_and(|cwd| !real.starts_with(cwd));
    let temporary = [Path::new("/tmp"), Path::new("/var"), Path::new("/private")]
        .iter()
        .any(|root| real.starts_with(root) || folder.starts_with(root))
        || std::fs::canonicalize(std::env::temp_dir()).is_ok_and(|root| real.starts_with(root));
    !climbs && project && !temporary && !open_to_all(&real)
}

/// The folders of a search path. One that is not absolute depends on where
/// the shell stands, so a path holding one is not compared.
fn folders(path: &str) -> Option<Vec<PathBuf>> {
    let folders: Vec<PathBuf> = path
        .split(':')
        .map(|entry| match entry.trim_end_matches('/') {
            "" => PathBuf::from(entry),
            trimmed => PathBuf::from(trimmed),
        })
        .collect();
    (folders.len() <= MAX_FOLDERS && folders.iter().all(|folder| folder.is_absolute()))
        .then_some(folders)
}

/// The first folder of `order` that holds a program of this name.
fn found<'a>(order: &'a [PathBuf], word: &str) -> Option<&'a PathBuf> {
    order.iter().find(|folder| {
        std::fs::metadata(folder.join(word)).is_ok_and(|data| data.is_file() && runs(&data))
    })
}

/// Whether any account may put a program in the folder.
#[cfg(unix)]
fn open_to_all(folder: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(folder).map_or(true, |data| data.permissions().mode() & 0o002 != 0)
}

#[cfg(not(unix))]
fn open_to_all(_: &Path) -> bool {
    true
}

#[cfg(unix)]
fn runs(data: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    data.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn runs(_: &std::fs::Metadata) -> bool {
    false
}

/// Every word of the text that could name a program, wherever it stands: a
/// command, an argument `xargs` or `env` runs, or a line of a script.
fn program_words(text: &str) -> Option<BTreeSet<String>> {
    let plain = text.replace(['"', '\'', '\\'], "");
    let words: BTreeSet<String> = plain
        .split(|c: char| !(c.is_ascii_alphanumeric() || "._-+@/".contains(c)))
        .filter(|word| !word.is_empty() && !word.contains('/') && !word.starts_with('-'))
        .map(str::to_owned)
        .collect();
    (words.len() <= MAX_WORDS).then_some(words)
}

/// Whether `text` holds `name` as a word of its own.
fn names(text: &str, name: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|word| word == name)
}

#[cfg(all(test, unix))]
#[path = "env_prefix_redundant_path_tests.rs"]
mod tests;

#[cfg(all(test, windows))]
#[path = "env_prefix_redundant_path_windows_tests.rs"]
mod windows_tests;
