//! `export PATH="$HOME/.cargo/bin:$PATH"; cargo test` names folders the
//! session already searches. Agents write it out of habit, and any `PATH`
//! setting left the whole line unmodeled.
//!
//! A `PATH` setting is dropped only when it is shown to change nothing: it
//! keeps `$PATH`, every folder it adds is already on the session's search
//! path, lies outside the project and the temporary folders, is not open for
//! everyone to write and is not named again on the line, and no name in a
//! folder it moves forward is held by a folder it passes. Every lookup then
//! ends where it did, also one a script or a `#!/usr/bin/env` line makes.
//!
//! Guard's own package shims stand ahead of the folders they wrap, so moving
//! `~/.cargo/bin` forward passes the `cargo` shim. [`Plain::passes_shim`]
//! says so, and such a line is answered without the setting only where Guard
//! runs the shortened text itself, or where no word on it names a shim.
//!
//! Every other `PATH` setting keeps the verdict it had, and so does every one
//! on Windows, where the path is written and searched by other rules.

use super::heredoc::line_breaks_as_separators;
use super::words::shell_assignment;
use super::MAX_PROJECTED_CHARS;
use crate::cloud_scrub_shell::{shell_tokens, ShellToken};
use crate::pretool::PathContext;
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

const MAX_FOLDERS: usize = 128;
const MAX_NAMES: usize = 32_768;

/// A command without its redundant `PATH` settings.
pub(in crate::pretool) struct Plain {
    pub(in crate::pretool) text: String,
    /// The setting let a word of `text` start a program without the package
    /// shim that wraps it, and the plain text does not.
    pub(in crate::pretool) passes_shim: bool,
}

/// The command without its `PATH` settings, or `None` when it has none or one
/// of them could change which program runs in this session. Without the
/// session's stamped path nothing is shown, so nothing is dropped.
pub(in crate::pretool) fn without_redundant_path(
    command: &str,
    context: PathContext<'_>,
) -> Option<Plain> {
    let session = crate::pretool::which_on_path::session_path()?;
    if !context.shell_home_matches {
        return None;
    }
    let shims = package_shims(context);
    without_settings(command, Some(&session), context, &temporary_roots(), &shims)
}

/// The text a sandbox plans for a command [`without_redundant_path`] answered.
/// A sink plans without the session's path, so there it reads the setting by
/// its shape and the folders it names. It judges and runs the shortened text,
/// never the setting.
pub(in crate::pretool) fn planned_without_path(
    command: &str,
    context: PathContext<'_>,
) -> Option<String> {
    let session = crate::pretool::which_on_path::session_path();
    let shims = package_shims(context);
    without_settings(
        command,
        session.as_deref(),
        context,
        &temporary_roots(),
        &shims,
    )
    .map(|plain| plain.text)
}

fn without_settings(
    command: &str,
    session: Option<&str>,
    context: PathContext<'_>,
    temporary: &[PathBuf],
    shims: &[PathBuf],
) -> Option<Plain> {
    if cfg!(windows)
        || !command.contains("PATH=")
        || command.len() > MAX_PROJECTED_CHARS
        // The reader below splits words at more characters than a shell does.
        || command
            .chars()
            .any(|c| c == '\0' || c.is_whitespace() && !matches!(c, ' ' | '\t' | '\n'))
    {
        return None;
    }
    let session = match session {
        Some(path) => Some(folders(path)?),
        None => None,
    };
    let chars: Vec<char> = command.chars().collect();
    let tokens = shell_tokens(&line_breaks_as_separators(&chars)?)?;
    let mut removed: Vec<(usize, usize)> = Vec::new();
    let mut added = Added::default();
    let mut index = 0;
    while index < tokens.len() {
        if index > 0 && !tokens[index - 1].is_control {
            index += 1;
            continue;
        }
        // Settings of other names may stand ahead of it.
        let mut at = index;
        while is_setting(&chars, tokens.get(at)) && !is_path_setting(&chars, tokens.get(at)) {
            at += 1;
        }
        let exported = at == index && spells(&chars, tokens.get(at), "export");
        let setting = at + usize::from(exported);
        if !is_path_setting(&chars, tokens.get(setting)) {
            index += 1;
            continue;
        }
        let word: String = chars[tokens[setting].start..tokens[setting].end]
            .iter()
            .collect();
        added.read(
            &word["PATH=".len()..],
            session.as_deref(),
            context,
            temporary,
        )?;
        // The characters themselves say what joins the statements: a line
        // break behind `&&` ends nothing, and a heredoc's text is no gap.
        let before = match index.checked_sub(1) {
            None => Joint::Next,
            Some(_) => {
                let word = tokens[..index]
                    .iter()
                    .rposition(|token| !token.is_control)?;
                joint(&chars[tokens[word].end..tokens[index].start])?
            }
        };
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
            let word = setting
                + 1
                + tokens[setting + 1..]
                    .iter()
                    .position(|token| !token.is_control)?;
            let after = joint(&chars[tokens[setting].end..tokens[word].start])?;
            // `then PATH=...; fi` holds nothing else, and an empty body is no
            // command at all.
            let closes = ["then", "do", "else", "elif", "fi", "done", "esac", "}"]
                .iter()
                .any(|closer| spells(&chars, tokens.get(word), closer));
            if closes || at != index || before == Joint::And && after != Joint::And {
                return None;
            }
            removed.push((tokens[index].start, tokens[word].start));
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
    let text = rest.trim().to_owned();
    if text.is_empty() || reads_setting(&text) {
        return None;
    }
    // A step that fills an added folder decides what the next one finds.
    if added.written.iter().any(|written| text.contains(written)) {
        return None;
    }
    let passed = match &session {
        Some(session) => passed_shims(&added.forward, session, shims)?,
        None => BTreeSet::new(),
    };
    let passes_shim = !passed.is_empty() && words(&text).any(|word| passed.contains(&word));
    Some(Plain { text, passes_shim })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Joint {
    /// `;` or a line break: the next statement runs either way.
    Next,
    /// `&&`: the next statement runs when this one succeeds.
    And,
}

/// What stands between two statements, when it is one plain separator.
fn joint(gap: &[char]) -> Option<Joint> {
    let text: String = gap.iter().collect();
    match text.trim() {
        "" if text.contains('\n') => Some(Joint::Next),
        ";" => Some(Joint::Next),
        "&&" => Some(Joint::And),
        _ => None,
    }
}

/// Whether the text reads the search path as a value, sets it again, reads
/// what the setting left in `$?` or `$_`, or moves the home the value was read
/// against.
/// Such text is not the same without the setting.
fn reads_setting(text: &str) -> bool {
    // The last line holds what a setting itself moves: it empties the table of
    // programs already looked up and runs a trap.
    const NOTICES: [&str; 13] = [
        "printenv", "env", "declare", "typeset", "readonly", "compgen", "where", "whereis",
        "whence", "hash", "rehash", "unhash", "trap",
    ];
    let name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let plain = text.replace("${HOME}", "$HOME");
    let moves_home = plain.match_indices("HOME").any(|(at, found)| {
        let after = plain[at + found.len()..].chars().next();
        let before = plain[..at].chars().next_back();
        before != Some('$') && !before.is_some_and(name) && !after.is_some_and(name)
    });
    let every_place = words(text).any(|word| word == "which" || word == "type")
        && text.split_whitespace().any(|word| {
            word == "--all"
                || word
                    .strip_prefix('-')
                    .is_some_and(|flags| !flags.starts_with('-') && flags.contains('a'))
        });
    // `export`, `export -p` and a bare `set` print every setting.
    let prints_all = text.split([';', '\n', '&', '|', '(', ')']).any(|step| {
        let mut step = step.split_whitespace();
        match step.next() {
            Some("export") => step.next().is_none_or(|word| word.starts_with(['-', '>'])),
            Some("set") => step.next().is_none_or(|word| word.starts_with('>')),
            _ => false,
        }
    });
    moves_home
        || every_place
        || prints_all
        || [
            "$?", "${?", "$_", "${_", "LINENO", "$path", "${path", "path=", "path+=",
        ]
        .iter()
        .any(|spelled| text.contains(spelled))
        || text.split(|c: char| !name(c)).any(|word| word == "PATH")
        || words(text).any(|word| NOTICES.contains(&word.as_str()))
}

/// The words of the text, unquoted and in lower case, each by its last part.
fn words(text: &str) -> impl Iterator<Item = String> {
    text.replace(['"', '\'', '\\'], "")
        .to_lowercase()
        .split(|c: char| c.is_whitespace() || "/;&|()<>`{}$=,".contains(c))
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>()
        .into_iter()
}

fn is_setting(chars: &[char], token: Option<&ShellToken>) -> bool {
    token.is_some_and(|token| !token.is_control && shell_assignment(chars, token).is_some())
}

/// Whether the word sets `PATH` with the name and `=` spelled unquoted.
fn is_path_setting(chars: &[char], token: Option<&ShellToken>) -> bool {
    token.is_some_and(|token| {
        !token.is_control && shell_assignment(chars, token).is_some_and(|(name, _)| name == "PATH")
    })
}

fn spells(chars: &[char], token: Option<&ShellToken>, word: &str) -> bool {
    token.is_some_and(|token| {
        !token.is_control
            && chars[token.start..token.end]
                .iter()
                .copied()
                .eq(word.chars())
    })
}

/// The folders the settings add.
#[derive(Default)]
struct Added {
    /// Each one as it is spelled below the home or the root.
    written: Vec<String>,
    /// The ones searched ahead of `$PATH`. One behind it is searched where it
    /// already was, so it changes nothing.
    forward: Vec<PathBuf>,
}

impl Added {
    /// Reads a setting's value as it is spelled, or `None` when it does more
    /// than name folders of the session's path again.
    fn read(
        &mut self,
        raw: &str,
        session: Option<&[PathBuf]>,
        context: PathContext<'_>,
        temporary: &[PathBuf],
    ) -> Option<()> {
        let quoted = raw
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'));
        let value = quoted.unwrap_or(raw);
        let mut inherited = 0;
        for entry in value.split(':') {
            if matches!(entry, "$PATH" | "${PATH}") {
                inherited += 1;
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
            // The same folder again was already looked at.
            if self
                .forward
                .contains(&PathBuf::from(folder.trim_end_matches('/')))
            {
                continue;
            }
            let plain = written
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-/+@".contains(c));
            let folder = PathBuf::from(folder.trim_end_matches('/'));
            let searched = session.is_none_or(|session| session.contains(&folder));
            if !plain || !searched || !outside_work(&folder, context, temporary) {
                return None;
            }
            self.written.push(written.trim_end_matches('/').to_owned());
            if inherited == 0 {
                self.forward.push(folder);
            }
        }
        (inherited == 1).then_some(())
    }
}

/// The names in Guard's package shims that the folders moved ahead of them
/// hold too, or `None` when one of those folders passes any other folder that
/// holds a name of its own.
fn passed_shims(
    forward: &[PathBuf],
    session: &[PathBuf],
    shims: &[PathBuf],
) -> Option<BTreeSet<String>> {
    let mut passed = BTreeSet::new();
    let mut read = 0;
    if forward.is_empty() {
        return Some(passed);
    }
    let reals: Vec<_> = session.iter().map(std::fs::canonicalize).collect();
    for folder in forward {
        let real = std::fs::canonicalize(folder).ok()?;
        let own = names(folder, &mut read)?;
        for (ahead, ahead_real) in session
            .iter()
            .zip(&reals)
            .take_while(|(ahead, _)| *ahead != folder)
        {
            if ahead_real.as_ref().is_ok_and(|ahead| *ahead == real) {
                continue;
            }
            let mut shared = names(ahead, &mut read)?;
            shared.retain(|name| own.contains(name));
            if shims.contains(ahead) {
                passed.append(&mut shared);
            } else if !shared.is_empty() {
                return None;
            }
        }
    }
    Some(passed)
}

/// The names a folder holds, in lower case, as some file systems find them in
/// either. A folder that is not there holds none.
fn names(folder: &Path, read: &mut usize) -> Option<BTreeSet<String>> {
    let entries = match std::fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(BTreeSet::new()),
        Err(_) => return None,
    };
    let mut found = BTreeSet::new();
    for entry in entries {
        *read += 1;
        if *read > MAX_NAMES {
            return None;
        }
        found.insert(entry.ok()?.file_name().to_str()?.to_lowercase());
    }
    Some(found)
}

/// Where Guard keeps the shims it puts ahead of package managers.
fn package_shims(context: PathContext<'_>) -> Vec<PathBuf> {
    let default = context
        .home_dir
        .map(|home| Path::new(home).join(".hol-guard"));
    context
        .guard_home
        .map(PathBuf::from)
        .into_iter()
        .chain(default)
        .map(|home| home.join("package-shims").join("bin"))
        .collect()
}

fn temporary_roots() -> Vec<PathBuf> {
    ["/tmp", "/var", "/private"]
        .iter()
        .map(PathBuf::from)
        .chain(std::fs::canonicalize(std::env::temp_dir()))
        .collect()
}

/// Whether the folder is one neither the project nor a temporary folder
/// holds, so nothing the session writes there without a review fills it.
fn outside_work(folder: &Path, context: PathContext<'_>, temporary: &[PathBuf]) -> bool {
    let climbs = folder
        .components()
        .any(|part| matches!(part, Component::ParentDir));
    let (Ok(real), Some(cwd)) = (std::fs::canonicalize(folder), context.cwd) else {
        return false;
    };
    let Ok(real_cwd) = std::fs::canonicalize(cwd) else {
        return false;
    };
    let within = |root: &Path| real.starts_with(root) || folder.starts_with(root);
    !climbs
        && !within(Path::new(cwd))
        && !within(&real_cwd)
        && !crate::pretool::guard_launcher_name::in_working_tree(
            &folder.join("program"),
            Path::new(cwd),
            context.home_dir.map(Path::new),
        )
        && !temporary.iter().any(|root| within(root))
        && !open_to_all(&real)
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

#[cfg(all(test, unix))]
#[path = "env_prefix_redundant_path_tests.rs"]
mod tests;

#[cfg(all(test, windows))]
#[path = "env_prefix_redundant_path_windows_tests.rs"]
mod windows_tests;
