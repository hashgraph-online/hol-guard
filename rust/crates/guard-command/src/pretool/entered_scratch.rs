//! The temporary folder of the user's that a leading `cd` enters.
//!
//! Agents make a folder below `/tmp` for a reproduction or a set of notes and
//! work in it: `cd /tmp/repro && python3 - <<'PY'`. It holds no repository, so
//! the launch had no root for it and the command kept a review that the same
//! text does not get in a project. A session may already be opened on such a
//! folder, with the sandbox rooted there. This names the folder for a command
//! that enters it, so that the run is held to it in the same way.
//!
//! The root is the folder that is entered and never one above it.

use std::path::{Path, PathBuf};

use super::workspace_contained::scratch::{behind_root_alias, own_steps};

/// [`own_folder`] for a `command` that runs a Python program typed into it and
/// after that only reads.
///
/// The program is all in view. A script, a build or a test runner started in
/// such a folder runs files that nobody described, with no project to say what
/// they are, and keeps its review, as does a save made by the shell. After
/// `||` the program runs where the `cd` failed.
pub(super) fn entered_scratch(command: &str, target: &Path, home: &str) -> Option<PathBuf> {
    let (written, next) = super::contained_wrapper_plan::leading_cd(command, home)?;
    if next.starts_with("||") || !types_python_then_reads(next) {
        return None;
    }
    // The box holds the folder itself, so a `cd` through a link beside it would
    // fail in there. The link macOS keeps for `/tmp` is in every box.
    let folder = own_folder(target, home)?;
    (behind_root_alias(&written) == folder).then_some(folder)
}

/// Whether `next`, from the operator after the `cd`, is Python reading its
/// program from the command, `python3 - <<'E'` or `python3 -u <<'E'`, with
/// only readers behind it. The options listed take no value, so none of them
/// names a file or a module.
fn types_python_then_reads(next: &str) -> bool {
    let step = next.trim_start_matches(['&', ';', ' ', '\t', '\n']);
    let Some((head, body)) = step.split_once('\n') else {
        return false;
    };
    let Some((program, fed)) = head.split_once("<<") else {
        return false;
    };
    let mut words = program.split_whitespace();
    let typed = matches!(words.next(), Some("python" | "python3"))
        && words.all(|word| {
            word.strip_prefix('-')
                .is_some_and(|flags| flags.chars().all(|flag| "BEIOSqsu".contains(flag)))
        });
    let fed = fed.trim_start();
    let end = fed
        .find(|letter: char| letter.is_whitespace() || ";|&".contains(letter))
        .unwrap_or(fed.len());
    let (word, beside) = fed.split_at(end);
    // An open quote would carry the word on into the lines below it.
    let quoted = ['\'', '"']
        .into_iter()
        .find_map(|quote| word.strip_prefix(quote)?.strip_suffix(quote));
    // The shell runs `$(...)` in the program itself unless the word is quoted.
    let literal = quoted.is_some() || !body.contains(['$', '`', '\\']);
    let word = quoted.unwrap_or(word);
    let mut lines = body.lines();
    typed
        && literal
        && !word.is_empty()
        && word
            .chars()
            .all(|letter| letter.is_ascii_alphanumeric() || letter == '_')
        && ends_the_step(beside)
        && only_reads(beside)
        && lines.any(|line| line == word)
        && lines.all(only_reads)
}

/// Redirects that name no file of the user's.
const QUIET: [&str; 2] = ["2>&1", "2>/dev/null"];

/// Whether `beside`, what stands after the end word on the program's own line,
/// gives the program nothing but [`QUIET`] redirects. In `python3 <<'E' cat`
/// the last word is no reader: it names the script Python runs.
fn ends_the_step(beside: &str) -> bool {
    beside
        .split_whitespace()
        .find(|word| !QUIET.contains(word))
        .is_none_or(|word| word.starts_with([';', '|', '&']))
}

/// Whether every step of `text` is a plain reader or prints, with no expansion
/// and no redirect that names a file.
fn only_reads(text: &str) -> bool {
    let words: Vec<_> = text
        .split_whitespace()
        .filter(|word| !QUIET.contains(word))
        .collect();
    let text = words.join(" ").replace("&&", ";");
    !text.contains([
        '<', '>', '&', '$', '`', '(', ')', '{', '}', '\\', '*', '?', '[', '~',
    ]) && text.split([';', '|']).all(|step| {
        matches!(
            step.split_whitespace().next(),
            None | Some("cat" | "echo" | "head" | "ls" | "tail" | "true" | "wc")
        )
    })
}

/// The real path of `target` when it is a folder strictly below a temporary
/// directory that only this user can change, in no repository and not below
/// home. A repository has a root of its own, and its Git data has to stay in
/// view of the box, so a folder inside one is not taken here.
fn own_folder(target: &Path, home: &str) -> Option<PathBuf> {
    let uid = nix::unistd::getuid().as_raw();
    let folder = std::fs::canonicalize(target).ok()?;
    let home = std::fs::canonicalize(home).ok()?;
    if folder.starts_with(&home) || home.starts_with(&folder) {
        return None;
    }
    let base = std::fs::canonicalize("/tmp")
        .ok()
        .into_iter()
        .chain(super::git_routes::private_temporary_base(&folder, uid))
        .find(|base| folder.starts_with(base) && folder != *base)?;
    let plain = folder
        .ancestors()
        .take_while(|directory| *directory != base)
        .all(|directory| {
            // Guard keeps the temporary files of every session under a name of
            // its own, and those belong to the session they were made for.
            let kept = directory.file_name().is_none_or(|name| {
                let name = name.to_string_lossy().to_ascii_lowercase();
                name.starts_with('.') || name.starts_with("hol-guard")
            });
            !kept && std::fs::symlink_metadata(directory.join(".git")).is_err()
        });
    // Another user who may write to any folder on the way could put a
    // different one in its place between the check and the launch.
    (plain && folder.is_dir() && own_steps(&folder) && !shared_by_sessions(&folder))
        .then_some(folder)
}

/// Whether `folder` is the part of an agent's scratch tree above one session,
/// `claude-<uid>` or `claude-<uid>/<project>`. A box rooted there could write
/// to every session's files.
fn shared_by_sessions(folder: &Path) -> bool {
    folder
        .iter()
        .rev()
        .take(2)
        .filter_map(|name| name.to_str()?.strip_prefix("claude-"))
        .any(|uid| !uid.is_empty() && uid.bytes().all(|byte| byte.is_ascii_digit()))
}

#[cfg(test)]
#[path = "entered_scratch_tests.rs"]
mod tests;
