//! A Python script the command writes to a temporary folder of the user's and
//! then runs, such as `cat > "$DIR/sum.py" <<'PY' … PY`, with the folder
//! spelled out, followed by `python3 "$DIR/sum.py" notes.json | tail -5`.
//!
//! The script does not exist when Guard answers, so nothing can read it, lend
//! it to the sandbox or bind it. The two parts are judged one at a time
//! instead, as if they had been issued one after the other: the write must
//! pass as if it were the whole command, and the rest must run contained with
//! the program spelled where the file would be read (`python3 - <<'PY'`), so
//! every screen reads the very text the command holds. The sink then writes
//! the file outside the sandbox, once Guard proves the write again, and
//! judges the rest once more against the real file before anything in it
//! runs. The chain therefore admits nothing its parts would not admit
//! separately.
use super::allowed;
use super::worktree::characterised;
use crate::pretool::workspace_contained::entry::{serves, unread::PYTHON_OPTIONS};
use crate::pretool::workspace_contained::{mark_contained, REASON};
use crate::pretool::PathContext;
use crate::shell_structure::{extract_heredocs, ShellHeredoc};
use guard_contracts::PreToolResultV1;
use serde_json::Value;
use std::path::{Component, Path};

/// The reason this split carries. The sink reads it from the receipt to plan
/// the same split, so it must stay an exact constant.
pub(crate) const REASON_TEXT: &str = concat!(
    "HOL Guard writes this script to the temporary folder directly, outside the ",
    "sandbox, once it proves the write again, then judges the rest of the command ",
    "again against the written file and runs it there: directly when it passes on ",
    "its own, otherwise inside a protected workspace sandbox (no network, no home ",
    "access, no PTY or Docker socket), where every program it starts, including ",
    "children of an interpreter, runs contained and can write only the workspace, ",
    "$TMPDIR and a private scratch $HOME.",
);

/// The longest command split here. The program is judged a second time in
/// place of its file, so the bound keeps that reading short.
const MAX_TEXT: usize = 48 * 1024;

/// The parts of a split chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Parts {
    /// The folder change and the folders the command starts with, and the
    /// write itself. Runs outside the sandbox.
    pub(crate) write: String,
    /// Everything after the write, entered in the same folder and judged
    /// again once the file exists.
    pub(crate) rest: String,
    /// `rest` with the program in place of the file, as Guard judges it
    /// before the file exists.
    pub(crate) spelled: String,
    /// The file, as the write and the launch both spell it.
    pub(crate) script: String,
}

/// `[cd DIR &&] [mkdir -p DIR &&] cat > FILE <<'END' … END` and what follows,
/// or `None` for any other shape. Classification and the sink both split with
/// this.
pub(crate) fn split(text: &str) -> Option<Parts> {
    if text.len() > MAX_TEXT || text.contains(['\r', '\0']) {
        return None;
    }
    let heredocs = extract_heredocs(text);
    let [heredoc] = heredocs.as_slice() else {
        return None;
    };
    let plain_end = !heredoc.delimiter.is_empty()
        && heredoc
            .delimiter
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_');
    // A heredoc the shell expands writes text Guard has not read.
    if !heredoc.quoted || heredoc.strip_tabs || !plain_end {
        return None;
    }
    let chars: Vec<char> = text.chars().collect();
    let slice = |from: usize, to: usize| -> Option<String> {
        chars.get(from..to).map(|part| part.iter().collect())
    };
    let closing = slice(heredoc.body_end, heredoc.end)?;
    if closing.trim_end_matches('\n') != heredoc.delimiter {
        return None;
    }
    let declared = slice(heredoc.operator_start, heredoc.declaration_end)?;
    let same_line = slice(heredoc.declaration_end, heredoc.body_start)?;
    let (redirect, tail) = written_after(same_line.trim_end_matches('\n'))?;
    let head = slice(0, heredoc.operator_start)?;
    let (entered, script) = head_steps(&format!("{head}{redirect}"))?;
    let after = slice(heredoc.end, chars.len())?;
    let rest = format!("{tail}\n{after}");
    let rest = rest.trim();
    if rest.is_empty() {
        return None;
    }
    let rest = format!("{entered}{rest}");
    let spelled = spelled(&rest, &script, heredoc)?;
    Some(Parts {
        write: format!(
            "{}{declared}{redirect}\n{}{}",
            head.trim_start(),
            heredoc.body,
            heredoc.delimiter
        ),
        rest,
        spelled,
        script,
    })
}

/// The text between a heredoc's declaration and the end of its line: the file
/// when the redirect follows the heredoc, and the steps joined on that line.
fn written_after(line: &str) -> Option<(String, String)> {
    let end = line.find([';', '&', '|']).unwrap_or(line.len());
    let (redirect, joined) = line.split_at(end);
    let tail = match joined.strip_prefix("&&") {
        Some(tail) => tail,
        None if joined.is_empty() => joined,
        // `;;`, `;&`, a pipe or a background job is no step after the write.
        None => joined
            .strip_prefix(';')
            .filter(|tail| !tail.starts_with([';', '&']))?,
    };
    if tail.starts_with('&') || (!joined.is_empty() && tail.trim().is_empty()) {
        return None;
    }
    let redirect = redirect.trim_end();
    if !redirect.trim_start().is_empty() && !redirect.trim_start().starts_with('>') {
        return None;
    }
    Some((redirect.to_owned(), tail.trim().to_owned()))
}

/// The leading `cd DIR && ` to enter again before the rest, and the file the
/// last step writes, when every step only enters a folder, makes temporary
/// folders or writes that one file.
fn head_steps(head: &str) -> Option<(String, String)> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+,@:~ \t\n;&>".contains(c);
    if !head.chars().all(plain) {
        return None;
    }
    let steps = head.replace("&&", "\n");
    if steps.contains('&') || steps.contains(";;") {
        return None;
    }
    let steps: Vec<&str> = steps
        .split([';', '\n'])
        .map(str::trim)
        .filter(|step| !step.is_empty())
        .collect();
    let (write, before) = steps.split_last()?;
    let mut entered = String::new();
    for (index, step) in before.iter().enumerate() {
        let words: Vec<&str> = step.split_whitespace().collect();
        match words.as_slice() {
            ["cd", folder] if index == 0 && !folder.starts_with('-') => {
                entered = format!("cd {folder} && ");
            }
            ["mkdir", "-p", folders @ ..]
                if !folders.is_empty() && folders.iter().all(|folder| temporary(folder)) => {}
            _ => return None,
        }
    }
    let file = write
        .strip_prefix("cat")?
        .trim_start()
        .strip_prefix('>')?
        .trim();
    (temporary(file) && Path::new(file).extension().is_none_or(|kind| kind == "py"))
        .then(|| (entered, file.to_owned()))
}

/// Whether `word` spells, in full and in plain characters, a path below a
/// temporary folder that no step can climb out of or hide in.
fn temporary(word: &str) -> bool {
    let path = Path::new(word);
    let mut parts = path.components();
    word.chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-+,@".contains(c))
        && !word.ends_with('/')
        && parts.next() == Some(Component::RootDir)
        && parts.all(|part| {
            matches!(part, Component::Normal(name)
                if !name.as_encoded_bytes().starts_with(b"."))
        })
        && !word.split('/').any(|part| part == ".")
        && crate::pretool::workspace_contained::scratch::in_temporary(&resolved(path))
}

/// `path` with its nearest standing folder resolved, so `/tmp/x` reads as the
/// folder macOS keeps behind that link.
fn resolved(path: &Path) -> std::path::PathBuf {
    for folder in path.ancestors() {
        if let Ok(standing) = std::fs::canonicalize(folder) {
            // Joining nothing would add a slash, which no file answers to.
            return match path.strip_prefix(folder) {
                Ok(below) if below != Path::new("") => standing.join(below),
                _ => standing,
            };
        }
    }
    path.to_path_buf()
}

/// `rest` with the program fed where it named the file, when it names the
/// file once, as the script a Python interpreter runs. A second mention could
/// replace the file or read it back, and a loop repeats the same program.
fn spelled(rest: &str, script: &str, heredoc: &ShellHeredoc) -> Option<String> {
    let name = Path::new(script).file_name()?.to_str()?;
    let mut named = rest.match_indices(name);
    let (at, _) = named.next()?;
    let end = at + name.len();
    let start = end.checked_sub(script.len())?;
    if named.next().is_some() || rest.get(start..end) != Some(script) {
        return None;
    }
    let after = &rest[end..];
    if !(after.is_empty() || after.starts_with([' ', '\t', '\n', ';', '|', '&', ')'])) {
        return None;
    }
    let before = rest[..start].strip_suffix([' ', '\t'])?;
    let mut words = before
        .rsplit(['\n', ';', '|', '&', '('])
        .next()?
        .split([' ', '\t'])
        .rev()
        .filter(|word| !word.is_empty());
    let program = words.find(|word| !PYTHON_OPTIONS.contains(word))?;
    let version = program.rsplit('/').next()?.strip_prefix("python")?;
    if !version.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }
    // The body follows the line that names the file, so that line must end.
    let line = after.find('\n').map_or(rest.len(), |line| end + line);
    if rest[..line].ends_with('\\') {
        return None;
    }
    let (delimiter, body) = (&heredoc.delimiter, &heredoc.body);
    let fed = format!(
        "{}- <<'{delimiter}'{}\n{body}{delimiter}{}",
        &rest[..start],
        &rest[end..line],
        &rest[line..]
    );
    // Quoted text, a comment or another heredoc around the launch would read
    // the program as something else.
    match extract_heredocs(&fed).as_slice() {
        [only] if only.quoted && only.body == *body && only.delimiter == *delimiter => Some(fed),
        _ => None,
    }
}

/// Whether the write lands in a new file, or in a plain one of the user's that
/// has no other name and takes no other account's writes, inside a temporary
/// folder that already stands and is as closed. A name straight in the shared
/// folder, or in a folder the command has yet to make there, could be taken by
/// another account first, so a chain that writes to one keeps its review.
#[cfg(unix)]
fn lands_in_own_folder(script: &str) -> bool {
    use crate::pretool::workspace_contained::scratch::{in_temporary, own_steps};
    use std::os::unix::fs::MetadataExt;
    // Only the folder is resolved: a link in the file's own place is refused.
    let script = Path::new(script);
    let (Some(folder), Some(name)) = (script.parent(), script.file_name()) else {
        return false;
    };
    let script = resolved(folder).join(name);
    let plain = match std::fs::symlink_metadata(&script) {
        Ok(standing) => {
            standing.is_file()
                && standing.uid() == nix::unistd::getuid().as_raw()
                && standing.mode() & 0o022 == 0
                && standing.nlink() == 1
        }
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    };
    let Some(standing) = script.ancestors().skip(1).find(|folder| folder.is_dir()) else {
        return false;
    };
    plain && in_temporary(standing) && own_steps(standing)
}

#[cfg(not(unix))]
fn lands_in_own_folder(_script: &str) -> bool {
    false
}

/// The chain as a proven write followed by a contained run of the script, or
/// `raw` unchanged when either part would not pass on its own.
pub(super) fn rejudge(
    raw: PreToolResultV1,
    payload: &Value,
    context: PathContext<'_>,
    (harness, event): (&str, &str),
    evaluate: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    // The sink that writes the file on the host exists only on macOS and
    // Linux, and the rest runs contained only where contained entry is on.
    if raw.minimum_action != "review" || raw.action.sensitive_target || !characterised(&raw) {
        return raw;
    }
    let Some(command) = super::super::extract_generic_signals(payload)
        .ok()
        .and_then(|signals| signals.command)
    else {
        return raw;
    };
    let Some(parts) = split(&command).filter(|parts| lands_in_own_folder(&parts.script)) else {
        return raw;
    };
    // A call that names its own folder is not entered here: the parts are
    // judged and launched from the session's folder.
    if payload.pointer("/tool_input/cwd").is_some()
        || !serves(context.guard_home, harness, event, payload)
    {
        return raw;
    }
    let judged = |part: &str| {
        let projected = super::super::payload_with_command(payload, &command, part);
        (projected != *payload).then(|| evaluate(&projected))
    };
    let admitted = judged(&parts.write).is_some_and(|write| allowed(&write))
        && judged(&parts.spelled).is_some_and(|rest| {
            allowed(&rest)
                || (rest.minimum_action == "sandbox-required"
                    && rest.reason_code == REASON
                    && rest.reason != super::REASON_TEXT
                    && rest.reason != super::worktree::REASON_TEXT)
        });
    if !admitted {
        return raw;
    }
    let mut result = raw;
    mark_contained(&mut result);
    result.reason = REASON_TEXT.into();
    result
}

#[cfg(test)]
#[cfg(unix)]
#[path = "contained_written_script_tests.rs"]
mod tests;
