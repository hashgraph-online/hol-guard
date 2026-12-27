//! A script the command writes and runs, beside another script it only names.
//!
//! `cat > /tmp/w/g.py <<'PY' ... PY`, `python3 /tmp/w/g.py` and then
//! `python3 tools/check.py` each reach review on their own. Together they
//! blocked with no approval left to give: one reader asks that the text wrote
//! every script it launches, the other that it wrote none. A program spelled
//! on standard input, `python3 - <<'PY'`, beside the written one met the same
//! two readers.
//!
//! So did a second run of a scratch script: the first run left the file
//! behind, the next command spells a corrected text for it, and a write that
//! fails would run the text from before. `cp new.py g.py; python3 g.py`
//! reaches review whatever `g.py` held. Here the text from before is read as
//! well, so the programs either text names count toward the owners.
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::native_command_controls::unmodeled::compound::inline_sources::commands;
use crate::pretool::PathContext;

use super::{folders, launch, runs, steps, unquoted_path, Step};

/// The most text of an overwritten script that is read.
const EARLIER_TEXT_LIMIT: u64 = 256 * 1024;

/// Which text a launch of a written script runs.
#[derive(PartialEq)]
pub(super) enum Runs {
    /// The text the command spells.
    Spelled,
    /// That text or, where the write fails, the one the file at the script's
    /// path held before the command. Nothing else can stand there.
    SpelledOrEarlier,
}

/// What is left of a command once the launches of its own scripts are out.
pub(in super::super) struct Remaining {
    /// The command without its redirects.
    pub(in super::super) bare: String,
    /// The command with its redirects.
    pub(in super::super) shell: String,
    /// The text each overwritten script held before the command, which still
    /// runs where the write is skipped or fails.
    pub(in super::super) earlier: Vec<String>,
}

/// `bare` and `shell`, the command without and with its redirects, where every
/// launch of a script the command wrote itself is replaced by `test`, so only
/// the other launches are left to judge. `None` when the command launches no
/// such script, or one of them may hold a text that is neither spelled here
/// nor read: the mix is never judged more loosely than that launch alone.
///
/// The arguments and redirects of a replaced launch stay in the text, so a
/// redirect over the other script still counts against it.
pub(in super::super) fn without_written_launches(
    text: &str,
    bare: &str,
    shell: &str,
    context: PathContext<'_>,
) -> Option<Remaining> {
    let steps = steps(&launch::with_leading_settings(text))?;
    let (mut own, mut earlier) = (Vec::new(), Vec::new());
    for (index, step) in steps.iter().enumerate() {
        let Some(run) = launch(&step.words).filter(|_| !step.fed) else {
            continue;
        };
        let writes = |(at, step): (usize, &Step)| {
            step.writes.as_deref().is_some_and(|written| {
                written == run.path
                    || folders::same_file(&steps, at, written, index, &run.path, context)
            })
        };
        if !steps.iter().enumerate().any(writes) {
            continue;
        }
        if runs(&steps, index, &run, text, context)? == Runs::SpelledOrEarlier {
            earlier.extend(texts_before(&steps, index, &run, context)?);
        }
        own.push(run.path);
    }
    if own.is_empty() {
        return None;
    }
    Some(Remaining {
        bare: without(bare, &own)?,
        shell: without(shell, &own)?,
        earlier,
    })
}

/// The texts the script of `run` can have held before the command, one for
/// each file its path can name where a file stood. `None` when the launch
/// could run a file other than those, or the text of one cannot be read: a
/// link, a device, a file too large, or a relative path after a `cd` this
/// reader cannot follow. `None` as well when such a text is a command Guard
/// blocks outright where it is spelled.
fn texts_before(
    steps: &[Step],
    index: usize,
    run: &launch::Launch,
    context: PathContext<'_>,
) -> Option<Vec<String>> {
    // Node takes `..` from the text, while the reads below follow a link in
    // front of it, so the two could name different files.
    if run.path.split('/').any(|part| part == "..") {
        return None;
    }
    // A relative path in the old text is read from the folder the shell is in
    // by then, which a `cd` may have changed or not.
    let standing = folders::standing(steps, index, context).unwrap_or_default();
    let mut texts = Vec::new();
    for path in folders::places(&run.path, steps, index, context)? {
        texts.extend(text_before(run, &path, &standing, context)?);
    }
    Some(texts)
}

/// The text of the script at `path`, or `Some(None)` when nothing stands there.
fn text_before(
    run: &launch::Launch,
    path: &Path,
    standing: &[PathBuf],
    context: PathContext<'_>,
) -> Option<Option<String>> {
    match std::fs::symlink_metadata(path) {
        Ok(found) if found.is_file() && found.len() <= EARLIER_TEXT_LIMIT => {
            let mut text = String::new();
            crate::runtime_read_paths::open_runtime_file(path)?
                .take(EARLIER_TEXT_LIMIT + 1)
                .read_to_string(&mut text)
                .ok()?;
            // Approving the text the command shows must not let a failed write
            // run a wipe the review never names.
            let read = text.len() as u64 <= EARLIER_TEXT_LIMIT
                && !stopped_where_spelled(&text, run, context)
                && standing.iter().all(|folder| {
                    folder.to_str().is_some_and(|folder| {
                        let there = PathContext {
                            cwd: Some(folder),
                            ..context
                        };
                        !stopped_where_spelled(&text, run, there)
                    })
                });
            read.then_some(Some(text))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            runs_no_other_file(run, path).then_some(None)
        }
        _ => None,
    }
}

/// Whether Guard blocks `text` outright where a command spells it. Only a
/// shell script reads as commands, so any other text is judged by its words.
fn stopped_where_spelled(text: &str, run: &launch::Launch, context: PathContext<'_>) -> bool {
    crate::pretool::destructive_command(text)
        || (matches!(run.interpreter, "bash" | "sh" | "zsh")
            && crate::pretool::is_stopped_outright(
                &crate::CommandModelRequestV1 {
                    command: text.to_owned(),
                    dialect: "posix".to_owned(),
                    transport: "shell_string".to_owned(),
                    extraction_provenance: "guard-shell".to_owned(),
                },
                context,
                None,
                None,
            ))
}

/// Whether the interpreter runs nothing at all when the script at `path` is
/// missing. A shell looks a slash-free name up on `$PATH`, and Node tries
/// `g.js.js`, `g.js.json` and `g.js.node`.
fn runs_no_other_file(run: &launch::Launch, path: &Path) -> bool {
    match run.interpreter {
        "bash" | "sh" | "zsh" => run.path.contains('/'),
        "node" => [".js", ".json", ".node"].iter().all(|extension| {
            let mut other = path.as_os_str().to_owned();
            other.push(extension);
            std::fs::symlink_metadata(Path::new(&other))
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        }),
        _ => true,
    }
}

/// `shell` with each launch of a script in `own` replaced up to its path.
/// `None` unless exactly the launches proven one by one are found again: a
/// launch only one of the two readings recognizes was never proven.
///
/// `test` reads the words after it and writes nothing, as the readers of the
/// remaining launches know, so a script given another one's path as plain data
/// does not count as writing it.
fn without(shell: &str, own: &[String]) -> Option<String> {
    let filled = launch::with_leading_settings(shell);
    let (mut out, mut last, mut found) = (String::new(), 0, 0);
    for piece in commands(&filled)? {
        let words: Vec<String> = piece.split_whitespace().map(str::to_owned).collect();
        let Some(run) = launch(&words).filter(|run| own.contains(&run.path)) else {
            continue;
        };
        let start = piece.as_ptr() as usize - filled.as_ptr() as usize;
        let script = piece
            .split_whitespace()
            .find(|word| unquoted_path(word).as_deref() == Some(run.path.as_str()))?;
        out.push_str(&filled[last..start]);
        out.push_str("test");
        found += 1;
        last = script.as_ptr() as usize - filled.as_ptr() as usize + script.len();
    }
    out.push_str(&filled[last..]);
    (found == own.len()).then_some(out)
}

#[cfg(test)]
#[path = "native_command_unmodeled_written_mixed_tests.rs"]
mod tests;
