//! A command list whose steps stand behind `nohup` or another launcher this
//! scan counts past, read as the list those launchers run.
//!
//! `nohup python3 tools/report.py &` starts the program `python3
//! tools/report.py` starts. The launcher alone and the `&` alone were each
//! read already, but not the two together, nor a launcher behind another step
//! such as `sleep 1; nohup node server.js`. The launch then looked like a
//! program nobody opened, and the command stopped with no approval to give it.

use super::{background_moves_shell, command_word, job_separators, moves_shell, sequential_jobs};
use crate::{native_command_controls, CanonicalCommandV1};

/// The command `model` runs with every launcher and redirect taken off, for
/// the checks that open a script and stop on what it does.
///
/// `nohup bash send.sh > send.log 2>&1 &` runs the same file `bash send.sh`
/// does, so a script the plain launch is stopped for stops here too. The
/// result only ever adds a stop: the file a redirect names is judged from the
/// command as it was written.
pub(in crate::pretool) fn behind_launchers(
    model: &CanonicalCommandV1,
) -> Option<CanonicalCommandV1> {
    let text = &model.normalized_text;
    if text.contains("<<") {
        return None;
    }
    let bare = native_command_controls::without_redirections(text);
    let command = strip(&bare, |_| false)?;
    let request = serde_json::from_value(serde_json::json!({ "command": command })).ok()?;
    crate::parse_command(&request).ok()
}

/// `text` with every job read in the foreground and every step without its
/// launcher, or `None` when no step has one.
///
/// A step whose program would be a shell builtin such as `cd` or `eval` once
/// the launcher is gone keeps the whole text unread: `nohup cd app` starts a
/// program of that name and leaves the shell where it was. A here-document or
/// an input redirect can hold the program itself, so a text with one is not
/// read here either. Neither is a shell given its commands as an argument,
/// which the reader of `timeout 5 bash -c '...'` owns and holds to more.
pub(super) fn without_launchers(text: &str) -> Option<String> {
    strip(text, spells_shell_text)
}

/// [`without_launchers`], with the bodies `refused` names left unread.
fn strip(text: &str, refused: impl Fn(&str) -> bool) -> Option<String> {
    if text.contains('<') || background_moves_shell(text) {
        return None;
    }
    let list = match job_separators(text)?.1.is_empty() {
        true => text.to_owned(),
        false => sequential_jobs(text)?,
    };
    let steps = crate::parser_segments::split_execution_segments(&list, cfg!(windows)).ok()?;
    let chars: Vec<char> = list.chars().collect();
    let mut read = String::new();
    let mut from = 0;
    for step in &steps {
        let words: String = chars.get(step.start..step.end)?.iter().collect();
        let Some(body) = crate::native_command_controls::behind_launcher_prefix(&words) else {
            continue;
        };
        if command_word(body).is_none_or(moves_shell) || refused(body) {
            return None;
        }
        read.extend(chars.get(from..step.start)?);
        read.push_str(body);
        from = step.end;
    }
    if from == 0 {
        return None;
    }
    read.extend(&chars[from..]);
    Some(read)
}

/// Whether `body` starts a shell with anything but a plain script name after
/// it, as in `bash -c 'eval ls'` or `/bin/sh -l run.sh`.
fn spells_shell_text(body: &str) -> bool {
    let mut words = body
        .split_whitespace()
        .map(|word| word.replace(['\'', '"', '\\'], ""));
    let shell = words.next().is_some_and(|word| {
        let name = word.rsplit('/').next().unwrap_or_default();
        name.trim_end_matches(".exe").ends_with("sh")
    });
    shell
        && words
            .next()
            .is_none_or(|word| word.starts_with(['-', '+', '$', '`']))
}

#[cfg(test)]
#[path = "launched_jobs_tests.rs"]
mod tests;
