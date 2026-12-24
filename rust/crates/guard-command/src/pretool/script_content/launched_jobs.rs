//! A command list whose steps stand behind `nohup` or another launcher this
//! scan counts past, read as the list those launchers run.
//!
//! `nohup python3 tools/report.py &` starts the program `python3
//! tools/report.py` starts. The launcher alone and the `&` alone were each
//! read already, but not the two together, nor a launcher behind another step
//! such as `sleep 1; nohup node server.js`. The launch then looked like a
//! program nobody opened, and the command stopped with no approval to give it.

use super::{background_moves_shell, command_word, job_separators, moves_shell, sequential_jobs};

/// `text` with every job read in the foreground and every step without its
/// launcher, or `None` when no step has one.
///
/// A step whose program would be a shell builtin such as `cd` or `eval` once
/// the launcher is gone keeps the whole text unread: `nohup cd app` starts a
/// program of that name and leaves the shell where it was. A here-document or
/// an input redirect can hold the program itself, so a text with one is not
/// read here either.
pub(super) fn without_launchers(text: &str) -> Option<String> {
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
        if command_word(body).is_none_or(moves_shell) {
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

#[cfg(test)]
#[path = "launched_jobs_tests.rs"]
mod tests;
