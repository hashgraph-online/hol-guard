//! `git -C app log | head` as `cd <project> && git -C <project> log | head`.
//!
//! `-C` already makes Git work in the named folder, so entering that folder
//! first changes nothing Git does. It holds only when no other command of the
//! text reads the working directory, so every one of them must be known here:
//! Git on the same folder, `echo`, or a filter over its standard input. An
//! option before the subcommand may name a program to run and keeps the text
//! as written, as does any spelling the shell would still change.

use super::commands::{absolute, filters_its_input, pipelines, Word};

pub(super) fn in_full(command: &str, workspace: &str, home: &str) -> Option<String> {
    let mut named = Vec::new();
    for pipeline in pipelines(command)? {
        let (head, filters) = pipeline.split_first()?;
        if head[0].text != "echo" {
            named.push(directory(head)?);
        }
        if !filters.iter().all(|stage| filters_its_input(stage)) {
            return None;
        }
    }
    let mut project: Option<String> = None;
    let mut text = String::new();
    let mut copied = 0;
    for (start, end, word) in named {
        let full = absolute(&word, workspace, home)?;
        if project.get_or_insert_with(|| full.clone()) != &full {
            return None;
        }
        text.push_str(&command[copied..start]);
        text.push_str(&full);
        copied = end;
    }
    text.push_str(&command[copied..]);
    Some(format!("cd {} && {}", project?, text.trim_start()))
}

/// The folder of `git -C <folder> [--no-pager] <subcommand> …`.
fn directory(stage: &[Word]) -> Option<(usize, usize, String)> {
    let [git, option, folder, rest @ ..] = stage else {
        return None;
    };
    let rest = match rest {
        [first, rest @ ..] if first.text == "--no-pager" => rest,
        rest => rest,
    };
    let subcommand = rest.first()?;
    (git.text == "git"
        && option.text == "-C"
        && folder.bare
        && subcommand
            .text
            .starts_with(|c: char| c.is_ascii_lowercase()))
    .then(|| (folder.start, folder.end, folder.text.clone()))
}
