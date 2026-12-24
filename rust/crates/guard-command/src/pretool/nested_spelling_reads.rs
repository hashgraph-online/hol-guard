//! `cat /work/app/a.txt | head` as `cd /work/app && cat /work/app/a.txt | head`.
//!
//! A reader given only full paths prints the same from every folder, so
//! entering the project those paths lie in changes nothing it does. A relative
//! path would be printed differently, and a program or an option not listed
//! here may read the working directory: both keep the text as written. A path
//! below `~/` is spelled in full as well.

use super::commands::{absolute, filters_its_input, pipelines, Word};
use crate::pretool::nested_project::nested_project;
use std::path::{Component, Path};

/// How far below the session folder a project is looked for.
const MAX_DEPTH: usize = 4;

pub(super) fn in_full(command: &str, workspace: &str, home: &str) -> Option<String> {
    let mut paths = Vec::new();
    let (mut body, mut copied) = (String::new(), 0);
    for pipeline in pipelines(command)? {
        let (head, filters) = pipeline.split_first()?;
        if head[0].text != "echo" {
            for path in files(head)? {
                let full = absolute(&path.text, workspace, home)?;
                if path.text.starts_with('~') {
                    // Between quotes the shell would keep the tilde.
                    if !path.bare {
                        return None;
                    }
                    body.push_str(&command[copied..path.start]);
                    body.push_str(&full);
                    copied = path.end;
                }
                paths.push(full);
            }
        }
        if !filters.iter().all(|stage| filters_its_input(stage)) {
            return None;
        }
    }
    body.push_str(&command[copied..]);
    let first = paths.first()?;
    let inside = Path::new(first).strip_prefix(workspace).ok()?;
    let mut folder = workspace.trim_end_matches('/').to_owned();
    for part in inside.components().take(MAX_DEPTH) {
        let Component::Normal(part) = part else {
            return None;
        };
        folder = format!("{folder}/{}", part.to_str()?);
        let text = format!("cd {folder} && {}", body.trim_start());
        // The outermost project holds every nested one.
        if nested_project(&text, workspace.as_ref(), home).is_some() {
            return Some(text);
        }
    }
    None
}

/// The files one listed reader names, all by their full path.
fn files(stage: &[Word]) -> Option<Vec<&Word>> {
    let (program, arguments) = stage.split_first()?;
    let mut arguments: Vec<_> = arguments.iter().collect();
    let (flags, words) = match program.text.as_str() {
        "cat" => ("benstuv", 0),
        "wc" => ("clmw", 0),
        "ls" => ("1AFRSadhlrst", 0),
        "head" | "tail" => {
            if let Some(at) = arguments
                .iter()
                .position(|word| matches!(word.text.as_str(), "-n" | "-c"))
            {
                let count = arguments.get(at + 1)?.text.trim_start_matches('+');
                if count.is_empty() || !count.bytes().all(|byte| byte.is_ascii_digit()) {
                    return None;
                }
                arguments.drain(at..at + 2);
            }
            ("0123456789nc", 0)
        }
        "grep" => ("EFHchilnorsvwx", 1),
        "rg" => ("FHNcilnosuvwx", 1),
        // Without `-n` first, the script's own commands are not only prints.
        "sed" => {
            let script = arguments.get(1)?.text.as_str();
            let prints = script.ends_with('p')
                && script[..script.len() - 1]
                    .chars()
                    .all(|c| c.is_ascii_digit() || matches!(c, ',' | '$'));
            if arguments[0].text != "-n" || !prints {
                return None;
            }
            arguments.drain(..2);
            ("", 0)
        }
        _ => return None,
    };
    let widens = program.text == "rg";
    let known = |text: &str| {
        (widens && matches!(text, "--no-ignore" | "--hidden"))
            || text
                .strip_prefix('-')
                .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| flags.contains(c)))
    };
    let options = arguments
        .iter()
        .take_while(|word| known(&word.text))
        .count();
    let files = arguments.get(options + words..)?;
    let pattern = &arguments[options..options + words];
    let full = |word: &&Word| word.text.starts_with('/') || word.text.starts_with("~/");
    (!files.is_empty()
        && files.iter().all(full)
        && !pattern.iter().any(|word| word.text.starts_with('-')))
    .then(|| files.to_vec())
}
