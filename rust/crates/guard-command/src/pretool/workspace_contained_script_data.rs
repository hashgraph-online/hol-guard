//! Data files an outside scratch script is handed.
//!
//! An agent that writes a scratch script to a temporary directory usually
//! hands it a file to work on there too: `python3 /tmp/check.py
//! /tmp/report.json`, `--input /tmp/report.json`, or `< /tmp/report.json`.
//! Once the script itself qualifies for its read grant, each such file may be
//! read on the same terms: one plain file the agent named, never a directory,
//! a link, a hidden path or one the secret-path screen names. The grant is
//! read-only, so a file the script would write stays refused by the sandbox,
//! and an operand that fails the screen keeps the review.
//!
//! Only operands after the script count. A word before it belongs to the
//! interpreter, where `node --require /tmp/x.js` would load code no check
//! has read.

use crate::CommandSegmentV1;
use std::path::{Path, PathBuf};

/// The operands and canonical files `segment` hands the outside script it
/// launches as `script`, each one a data file the sandbox may read.
pub(super) fn data_files(
    segment: &CommandSegmentV1,
    script: &str,
    workspace: &Path,
) -> Vec<(String, PathBuf)> {
    let executable = segment.executable.as_deref().unwrap_or_default();
    if super::super::executable_basename(executable) == "git" {
        return Vec::new();
    }
    // The script is the word the launcher chose, found by identity: a value
    // option before it, as in `node --title main.mjs main.mjs`, can spell
    // the same path.
    let Some((_, launched)) = super::super::script_content::launched_script(segment) else {
        return Vec::new();
    };
    let at = segment
        .arguments
        .iter()
        .position(|word| std::ptr::eq(word.as_str(), launched));
    let Some(at) = at.filter(|_| launched == script) else {
        return Vec::new();
    };
    // A word the interpreter reads before the script, such as the preload in
    // `node --require pre.js main.mjs pre.js`, is code. Granting its data
    // spelling would also excuse that earlier word, so it is never data.
    let interpreter = &segment.arguments[..at];
    let loads = |operand: &str| {
        interpreter.iter().any(|word| {
            word == operand
                || word
                    .split_once('=')
                    .is_some_and(|(_, value)| value == operand)
        })
    };
    let operands =
        segment.arguments[at + 1..]
            .iter()
            .filter_map(|argument| match argument.split_once('=') {
                Some((option, value)) if option.starts_with('-') => Some(value),
                _ if argument.starts_with('-') => None,
                _ => Some(argument.as_str()),
            });
    let mut granted: Vec<(String, PathBuf)> = Vec::new();
    for operand in operands.chain(input_sources(&segment.text)) {
        if operand == script || loads(operand) || granted.iter().any(|(seen, _)| seen == operand) {
            continue;
        }
        if let Some(canonical) = super::script::grantable_data(operand, workspace) {
            granted.push((operand.to_owned(), canonical));
        }
    }
    granted
}

/// The input files `raw` redirects into an outside script that its
/// redirect-free text, `projected`, launches, each with the canonical file
/// the sandbox may read. The parser reads no redirect, so the script is found
/// in `projected` and the files in `raw`. Only a redirect on the command that
/// names the script counts: a qualifying script elsewhere in the run says
/// nothing about a file another program reads. Every program of the run
/// shares the grant, and each one could only read what the script may read.
pub(crate) fn script_inputs(
    raw: &str,
    projected: &str,
    workspace: &Path,
) -> Vec<(String, PathBuf)> {
    let Ok(model) = crate::parse_command(&crate::CommandModelRequestV1 {
        command: projected.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    }) else {
        return Vec::new();
    };
    let scripts: Vec<String> = model
        .segments
        .iter()
        .filter_map(|segment| super::script::outside_script(segment, workspace))
        .map(|(operand, _)| operand)
        .collect();
    if scripts.is_empty() {
        return Vec::new();
    }
    let sources = input_sources(raw);
    // A list operator glued to the target, as in `< in.json;`, ends the
    // word without naming the file. The operand stays as spelled, since the
    // redirect check reads it that way.
    simple_commands(raw)
        .into_iter()
        .filter(|command| {
            command.split_whitespace().any(|word| {
                scripts
                    .iter()
                    .any(|script| word.trim_matches(['"', '\'']) == script)
            })
        })
        .flat_map(input_redirects)
        .filter_map(|file| {
            sources
                .iter()
                .copied()
                .find(|source| source.trim_end_matches([';', '&', '|']) == file)
        })
        .filter_map(|operand| {
            let file = operand.trim_end_matches([';', '&', '|']);
            let path = super::script::grantable_data(file, workspace)?;
            Some((operand.to_owned(), path))
        })
        .collect()
}

/// The simple commands of `text`, split at the unquoted list and pipe
/// operators. A `&` that copies a descriptor, as in `2>&1` or `<&3`, splits
/// nothing.
fn simple_commands(text: &str) -> Vec<&str> {
    let mut commands = Vec::new();
    let (mut start, mut quote, mut previous) = (0, None, ' ');
    for (index, character) in text.char_indices() {
        match (quote, character) {
            (Some(open), _) if character == open => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(character),
            (None, '&') if matches!(previous, '>' | '<') => {}
            (None, ';' | '|' | '&' | '\n') => {
                commands.push(&text[start..index]);
                start = index + character.len_utf8();
            }
            _ => {}
        }
        previous = character;
    }
    commands.push(&text[start..]);
    commands
}

/// The files `text` redirects standard input from with a plain `<` or
/// `0<`. A here-document (`<<`), a here-string (`<<<`), a process
/// substitution (`<(`), a descriptor copy (`<&`) and a read-write open (`<>`)
/// are not input files. A file that is also the target of any other redirect
/// is left out: its read grant would be taken as covering that write.
pub(super) fn input_sources(text: &str) -> Vec<&str> {
    let inputs = input_redirects(text);
    let every: Vec<&str> = super::reach::redirect_targets(text).collect();
    let mut sources: Vec<&str> = Vec::new();
    for source in &inputs {
        let as_input = inputs.iter().filter(|seen| *seen == source).count();
        let anywhere = every.iter().filter(|seen| *seen == source).count();
        if as_input == anywhere && !sources.contains(source) {
            sources.push(source);
        }
    }
    sources
}

fn input_redirects(text: &str) -> Vec<&str> {
    let mut words = text.split_whitespace();
    let mut targets = Vec::new();
    while let Some(word) = words.next() {
        let rest = word.strip_prefix("0<").or_else(|| word.strip_prefix('<'));
        let Some(rest) = rest.filter(|rest| !rest.starts_with(['<', '(', '&', '>'])) else {
            continue;
        };
        let target = if rest.is_empty() {
            words.next().unwrap_or_default()
        } else {
            rest
        };
        let target = target.trim_matches(['"', '\'']);
        if !target.is_empty() && !target.contains(['<', '>']) {
            targets.push(target);
        }
    }
    targets
}

#[cfg(all(test, unix))]
#[path = "workspace_contained_script_data_tests.rs"]
mod tests;
