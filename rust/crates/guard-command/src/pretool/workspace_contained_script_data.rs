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
    let Some(at) = segment.arguments.iter().position(|word| word == script) else {
        return Vec::new();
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
        if operand == script || granted.iter().any(|(seen, _)| seen == operand) {
            continue;
        }
        if let Some(canonical) = super::script::grantable_data(operand, workspace) {
            granted.push((operand.to_owned(), canonical));
        }
    }
    granted
}

/// The input files `raw` redirects into a command whose redirect-free text,
/// `projected`, launches an outside script, each with the canonical file the
/// sandbox may read. The parser reads no redirect, so the script is found in
/// `projected` and the files in `raw`. Every program of the run shares the
/// grant, and each one could only read what the script itself may read.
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
    let launches = model
        .segments
        .iter()
        .any(|segment| super::script::outside_script(segment, workspace).is_some());
    if !launches {
        return Vec::new();
    }
    // A list operator glued to the target, as in `< in.json;`, ends the
    // word without naming the file. The operand stays as spelled, since the
    // redirect check reads it that way.
    input_sources(raw)
        .into_iter()
        .filter_map(|operand| {
            let file = operand.trim_end_matches([';', '&', '|']);
            let path = super::script::grantable_data(file, workspace)?;
            Some((operand.to_owned(), path))
        })
        .collect()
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
