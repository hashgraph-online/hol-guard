//! Oversized Codex `apply_patch` bodies, judged one file at a time.
//!
//! Codex sends the whole patch as `tool_input.command`, and a rename across a
//! project easily passes the 32 KiB command bound the generic extractor keeps.
//! The extractor then refuses the call before any proof runs, and the agent
//! has to plan the edit again in smaller pieces.
//!
//! A patch is a list of independent file sections. This module cuts the body
//! at the same headers the patch proof reads, wraps each section in its own
//! `*** Begin Patch` / `*** End Patch`, and hands every section to the full
//! evaluation as an ordinary patch. The whole patch is allowed only when
//! every section is proven an ordinary file write. Anything else (a section
//! still past the bound, a move, a protected file, an unknown line, too many
//! files) leaves the original bounds refusal in place.

use serde_json::Value;

use super::apply_patch_writes::{header, Header, Mode, BEGIN_PATCH, MAX_PATCH_TARGETS, MOVE_TO};

/// Largest body this module will cut. Past it the bounds refusal stands.
const MAX_SPLIT_PATCH_BYTES: usize = 512 * 1024;
const PROVEN_WRITE: &str = "native_exact_safe_file_write";

/// One payload per file section, each an ordinary `apply_patch` call under the
/// command bound, or `None` when the call is not an oversized Codex patch
/// this module can cut exactly.
pub(super) fn section_payloads(payload: &Value) -> Option<Vec<Value>> {
    let root = payload.as_object()?;
    if root.get("tool_name")?.as_str()? != "apply_patch" {
        return None;
    }
    let input = root.get("tool_input")?.as_object()?;
    if input.len() != 1 {
        return None;
    }
    let patch = input.get("command")?.as_str()?;
    if patch.len() <= crate::MAX_COMMAND_BYTES || patch.len() > MAX_SPLIT_PATCH_BYTES {
        return None;
    }
    sections(patch)?
        .into_iter()
        .map(|section| {
            let body = format!("{BEGIN_PATCH}\n{}\n*** End Patch", section.join("\n"));
            if body.len() > crate::MAX_COMMAND_BYTES {
                return None;
            }
            let mut part = payload.clone();
            part["tool_input"]["command"] = Value::String(body);
            Some(part)
        })
        .collect()
}

/// The file sections of a well-formed patch, every line kept. Headers are read
/// exactly as `apply_patch_targets` reads them, so each section reparses to
/// the same header and the same content lines it held in the whole patch.
fn sections(patch: &str) -> Option<Vec<Vec<&str>>> {
    if patch.contains('\0') {
        return None;
    }
    let mut lines = patch.trim().lines();
    if lines.next()?.trim() != BEGIN_PATCH {
        return None;
    }
    let mut mode = Mode::Started;
    let mut sections: Vec<Vec<&str>> = Vec::new();
    for line in lines {
        if mode == Mode::Ended {
            if line.trim().is_empty() {
                continue;
            }
            return None;
        }
        let candidate = if mode == Mode::UpdateFile {
            line.trim_end()
        } else {
            line.trim()
        };
        match header(candidate) {
            Header::End => mode = Mode::Ended,
            Header::Add(_) | Header::Update(_) | Header::Delete(_) => {
                if sections.len() == MAX_PATCH_TARGETS {
                    return None;
                }
                mode = match header(candidate) {
                    Header::Add(_) => Mode::AddFile,
                    Header::Delete(_) => Mode::DeleteFile,
                    _ => Mode::UpdateFile,
                };
                sections.push(vec![line]);
            }
            Header::Unprovable => return None,
            // A rename is proven against every other name in the patch, which
            // a section read alone cannot see.
            Header::Content if candidate.starts_with(MOVE_TO) => return None,
            // Content before the first header is not a patch; the proof of
            // each section judges its own content lines.
            Header::Content => sections.last_mut()?.push(line),
        }
    }
    (mode == Mode::Ended && sections.len() > 1).then_some(sections)
}

/// True when the evaluation of a section proved it an ordinary file write.
pub(super) fn proven(result: &guard_contracts::PreToolResultV1) -> bool {
    result.decision == "allow"
        && result.minimum_action == "allow"
        && result.reason_code == PROVEN_WRITE
}

#[cfg(test)]
#[path = "apply_patch_split_tests.rs"]
mod tests;
