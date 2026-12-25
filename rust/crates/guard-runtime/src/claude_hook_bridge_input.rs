//! Reading one Claude Code or Qoder hook's input within the bridge's size limit.
//!
//! Claude Code's `Edit` and `Write` results carry the whole pre-edit file as
//! `tool_response.originalFile`. The host never shows that file to the model,
//! and the PostToolUse review leaves it out (`file_mutation_output`). An edit
//! to a file near a megabyte still pushed the hook input past the limit, so
//! the bridge answered an edit that had already run with a size block.
//!
//! Over the limit, only that one field of that one result is dropped, and
//! only when what remains fits. Every other event, tool and field, and input
//! past the hard cap, keeps the size block.

use std::io::Read;

use serde_json::Value;

pub(crate) const MAX_HOOK_INPUT_BYTES: usize = 1_000_000;
/// The most the bridge reads while looking for an unshown file to drop.
pub(crate) const MAX_RAW_HOOK_INPUT_BYTES: usize = 32 * 1024 * 1024;
const FILE_MUTATION_TOOLS: [&str; 2] = ["Edit", "Write"];
const UNSHOWN_KEYS: [&str; 2] = ["originalFile", "original_file"];

/// `read_stdin_text(limit)`: UTF-8 with an optional BOM, invalid sequences
/// replaced, and whether the input is over the limit after any unshown file
/// was dropped. `allow_unshown_drop` is false for a Cursor run, whose results
/// the file-mutation review does not cover.
pub(crate) fn read_hook_input(input: &mut impl Read, allow_unshown_drop: bool) -> (String, bool) {
    let mut raw = Vec::new();
    let limit = MAX_RAW_HOOK_INPUT_BYTES as u64 + 1;
    // A read error ends the input, as a closed pipe would.
    let _ = input.take(limit).read_to_end(&mut raw);
    let body = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw);
    if raw.len() <= MAX_HOOK_INPUT_BYTES {
        return (String::from_utf8_lossy(body).into_owned(), false);
    }
    if allow_unshown_drop && raw.len() <= MAX_RAW_HOOK_INPUT_BYTES {
        if let Some(text) = without_unshown_file(body) {
            if text.len() <= MAX_HOOK_INPUT_BYTES {
                return (text, false);
            }
        }
    }
    (String::from_utf8_lossy(body).into_owned(), true)
}

/// `raw` without the unshown file of an edit result, when that alone put it
/// over the limit; any other input is returned as it came.
pub(crate) fn fitted_edit(raw: Vec<u8>) -> Vec<u8> {
    if raw.len() <= MAX_HOOK_INPUT_BYTES || raw.len() > MAX_RAW_HOOK_INPUT_BYTES {
        return raw;
    }
    let body = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw);
    match without_unshown_file(body) {
        Some(text) if text.len() <= MAX_HOOK_INPUT_BYTES => text.into_bytes(),
        _ => raw,
    }
}

/// The hook input without the pre-edit file of a PostToolUse `Edit` or
/// `Write` result, or `None` when the input is anything else.
fn without_unshown_file(body: &[u8]) -> Option<String> {
    let mut payload: Value = serde_json::from_slice(body).ok()?;
    let record = payload.as_object_mut()?;
    let event = record
        .get("hook_event_name")
        .or_else(|| record.get("hookEventName"))
        .and_then(Value::as_str)?;
    if event != "PostToolUse" {
        return None;
    }
    let tool = record.get("tool_name").and_then(Value::as_str)?;
    if !FILE_MUTATION_TOOLS.contains(&tool) {
        return None;
    }
    let response = record.get_mut("tool_response")?.as_object_mut()?;
    let mut dropped = false;
    for key in UNSHOWN_KEYS {
        if response.get(key).is_some_and(Value::is_string) {
            response.remove(key);
            dropped = true;
        }
    }
    if !dropped {
        return None;
    }
    serde_json::to_string(&payload).ok()
}

#[cfg(test)]
#[path = "claude_hook_bridge_input_tests.rs"]
mod tests;
