//! The folder a tool call names for itself.
//!
//! A harness that lets the agent choose where a command runs sends the folder
//! beside the command, under its own field name and in its own argument
//! container. Every reader of such a folder shares the names kept here.

use super::extract::{extract_generic_signals, parse_strict_nested_json, EMBEDDED_ARGUMENT_KEYS};
use serde_json::{Map, Value};

/// The containers whose folder Oh My Pi's `bash` tool is judged in.
pub(super) const INPUT_KEYS: [&str; 3] = ["tool_input", "toolInput", "arguments"];

/// The field Oh My Pi's `bash` tool reads its folder from. At the top of a
/// payload the same name is the hook's own report of the session.
pub(super) const HOST_FIELD: &str = "cwd";

/// What a call's arguments may hold beside the command for the command to be
/// all of the call: words for the reader, and how long to wait.
const PLAIN_FIELDS: [&str; 6] = [
    "command",
    "description",
    "i",
    "_i",
    "run_in_background",
    "timeout",
];

/// How a field that names a folder ends, without its separators and case:
/// `cwd`, `workdir`, `working_directory`, `workingDir`, `dir_path`.
const FIELD_ENDINGS: [&str; 7] = [
    "cwd",
    "dir",
    "directory",
    "folder",
    "dirpath",
    "directorypath",
    "folderpath",
];

fn names_a_folder(field: &str) -> bool {
    let compact = field.replace(['_', '-', ' '], "").to_ascii_lowercase();
    FIELD_ENDINGS.iter().any(|ending| compact.ends_with(ending))
}

/// Whether the call carries a folder of its own, in any container and at any
/// depth, arguments sent as JSON text included. The field counts whatever its
/// value is: one that is empty, null or of another type still leaves the
/// folder the host chose unknown, and two that disagree do as well.
pub fn names_call_directory(payload: &Value) -> bool {
    let Some(root) = payload.as_object() else {
        return false;
    };
    root.iter().any(|(key, value)| {
        if key == HOST_FIELD || key.starts_with("guard_") {
            // The hook's own report, and what Guard's client adds to the call.
            return false;
        }
        names_a_folder(key) || carries_a_folder(key, value)
    })
}

/// The command of a call whose every argument container holds that command
/// and nothing that could change where or how it runs. Any field outside
/// [`PLAIN_FIELDS`], such as one that sets the environment, is `None`.
pub(in crate::pretool) fn sole_command(payload: &Value) -> Option<String> {
    let command = extract_generic_signals(payload).ok()?.command?;
    let plain = |(field, value): (&String, &Value)| {
        PLAIN_FIELDS.contains(&field.as_str()) && !value.is_object() && !value.is_array()
    };
    let mut held = false;
    for key in EMBEDDED_ARGUMENT_KEYS {
        if let Some(input) = payload.get(key) {
            let input = input.as_object()?;
            if input.get("command")?.as_str()? != command || !input.iter().all(plain) {
                return None;
            }
            held = true;
        }
    }
    held.then_some(command)
}

/// Take the folder out of every container Oh My Pi's `bash` tool is judged
/// by, for a caller that already runs the command there.
pub fn remove_call_directory(payload: &mut Map<String, Value>) {
    for key in INPUT_KEYS {
        if let Some(input) = payload.get_mut(key).and_then(Value::as_object_mut) {
            input.remove(HOST_FIELD);
        }
    }
}

fn carries_a_folder(key: &str, value: &Value) -> bool {
    match value {
        Value::Object(record) => record
            .iter()
            .any(|(key, value)| names_a_folder(key) || carries_a_folder(key, value)),
        Value::Array(items) => items.iter().any(|item| carries_a_folder(key, item)),
        Value::String(text) if EMBEDDED_ARGUMENT_KEYS.contains(&key) => {
            let text = text.trim();
            text.starts_with(['{', '['])
                && parse_strict_nested_json(text.as_bytes())
                    .map_or(true, |inner| carries_a_folder("", &inner))
        }
        _ => false,
    }
}

#[cfg(test)]
#[path = "generic_call_directory_tests.rs"]
mod tests;
