//! A shell tool call whose command is empty runs nothing.
//!
//! Models sometimes send a `bash` call with `command: ""`, most often while
//! waiting on an earlier step. The harness hands the shell an empty script,
//! which exits without reading, writing or starting anything. Calling that a
//! malformed payload stopped the agent and asked the user about a no-op.
//!
//! Only a plain shell tool qualifies, and only when every other input field is
//! one that shapes how the empty script runs (a description, a timeout, a
//! working directory, output trimming). A field this list does not know keeps
//! the ordinary extraction and its verdict.
use serde_json::Value;

const SHELL_TOOLS: &[&str] = &["bash", "shell"];

const COMMAND_KEYS: &[&str] = &["command", "cmd"];

const INERT_KEYS: &[&str] = &[
    "description",
    "timeout",
    "timeout_ms",
    "cwd",
    "workdir",
    "run_in_background",
    "head",
    "tail",
    "async",
];

/// Whether `payload` is a shell tool call that names no command at all.
pub(super) fn blank_shell_command(payload: &Value) -> bool {
    let Some(root) = payload.as_object() else {
        return false;
    };
    let shell_tool = root
        .get("tool_name")
        .and_then(Value::as_str)
        .is_some_and(|name| {
            SHELL_TOOLS
                .iter()
                .any(|tool| name.eq_ignore_ascii_case(tool))
        });
    let Some(input) = root.get("tool_input").and_then(Value::as_object) else {
        return false;
    };
    let mut command_seen = false;
    for (key, value) in input {
        if COMMAND_KEYS.contains(&key.as_str()) {
            let Some(text) = value.as_str() else {
                return false;
            };
            // Only the shell's own blanks. `trim` also strips Unicode
            // spaces such as U+00A0, which bash reads as a command name.
            if !text
                .chars()
                .all(|character| matches!(character, ' ' | '\t' | '\n'))
            {
                return false;
            }
            command_seen = true;
        } else if !INERT_KEYS.contains(&key.as_str()) {
            return false;
        }
    }
    shell_tool && command_seen
}
