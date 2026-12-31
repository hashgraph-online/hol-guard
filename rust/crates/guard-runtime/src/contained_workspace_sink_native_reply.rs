//! The reply a restricted-execution operation returns: its value, or a
//! failure it names. A reason outside the known set, or a message too long to
//! show, is not passed on as the failure; the run reports the reply invalid.

use serde_json::Value;

use super::{unavailable, Failure, Outcome, INVALID_COMMAND, SANDBOX_UNAVAILABLE};

/// The reasons a restricted-execution operation may fail with by name.
const NATIVE_REASONS: [&str; 23] = [
    "node_test_restricted_invalid_command",
    "node_test_restricted_sandbox_unavailable",
    "vitest_restricted_invalid_command",
    "vitest_restricted_dependency_unavailable",
    "inline_eval_invalid_command",
    "linux_mapping_unavailable",
    "pytest_restricted_external_pythonpath",
    INVALID_COMMAND,
    "pytest_restricted_invalid_workspace",
    SANDBOX_UNAVAILABLE,
    "git_restricted_invalid_command",
    "git_restricted_invalid_metadata",
    "git_restricted_sandbox_unavailable",
    "node_tool_invalid_command",
    "node_tool_dependency_unavailable",
    "node_build_invalid_output",
    "package_test_invalid_command",
    "workspace_contained_write_denied",
    // The workspace profile's search of its roots: a protected file with a
    // name it could not find, a workspace too large to search, or more linked
    // or credential-named files than the box withholds by name.
    "workspace_contained_protected_file_linked",
    "workspace_contained_link_check_budget",
    "workspace_contained_link_check_slow",
    "workspace_contained_multi_link_budget",
    "workspace_contained_credential_names_budget",
];
const MAX_NATIVE_MESSAGE_CHARACTERS: usize = 4096;

pub(super) fn envelope(reply: Value) -> Outcome<Value> {
    let Value::Object(mut reply) = reply else {
        return Err(unavailable("invalid_reply"));
    };
    if reply.len() == 1 {
        if let Some(value) = reply.remove("value") {
            return Ok(value);
        }
    }
    if reply.len() == 2 {
        if let (Some(Value::String(reason)), Some(Value::String(message))) =
            (reply.get("reason_code"), reply.get("message"))
        {
            if NATIVE_REASONS.contains(&reason.as_str())
                && message.chars().count() <= MAX_NATIVE_MESSAGE_CHARACTERS
            {
                return Err(Failure::new(reason, plain(message)));
            }
        }
    }
    Err(unavailable("invalid_reply"))
}

/// The planner's refusals that do not say what to do next, with the words the
/// agent is shown instead. A step may already have run on the host by then, such
/// as the one that made a worktree, so neither says that nothing ran.
const UNCLEAR: [(&str, &str); 2] = [
    (
        "Invalid restricted execution request.",
        "Guard could not prepare this command for the sandbox. Run its steps as separate, simpler commands.",
    ),
    (
        "The workspace sandbox runs only from the workspace root.",
        "Guard could not start the sandbox in this folder. Run the command from the project's top folder.",
    ),
];

fn plain(message: &str) -> String {
    UNCLEAR
        .iter()
        .find(|(unclear, _)| *unclear == message)
        .map_or(message, |(_, clear)| *clear)
        .to_owned()
}

#[cfg(test)]
#[path = "contained_workspace_sink_native_reply_tests.rs"]
mod tests;
