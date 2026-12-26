//! A Python heredoc whose program reaches past the workspace keeps its review
//! in the workspace sandbox, which exposes the host around the workspace.
//! When the only reach is code loaded under a computed name
//! (`import_module(name)`), or what the text of a local module it imports
//! says (a library that mentions `builtins` or calls `re.compile`, whose
//! reStructuredText docstrings some source reads back, or whose tables hold
//! a symbol such as a lexer's `"~"` operator), with every local module read, its `python -c` spelling is judged as that command, with
//! every rule that reads the program; only when that spelling runs in the
//! read-only evaluation sandbox does the heredoc, which the sink runs the
//! same way, take that route. Any other reach (a host module, a signal, a
//! path outside the workspace, code run from a string in the heredoc's own
//! text) keeps the review.

use serde_json::Value;

use super::command_rewrite::payload_with_command;
use guard_contracts::PreToolResultV1;

const EVAL: &str = "native_python_eval_readonly_containment_required";

/// The result of judging `command`'s `python -c` spelling with `evaluate`,
/// when `command` is a host-reaching Python heredoc and that spelling runs in
/// the read-only evaluation sandbox; `None` leaves the heredoc's own result.
pub(super) fn contained(
    command: &str,
    payload: &Value,
    context: crate::pretool::PathContext<'_>,
    evaluate: impl FnOnce(&Value) -> PreToolResultV1,
) -> Option<PreToolResultV1> {
    if !super::super::script_content::fed::text_reaches_host_only_by_computed_import_or_library_text(
        command, context,
    ) {
        return None;
    }
    if timed_program_needs_withheld(command, context) {
        return None;
    }
    let argv = crate::python_heredoc_eval::python_heredoc_argv(command)?;
    let inline = crate::python_heredoc_eval::posix_command(&argv);
    let inline_payload = payload_with_command(payload, command, &inline);
    if inline_payload == *payload {
        return None;
    }
    let result = evaluate(&inline_payload);
    (result.minimum_action == "sandbox-required" && result.reason_code == EVAL).then_some(result)
}

/// Whether a Python program fed on standard input behind `timeout` needs what
/// the sandbox withholds, read as it runs without the wrapper: the scans read
/// no wrapper, so `timeout 5s` would hide what a module it imports opens.
pub(super) fn timed_program_needs_withheld(
    command: &str,
    context: crate::pretool::PathContext<'_>,
) -> bool {
    if !command.contains("<<") {
        return false;
    }
    let peeled = crate::native_command_controls::without_python_timeouts(command);
    peeled != command && super::super::script_content::fed::text_needs_withheld(&peeled, context)
}
