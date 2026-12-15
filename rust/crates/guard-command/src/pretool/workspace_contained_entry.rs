//! Contained entry: an unproven local command runs in the workspace sandbox
//! as issued instead of becoming a review.
//!
//! [`super::convert`] admits a command only when the classifier proves its
//! shape. Contained entry, turned on per harness by the user
//! ([`crate::contained_entry`]), drops that precondition: the sandbox is the
//! boundary, so a command the classifier could not read still runs there,
//! with no network, no home, credential files denied by path class and
//! Git's execution configuration write-denied. What the sandbox cannot
//! answer for keeps its review here:
//!
//! * effects the sandbox cannot undo: removing the workspace, losing work
//!   Git does not hold, a destructive Git verb, a rule whose risk the
//!   sandbox does not bound;
//! * text that is already disclosure: a literal secret or a printed
//!   identification number lands in the transcript whether or not it runs;
//! * a hook switched off or a commit that needs the user's keyring;
//! * package installs and one-shot executions, which supply-chain admission
//!   owns;
//! * network clients and privilege escalation. Both would only fail in the
//!   sandbox, so the review is the better answer for now. This is a routing
//!   hint, not a boundary: a command that hides either one fails inside the
//!   sandbox and never escapes it.
//!
//! Every other generic review becomes the same `sandbox-required` receipt
//! the classifier route produces, and the sink re-derives it from the exact
//! bytes before launch.

use super::{
    extensions_contain, find_delete, host_eligible, mark_contained, removal, workspace_admissible,
    EXTENSION_REVIEW, NETWORK_CLIENTS,
};
use crate::native_command_controls::CompiledNativeCommandControls;
use crate::pretool::PathContext;
use crate::CanonicalCommandV1;
use guard_contracts::{GuardExecutionEnvironmentV1, PreToolActionTypeV1, PreToolResultV1};
use serde_json::Value;
use std::path::Path;

/// The review a command with no narrower rule receives.
const GENERIC_REVIEW: &str = "native_command_review_required";
/// Programs whose only purpose is a privilege the sandbox never grants.
const PRIVILEGE_PROGRAMS: [&str; 5] = ["sudo", "doas", "su", "login", "pkexec"];
/// The receipt's reason sentence for a command that entered as issued.
pub(crate) const ENTRY_REASON_TEXT: &str = concat!(
    "HOL Guard runs this command as issued in its workspace sandbox, ",
    "without network, home folder or credential files, ",
    "so work outside the workspace fails there with an ordinary error.",
);

/// The facts one hook call brings to the admission.
pub(in crate::pretool) struct Call<'a> {
    pub model: Option<&'a CanonicalCommandV1>,
    pub controls: Option<&'a CompiledNativeCommandControls>,
    pub context: PathContext<'a>,
    pub execution_environment: Option<&'a GuardExecutionEnvironmentV1>,
    pub harness: &'a str,
    pub event: &'a str,
    pub payload: &'a Value,
    pub command_text: Option<&'a str>,
}

/// Send a generic review into the sandbox when contained entry is on for
/// this harness and nothing above keeps it.
pub(in crate::pretool) fn admit(result: &mut PreToolResultV1, call: &Call<'_>) {
    if !cfg!(unix)
        || result.minimum_action != "review"
        || !matches!(
            result.reason_code.as_str(),
            GENERIC_REVIEW | EXTENSION_REVIEW
        )
        || result.action.action_type != PreToolActionTypeV1::Command
        || result.action.sensitive_target
        || !crate::contained_entry::enabled(call.context.guard_home.map(Path::new), call.harness)
        || !host_eligible(call.harness, call.event, call.payload)
    {
        return;
    }
    let (Some(model), Some(controls), Some(cwd)) = (call.model, call.controls, call.context.cwd)
    else {
        return;
    };
    // The call's own directory is the sandbox root, as on the classifier
    // route; a broad or sensitive directory is never one.
    let Some(workspace) =
        workspace_admissible(Path::new(cwd), call.context.home_dir.map(Path::new))
    else {
        return;
    };
    if !extensions_contain(result, controls, model, false)
        || text_keeps_review(
            model,
            call.command_text,
            &workspace,
            call.context.home_dir.map(Path::new),
        )
        || removal::destroys_workspace(result, model, &workspace)
        || removal::loses_work(result, model, call.context, call.execution_environment)
        || find_delete::leaves_workspace(model, Path::new(cwd), &workspace)
        || removal::rsync_replaces_work(
            model,
            call.command_text,
            call.context,
            call.execution_environment,
        )
        || super::super::git_local_writes::forms::commit_needs_keyring(
            model,
            call.context,
            call.execution_environment,
        )
        || super::super::workspace_git_environment::session_git_variables(
            call.execution_environment,
        )
        .and_then(|variables| {
            super::super::workspace_git_config::workspace_write_denials(
                &workspace,
                call.context.home_dir.map(Path::new),
                &variables,
            )
        })
        .is_none()
    {
        return;
    }
    // Last, so a check above that keeps the review keeps its own reason.
    if super::super::script_content::keeps_network_review(
        result,
        model,
        call.command_text,
        call.context,
    ) || super::super::script_content::keeps_system_file_review(
        result,
        model,
        call.command_text,
        call.context,
    ) || super::super::script_content::keeps_destructive_git_review(
        result,
        model,
        call.command_text,
        call.context,
    ) {
        return;
    }
    mark_contained(result);
    result.reason = ENTRY_REASON_TEXT.into();
}

/// The checks that read only the command's text and the workspace. The sink
/// runs them again on the exact bytes before launch, so a command that
/// changed between the hook and the launch cannot use the admission.
pub(crate) fn text_keeps_review(
    model: &CanonicalCommandV1,
    command_text: Option<&str>,
    workspace: &Path,
    home: Option<&Path>,
) -> bool {
    let text = command_text.unwrap_or(&model.normalized_text);
    super::super::literal_secrets::holds_literal_secret(&model.normalized_text)
        || super::super::literal_secrets::holds_literal_secret(text)
        || super::super::literal_ssn_echo::echoes_ssn(&model.normalized_text)
        || super::super::hook_neutering::neuters_git_hooks(&model.normalized_text)
        || super::super::hook_neutering::neuters_git_hooks(text)
        || model
            .wrapper_chain
            .iter()
            .any(|wrapper| hint_program(super::super::executable_basename(wrapper)))
        || model.segments.iter().any(|segment| {
            // A wrapper such as `sudo` or `env` is peeled off the program the
            // segment names, so the wrappers and the first word count too.
            let local_rsync =
                segment.executable.as_deref().is_some_and(|executable| {
                    super::super::executable_basename(executable) == "rsync"
                }) && super::super::rsync_local::local_copy_segment(segment);
            segment
                .executable
                .iter()
                .chain(&segment.wrapper_chain)
                .chain(segment.tokens.first())
                .map(|word| super::super::executable_basename(word))
                .any(|name| hint_program(name) && !(name == "rsync" && local_rsync))
                || segment.executable.as_deref().is_some_and(|executable| {
                    super::super::executable_basename(executable) == "go"
                        && super::super::go_toolchain::env_requires_approval_even_when_contained(
                            &segment.arguments,
                        )
                })
        })
        || crate::package_intent_parser::parse_package_intent(
            text,
            Some(workspace),
            home,
            None,
            None,
        )
        .is_some()
}

/// The shape the sink runs a command that entered as issued: the exact
/// bytes, whole, with no script read outside the workspace. `None` when the
/// text no longer parses or one of the text screens keeps its review, so a
/// command edited after its decision cannot reach the sandbox this way.
/// A network client or a privilege program: either would only fail in the
/// sandbox, so the review is the better answer.
fn hint_program(name: &str) -> bool {
    NETWORK_CLIENTS.contains(&name) || PRIVILEGE_PROGRAMS.contains(&name)
}

#[cfg(unix)]
pub(crate) fn raw_shape(text: &str, workspace: &Path, home: Option<&Path>) -> Option<super::Shape> {
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: text.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .ok()?;
    if text_keeps_review(&model, Some(text), workspace, home) {
        return None;
    }
    Some(super::Shape {
        bootstrap: None,
        prefix: None,
        remainder: None,
        init_span: None,
        read_files: Vec::new(),
    })
}

#[cfg(test)]
#[path = "workspace_contained_entry_tests.rs"]
mod tests;
