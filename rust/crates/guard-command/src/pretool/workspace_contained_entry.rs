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
//! * Guard's own state, programs and controls, never reached silently;
//! * text that is already disclosure: a literal secret or a printed
//!   identification number lands in the transcript whether or not it runs;
//! * a hook switched off, a commit that needs the user's keyring or a program
//!   outside the roots the box executes from;
//! * a lookup such as `which NAME` that may print a session function or
//!   alias the sandbox's fresh shell does not have, and an in-place edit whose
//!   words the shell rewrites by brace expansion;
//! * an object the sandbox would deny, such as Git's metadata, a linked
//!   destination, a shell startup file or a credential file a search reaches
//!   ([`protected`]): the sandbox is a second wall behind Guard's review;
//! * an existing file named like a credential store, such as
//!   `brand-github-token.txt`. The sandbox withholds only the fixed secret
//!   class by path, so it would hand such a file's contents back where the
//!   read review holds it;
//! * package installs and one-shot executions (supply-chain admission's);
//! * network clients and privilege escalation. Both would only fail in the
//!   sandbox, so the review is the better answer for now. This is a routing
//!   hint, not a boundary: a command that hides either one fails inside the
//!   sandbox and never escapes it.
//!
//! Every other generic review becomes the classifier route's own
//! `sandbox-required` receipt, which the sink re-derives before launch.
//!
//! A review Guard raised because its check against the user's command rules
//! ran out of time takes the same route. The screens above still run, on a
//! short budget of their own, and the receipt says the check did not finish
//! ([`crate::contained_entry::UNFINISHED_ENTRY_REASON`]). The sink launches
//! such a command only when the second check it takes before launch finishes
//! and still sends the command to the sandbox, so a rule that would have held
//! the command is always applied before it runs.

use super::{
    extensions_contain_when, find_delete, keeps_work, mark_contained, removal,
    workspace_admissible, EXTENSION_REVIEW,
};
use crate::native_command_controls::CompiledNativeCommandControls;
use crate::pretool::PathContext;
use crate::CanonicalCommandV1;
use guard_contracts::{GuardExecutionEnvironmentV1, PreToolActionTypeV1, PreToolResultV1};
use serde_json::Value;
use std::path::Path;
use std::time::Instant;

/// The review a command with no narrower rule receives.
const GENERIC_REVIEW: &str = "native_command_review_required";
/// The review a command receives when its check ran out of time.
const TIMED_OUT_REVIEW: &str = "native_command_extension_evaluation_timed_out";
/// The receipt's reason sentence for a command that entered as issued.
pub(crate) const ENTRY_REASON_TEXT: &str = concat!(
    "HOL Guard runs this command as issued in its workspace sandbox, ",
    "without network, home folder or credential files, ",
    "so work outside the workspace fails there with an ordinary error.",
);

/// The facts one hook call brings to the admission.
#[derive(Clone, Copy)]
pub(in crate::pretool) struct Call<'a> {
    pub model: Option<&'a CanonicalCommandV1>,
    pub controls: Option<&'a CompiledNativeCommandControls>,
    pub context: PathContext<'a>,
    pub execution_environment: Option<&'a GuardExecutionEnvironmentV1>,
    pub harness: &'a str,
    pub event: &'a str,
    pub payload: &'a Value,
    pub command_text: Option<&'a str>,
    pub deadline: Option<Instant>,
    /// The reason and the action the command had before the Git floor.
    pub before_git_floor: (&'a str, &'a str),
}

/// Send a generic review into the sandbox when contained entry is on for
/// this harness and nothing above keeps it.
pub(in crate::pretool) fn admit(result: &mut PreToolResultV1, call: &Call<'_>) {
    // The first hook in a folder starts early the search its launch will run.
    #[cfg(unix)]
    launch_folder::prime_session(call);
    if !mutation::generic_review(result, call.model, call.before_git_floor)
        || result.action.action_type != PreToolActionTypeV1::Command
        || result.action.sensitive_target
        || !serves(
            call.context.guard_home,
            call.harness,
            call.event,
            call.payload,
        )
        || crate::contained_entry::drives_a_browser(call.payload)
    {
        return;
    }
    let (Some(model), Some(controls), Some(cwd)) = (call.model, call.controls, call.context.cwd)
    else {
        return;
    };
    // The call's own directory is the sandbox root, as on the classifier
    // route; a broad or sensitive directory is never one.
    let Some(workspace) = windows::workspace(cwd, call.context.home_dir) else {
        return;
    };
    let _screens = budget::begin();
    let issued = call;
    let text = launch_folder::issued_text(call);
    let text = text.as_deref();
    // The launch may root the box in a neighbouring repository the command
    // enters. It is judged from that folder, as from a session started there.
    let Some(workspace) = launch_folder::launch_folder(call, text, workspace) else {
        return;
    };
    let Some(cwd) = launch_folder::launch_cwd(&workspace, cwd) else {
        return;
    };
    let call = &Call {
        context: PathContext {
            cwd: Some(cwd),
            ..call.context
        },
        ..*call
    };
    // A first `cd` into that folder does nothing there. What follows it is
    // judged alone; rule results count the steps of the whole command.
    let entered = launch_folder::entered(call, &workspace);
    let call = &entered.as_ref().map_or(*call, |entered| entered.call(call));
    let (whole, model) = (model, call.model.unwrap_or(model));
    let text = launch_folder::issued_text(call);
    let text = text.as_deref();
    let _followed = windows::follow_fed_program(text, issued.context);
    let session = crate::contained_box_view::session_of(call.harness, call.payload);
    let _view = crate::contained_box_view::open_lending(
        call.command_text.unwrap_or_default(),
        call.context.guard_home.map(Path::new),
        call.harness,
        session,
        &workspace,
        call.context.home_dir.map(Path::new),
    );
    // Some of what may run in the session's own project may not run elsewhere.
    if launch_folder::keeps_review(issued, call, model, &workspace) {
        return;
    }
    // A check that finished must find only risks the sandbox bounds. One that
    // ran out of time found nothing either way; the sink's second check
    // settles it before launch.
    let unfinished = unfinished(result);
    if (!unfinished && !extensions_contain_when(result, controls, whole, false, |seen, model| {
            // The harm screen below holds a write over an existing file.
            keeps_work::keeps_work(seen, model) || keeps_work::only_prints_to_a_file(seen, model)
        }))
        || (unfinished && visibly_mutates(model))
        || text_keeps_review(
            model,
            call.command_text,
            &workspace,
            call.context.home_dir.map(Path::new),
        )
        || super::credential_names::names_credential_path(model, Path::new(cwd))
        || super::scratch::over_guard_home(model, &workspace, call.context)
        // The sandbox would deny these too, but it is a second wall, never a
        // stand-in for the stop Guard gives them with the sandbox off.
        || protected::names_protected_object(
            model,
            // A heredoc body is in the issued text, not the parsed model.
            text,
            Path::new(cwd),
            &workspace,
            call.context.home_dir,
        )
        // A link made inside the command is unseen by the check: the box would
        // deny the write, but only as a second wall behind Guard's review.
        || made_links::keeps_review(
            model,
            text,
            &workspace,
        )
        || budget::spent()
        // A program the box cannot execute would only fail inside it.
        || super::launch::outside(model, &workspace, call.context, call.execution_environment)
        // The sandbox's fresh shell has none of the session's definitions.
        || super::lookups::looks_up_session_definitions(
            model,
            call.execution_environment
                .map(|environment| environment.path.as_str()),
        )
        || brace_edit::expands_braces_into_an_edit(
            model,
            text,
        )
        || budget::spent()
        || super::super::post_merge_hook::keeps_review(model, &workspace)
        || super::super::post_merge_hook::shared_commit_keeps_review(model, Path::new(cwd), &workspace)
        || super::super::post_merge_hook::unnameable_hook_keeps_review(
            model,
            Path::new(cwd),
            &workspace,
        )
        || budget::spent()
        || super::super::git_data_moves::keeps_review(model, Path::new(cwd), &workspace)
        || !super::super::post_merge_hook::box_serves_hooks(&workspace)
        || budget::spent()
        || worktree_hooks::keeps_review(
            model,
            text,
            call.context,
            call.execution_environment,
        )
        || removal::destroys_workspace(result, whole, &workspace)
        || budget::spent()
        || removal::loses_work(result, whole, call.context, call.execution_environment)
        || find_delete::leaves_workspace(model, Path::new(cwd), &workspace)
        || removal::rsync_replaces_work(
            model,
            call.command_text,
            call.context,
            call.execution_environment,
        )
        || budget::spent()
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
        || budget::spent()
        || reach_screens::keeps_review(result, call, model, &workspace)
        || budget::spent()
        // A command not read in full is also judged by its words.
        || unread_parts::keeps_review(result, call, model, controls, Path::new(cwd))
        || budget::spent()
        || windows::steps_keep_review(result, model, text, issued.context, call.execution_environment)
        || budget::spent()
        // Last, since it may ask Git what a command would replace.
        || harm::keeps_review(call, model, &workspace)
    {
        redirect::suggest(
            result,
            issued,
            whole,
            Path::new(issued.context.cwd.unwrap_or(cwd)),
        );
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
    ) || !box_probe::starts()
        // A screen cut short may have answered from less than it needs.
        || budget::spent()
    {
        return;
    }
    // The launch searches the whole folder and its refusal has no buttons, so
    // a folder not known to pass keeps the review.
    #[cfg(unix)]
    if !crate::contained_box_fit::fits(
        call.context.guard_home.map(Path::new),
        &workspace,
        call.context.home_dir.map(Path::new),
    ) {
        return;
    }
    mark_contained(result);
    result.reason = if unfinished {
        crate::contained_entry::UNFINISHED_ENTRY_REASON
    } else {
        ENTRY_REASON_TEXT
    }
    .into();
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
    // The screens over segments find nothing in a command not read in full.
    let text = command_text.unwrap_or(&model.normalized_text);
    issued_text_keeps_review(model, command_text, workspace, home)
        || unread_text_keeps_review(model, text, workspace, home)
}

/// The same without the screen for a command the parser did not split.
fn issued_text_keeps_review(
    model: &CanonicalCommandV1,
    command_text: Option<&str>,
    workspace: &Path,
    home: Option<&Path>,
) -> bool {
    let text = command_text.unwrap_or(&model.normalized_text);
    // Guard's own state and controls keep their review: an agent must never
    // reach them silently, even where the sandbox would deny the write.
    super::super::reaches_guard(model)
        // A sandbox-owned assignment is not inert in the issued shell.
        || super::status::changes_box_setting(model, command_text)
        // A `cd` the box cannot follow would fail inside it. The step reader
        // followed each one when it found the folder of the fed program.
        || (super::super::script_content::fed_folder::held().is_none()
            && super::scratch::entered(model, text, workspace, home).is_err())
        // The box has no stored login to give, and reading one is a review.
        || super::login::reads_a_stored_login(text)
        // Each part again, from the folder and the program it really runs.
        || reach_screens::text_keeps_review(model, text, workspace, home)
        || super::super::literal_secrets::holds_literal_secret(&model.normalized_text)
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
                || acts_on_a_remote_service(segment)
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

/// The screen over the words of a command. The parts it can write out again
/// are read like a command of their own; one the parser still does not read
/// in full keeps the decision when a shared list names something in it.
pub(super) fn unread_text_keeps_review(
    model: &CanonicalCommandV1,
    text: &str,
    workspace: &Path,
    home: Option<&Path>,
) -> bool {
    let reading = unread::read(text);
    if unread::read_in_full(model) {
        return reading.keeps == Some(unread::Finding::Hidden);
    }
    if reading.keeps.is_some() {
        return true;
    }
    match (reading.parts.as_deref()).and_then(reach_screens::parts_in_full) {
        // Read in full, so this does not come back here.
        Some((parts, model)) => text_keeps_review(&model, Some(&parts), workspace, home),
        None => reading.named,
    }
}

/// The model of `text`, when the parser reads all of it.
fn parsed_in_full(text: &str) -> Option<(&str, CanonicalCommandV1)> {
    let model = parse(text)?;
    unread::read_in_full(&model).then_some((text, model))
}

fn parse(text: &str) -> Option<CanonicalCommandV1> {
    crate::parse_command(&crate::CommandModelRequestV1 {
        command: text.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .ok()
}

#[cfg(unix)]
#[path = "workspace_contained_entry_raw_shape.rs"]
mod raw_shape;
#[cfg(unix)]
pub(crate) use raw_shape::raw_shape;

#[path = "workspace_contained_entry_box.rs"]
mod box_probe;
pub(in crate::pretool) use box_probe::serves;

#[path = "workspace_contained_entry_brace_edit.rs"]
mod brace_edit;

#[path = "workspace_contained_entry_budget.rs"]
pub(in crate::pretool) mod budget;

#[path = "workspace_contained_entry_harm.rs"]
mod harm;
#[path = "workspace_contained_entry_launch_folder.rs"]
pub(in crate::pretool) mod launch_folder;
#[path = "workspace_contained_entry_made_links.rs"]
mod made_links;

#[path = "workspace_contained_entry_reach_screens.rs"]
mod reach_screens;
#[path = "workspace_contained_entry_unread.rs"]
pub(in crate::pretool) mod unread;

#[path = "workspace_contained_entry_unread_judged.rs"]
mod unread_parts;

#[path = "workspace_contained_entry_windows.rs"]
pub(crate) mod windows;
#[path = "workspace_contained_entry_worktree_hooks.rs"]
mod worktree_hooks;

#[path = "workspace_contained_entry_protected.rs"]
mod protected;

#[path = "workspace_contained_entry_mutation.rs"]
mod mutation;
pub(in crate::pretool) use budget::screen_deadline;
use mutation::{
    unfinished, visibly_mutates, DISCARDING_REDIRECTIONS, GUARD_PROGRAMS, MUTATING_PROGRAMS,
    OUTPUT_OPTION_PROGRAMS,
};
#[path = "workspace_contained_entry_redirect.rs"]
mod redirect;
#[path = "workspace_contained_entry_remote.rs"]
mod remote;
#[cfg(windows)]
pub use harm::saves::replaceable_saves;
pub(in crate::pretool) use harm::saves::saves_over_work;
pub(in crate::pretool) use harm::written_over;
pub(in crate::pretool) use launch_folder::{
    judge_as_written, judge_written_as, judged_beside_a_write,
};
pub(in crate::pretool) use protected::searches_a_linked_secret;
pub(in crate::pretool) use reach_screens::piped_and_redirected_names_keep_review;
use remote::{acts_on_a_remote_service, hint_program};
pub(in crate::pretool) use worktree_hooks::program_keeps_review as program_adds_hooked_worktree;

#[cfg(test)]
#[path = "workspace_contained_entry_fit_tests.rs"]
mod fit_tests;
#[cfg(test)]
#[path = "workspace_contained_entry_scratch_tests.rs"]
mod scratch_tests;
#[cfg(test)]
#[path = "workspace_contained_entry_shapes_tests.rs"]
mod shapes_tests;
#[cfg(test)]
#[path = "workspace_contained_entry_tests.rs"]
pub(crate) mod tests;
