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
    extensions_contain, find_delete, host_eligible, mark_contained, removal, workspace_admissible,
    EXTENSION_REVIEW,
};
use crate::native_command_controls::CompiledNativeCommandControls;
use crate::pretool::PathContext;
use crate::CanonicalCommandV1;
use guard_contracts::{GuardExecutionEnvironmentV1, PreToolActionTypeV1, PreToolResultV1};
use serde_json::Value;
use std::path::Path;
use std::time::{Duration, Instant};

/// The review a command with no narrower rule receives.
const GENERIC_REVIEW: &str = "native_command_review_required";
/// The review a command receives when its check ran out of time.
const TIMED_OUT_REVIEW: &str = "native_command_extension_evaluation_timed_out";
/// How long the entry screens may run once the decision's own budget is spent.
const UNFINISHED_SCREEN_BUDGET: Duration = Duration::from_millis(250);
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
}

/// Send a generic review into the sandbox when contained entry is on for
/// this harness and nothing above keeps it.
pub(in crate::pretool) fn admit(result: &mut PreToolResultV1, call: &Call<'_>) {
    // The first hook in a folder starts the search its launch will run, so
    // the answer is usually there before a command needs the box.
    #[cfg(unix)]
    if crate::contained_entry::enabled(call.context.guard_home.map(Path::new), call.harness) {
        let home = call.context.home_dir.map(Path::new);
        if let Some(workspace) = call
            .context
            .cwd
            .and_then(|cwd| workspace_admissible(Path::new(cwd), home))
        {
            crate::contained_box_fit::prime(&workspace, home);
        }
    }
    if !cfg!(unix)
        || crate::pretool::screen_trace::step("wc_entry:103") || result.minimum_action != "review"
        || crate::pretool::screen_trace::step("wc_entry:104") || !matches!(
            result.reason_code.as_str(),
            GENERIC_REVIEW | EXTENSION_REVIEW | TIMED_OUT_REVIEW
        )
        || crate::pretool::screen_trace::step("wc_entry:108") || result.action.action_type != PreToolActionTypeV1::Command
        || crate::pretool::screen_trace::step("wc_entry:109") || result.action.sensitive_target
        || crate::pretool::screen_trace::step("wc_entry:110") || !crate::contained_entry::enabled(call.context.guard_home.map(Path::new), call.harness)
        || crate::pretool::screen_trace::step("wc_entry:111") || call.payload.get(crate::contained_entry::UNREACHABLE_FIELD) == Some(&Value::Bool(true))
        || crate::pretool::screen_trace::step("wc_entry:112") || !host_eligible(call.harness, call.event, call.payload)
        || crate::pretool::screen_trace::step("wc_entry:113") || crate::contained_entry::runtime_sink_off(
            std::env::var_os(crate::contained_entry::RUNTIME_SINK_SWITCH).as_deref(),
        )
    {
        crate::pretool::screen_trace::step("wc_entry:117");
        return;
    }
    let (Some(model), Some(controls), Some(cwd)) = (call.model, call.controls, call.context.cwd)
    else {
        crate::pretool::screen_trace::step("wc_entry:121");
        return;
    };
    // The call's own directory is the sandbox root, as on the classifier
    // route; a broad or sensitive directory is never one.
    let Some(workspace) =
        workspace_admissible(Path::new(cwd), call.context.home_dir.map(Path::new))
    else {
        crate::pretool::screen_trace::step("wc_entry:128");
        return;
    };
    let _screens = budget::begin();
    let issued = call;
    let text = launch_folder::issued_text(call);
    let text = text.as_deref();
    // The launch may root the box in a neighbouring repository the command
    // enters. It is judged from that folder, as from a session started there.
    let Some(workspace) = launch_folder::launch_folder(call, text, workspace) else {
        crate::pretool::screen_trace::step("wc_entry:137");
        return;
    };
    let Some(cwd) = launch_folder::launch_cwd(&workspace, cwd) else {
        crate::pretool::screen_trace::step("wc_entry:140");
        return;
    };
    let call = &Call {
        context: PathContext {
            cwd: Some(cwd),
            ..call.context
        },
        ..*call
    };
    let session = crate::contained_box_view::session_of(call.harness, call.payload);
    let _view = crate::contained_box_view::open(
        call.context.guard_home.map(Path::new),
        call.harness,
        session,
        &workspace,
        call.context.home_dir.map(Path::new),
    );
    // Another agent session's scratch folder is never this session's box.
    if issued.context.cwd != Some(cwd) && crate::contained_box_view::another_sessions(&workspace) {
        crate::pretool::screen_trace::step("wc_entry:159");
        return;
    }
    // A check that finished must find only risks the sandbox bounds. One that
    // ran out of time found nothing either way; the sink's second check
    // settles it before launch.
    let unfinished = unfinished(result);
    if (!unfinished && !extensions_contain(result, controls, model, false))
        || crate::pretool::screen_trace::step("wc_entry:166") || (unfinished && visibly_mutates(model))
        || crate::pretool::screen_trace::step("wc_entry:167") || text_keeps_review(
            model,
            call.command_text,
            &workspace,
            call.context.home_dir.map(Path::new),
        )
        || crate::pretool::screen_trace::step("wc_entry:173") || super::credential_names::names_credential_path(model, Path::new(cwd))
        || crate::pretool::screen_trace::step("wc_entry:174") || super::scratch::over_guard_home(model, &workspace, call.context)
        // The sandbox would deny these too, but it is a second wall, never a
        // stand-in for the stop Guard gives them with the sandbox off.
        || crate::pretool::screen_trace::step("wc_entry:177") || protected::names_protected_object(
            model,
            // A heredoc body is in the issued text, not the parsed model.
            text,
            Path::new(cwd),
            &workspace,
            call.context.home_dir,
        )
        // A link made inside the command is unseen by the check: the box would
        // deny the write, but only as a second wall behind Guard's review.
        || crate::pretool::screen_trace::step("wc_entry:187") || made_links::keeps_review(
            model,
            text,
            &workspace,
        )
        || crate::pretool::screen_trace::step("wc_entry:192") || budget::spent()
        // A program the box cannot execute would only fail inside it.
        || crate::pretool::screen_trace::step("wc_entry:194") || super::launch::outside(model, &workspace, call.context, call.execution_environment)
        // The sandbox's fresh shell has none of the session's definitions.
        || crate::pretool::screen_trace::step("wc_entry:196") || super::lookups::looks_up_session_definitions(
            model,
            call.execution_environment
                .map(|environment| environment.path.as_str()),
        )
        || crate::pretool::screen_trace::step("wc_entry:201") || brace_edit::expands_braces_into_an_edit(
            model,
            text,
        )
        || crate::pretool::screen_trace::step("wc_entry:205") || budget::spent()
        || crate::pretool::screen_trace::step("wc_entry:206") || super::super::post_merge_hook::keeps_review(model, &workspace)
        || crate::pretool::screen_trace::step("wc_entry:207") || super::super::post_merge_hook::shared_commit_keeps_review(model, Path::new(cwd), &workspace)
        || crate::pretool::screen_trace::step("wc_entry:208") || super::super::post_merge_hook::unnameable_hook_keeps_review(
            model,
            Path::new(cwd),
            &workspace,
        )
        || crate::pretool::screen_trace::step("wc_entry:213") || budget::spent()
        || crate::pretool::screen_trace::step("wc_entry:214") || super::super::git_data_moves::keeps_review(model, Path::new(cwd), &workspace)
        || crate::pretool::screen_trace::step("wc_entry:215") || !super::super::post_merge_hook::box_serves_hooks(&workspace)
        || crate::pretool::screen_trace::step("wc_entry:216") || budget::spent()
        || crate::pretool::screen_trace::step("wc_entry:217") || worktree_hooks::keeps_review(
            model,
            text,
            call.context,
            call.execution_environment,
        )
        || crate::pretool::screen_trace::step("wc_entry:223") || removal::destroys_workspace(result, model, &workspace)
        || crate::pretool::screen_trace::step("wc_entry:224") || budget::spent()
        || crate::pretool::screen_trace::step("wc_entry:225") || removal::loses_work(result, model, call.context, call.execution_environment)
        || crate::pretool::screen_trace::step("wc_entry:226") || find_delete::leaves_workspace(model, Path::new(cwd), &workspace)
        || crate::pretool::screen_trace::step("wc_entry:227") || removal::rsync_replaces_work(
            model,
            call.command_text,
            call.context,
            call.execution_environment,
        )
        || crate::pretool::screen_trace::step("wc_entry:233") || budget::spent()
        || crate::pretool::screen_trace::step("wc_entry:234") || super::super::git_local_writes::forms::commit_needs_keyring(
            model,
            call.context,
            call.execution_environment,
        )
        || crate::pretool::screen_trace::step("wc_entry:239") || super::super::workspace_git_environment::session_git_variables(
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
        || crate::pretool::screen_trace::step("wc_entry:250") || budget::spent()
        || crate::pretool::screen_trace::step("wc_entry:251") || reach_screens::keeps_review(result, call, model, &workspace)
        || crate::pretool::screen_trace::step("wc_entry:252") || budget::spent()
        // A command not read in full is also judged by its words.
        || crate::pretool::screen_trace::step("wc_entry:254") || unread_parts::keeps_review(result, call, model, controls, Path::new(cwd))
        || crate::pretool::screen_trace::step("wc_entry:255") || budget::spent()
        // Last, since it may ask Git what a command would replace.
        || crate::pretool::screen_trace::step("wc_entry:257") || harm::keeps_review(call, model, &workspace)
    {
        redirect::suggest(
            result,
            issued,
            model,
            Path::new(issued.context.cwd.unwrap_or(cwd)),
        );
        crate::pretool::screen_trace::step("wc_entry:265");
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
        || crate::pretool::screen_trace::step("wc_entry:285") || budget::spent()
    {
        crate::pretool::screen_trace::step("wc_entry:287");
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
        crate::pretool::screen_trace::step("wc_entry:297");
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

/// The deadline the entry screens run under. A review that stands because
/// its check ran out of time arrives with the budget spent, and a screen
/// with no time left keeps the review, so the screens get a short budget of
/// their own.
pub(in crate::pretool) fn screen_deadline(
    result: &PreToolResultV1,
    deadline: Option<Instant>,
) -> Option<Instant> {
    let now = Instant::now();
    if result.reason_code == TIMED_OUT_REVIEW && deadline.is_some_and(|limit| limit <= now) {
        Some(now + UNFINISHED_SCREEN_BUDGET)
    } else {
        deadline
    }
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
        || crate::pretool::screen_trace::step("wc_entry:336") || unread_text_keeps_review(model, text, workspace, home)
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
        // A `cd` the box cannot follow would fail inside it.
        || crate::pretool::screen_trace::step("wc_entry:351") || super::scratch::entered(model, text, workspace, home).is_err()
        // The box has no stored login to give, and reading one is a review.
        || crate::pretool::screen_trace::step("wc_entry:353") || super::login::reads_a_stored_login(text)
        // Each part again, from the folder and the program it really runs.
        || crate::pretool::screen_trace::step("wc_entry:355") || reach_screens::text_keeps_review(model, text, workspace, home)
        || crate::pretool::screen_trace::step("wc_entry:356") || super::super::literal_secrets::holds_literal_secret(&model.normalized_text)
        || crate::pretool::screen_trace::step("wc_entry:357") || super::super::literal_secrets::holds_literal_secret(text)
        || crate::pretool::screen_trace::step("wc_entry:358") || super::super::literal_ssn_echo::echoes_ssn(&model.normalized_text)
        || crate::pretool::screen_trace::step("wc_entry:359") || super::super::hook_neutering::neuters_git_hooks(&model.normalized_text)
        || crate::pretool::screen_trace::step("wc_entry:360") || super::super::hook_neutering::neuters_git_hooks(text)
        || crate::pretool::screen_trace::step("wc_entry:361") || model
            .wrapper_chain
            .iter()
            .any(|wrapper| hint_program(super::super::executable_basename(wrapper)))
        || crate::pretool::screen_trace::step("wc_entry:365") || model.segments.iter().any(|segment| {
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
                || crate::pretool::screen_trace::step("wc_entry:379") || acts_on_a_remote_service(segment)
                || crate::pretool::screen_trace::step("wc_entry:380") || segment.executable.as_deref().is_some_and(|executable| {
                    super::super::executable_basename(executable) == "go"
                        && super::super::go_toolchain::env_requires_approval_even_when_contained(
                            &segment.arguments,
                        )
                })
        })
        || crate::pretool::screen_trace::step("wc_entry:387") || crate::package_intent_parser::parse_package_intent(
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
        crate::pretool::screen_trace::step("wc_entry:411");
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

#[path = "workspace_contained_entry_brace_edit.rs"]
mod brace_edit;

#[path = "workspace_contained_entry_budget.rs"]
pub(in crate::pretool) mod budget;

#[path = "workspace_contained_entry_harm.rs"]
mod harm;
#[path = "workspace_contained_entry_launch_folder.rs"]
mod launch_folder;
#[path = "workspace_contained_entry_made_links.rs"]
mod made_links;

#[path = "workspace_contained_entry_reach_screens.rs"]
mod reach_screens;
#[path = "workspace_contained_entry_unread.rs"]
pub(super) mod unread;

#[path = "workspace_contained_entry_unread_judged.rs"]
mod unread_parts;

#[path = "workspace_contained_entry_worktree_hooks.rs"]
mod worktree_hooks;

#[path = "workspace_contained_entry_protected.rs"]
mod protected;

#[path = "workspace_contained_entry_mutation.rs"]
mod mutation;
use mutation::{
    unfinished, visibly_mutates, DISCARDING_REDIRECTIONS, GUARD_PROGRAMS, MUTATING_PROGRAMS,
    OUTPUT_OPTION_PROGRAMS,
};
#[path = "workspace_contained_entry_redirect.rs"]
mod redirect;
#[path = "workspace_contained_entry_remote.rs"]
mod remote;
pub(in crate::pretool) use harm::overwrites_what_it_moved;
pub(in crate::pretool) use launch_folder::judge_as_written;
pub(in crate::pretool) use protected::searches_a_linked_secret;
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
mod tests;
