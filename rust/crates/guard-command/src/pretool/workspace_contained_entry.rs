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
        || result.minimum_action != "review"
        || !matches!(
            result.reason_code.as_str(),
            GENERIC_REVIEW | EXTENSION_REVIEW | TIMED_OUT_REVIEW
        )
        || result.action.action_type != PreToolActionTypeV1::Command
        || result.action.sensitive_target
        || !crate::contained_entry::enabled(call.context.guard_home.map(Path::new), call.harness)
        || call.payload.get(crate::contained_entry::UNREACHABLE_FIELD) == Some(&Value::Bool(true))
        || !host_eligible(call.harness, call.event, call.payload)
        || crate::contained_entry::runtime_sink_off(
            std::env::var_os(crate::contained_entry::RUNTIME_SINK_SWITCH).as_deref(),
        )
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
    let session = crate::contained_box_view::session_of(call.harness, call.payload);
    let _view = crate::contained_box_view::open(
        call.context.guard_home.map(Path::new),
        call.harness,
        session,
        &workspace,
        call.context.home_dir.map(Path::new),
    );
    // A check that finished must find only risks the sandbox bounds. One that
    // ran out of time found nothing either way; the sink's second check
    // settles it before launch.
    let unfinished = unfinished(result);
    if (!unfinished && !extensions_contain(result, controls, model, false))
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
            call.command_text.or_else(|| {
                call.payload
                    .pointer("/tool_input/command")
                    .and_then(serde_json::Value::as_str)
            }),
            Path::new(cwd),
            &workspace,
            call.context.home_dir,
        )
        // A link made inside the command is unseen by the check: the box would
        // deny the write, but only as a second wall behind Guard's review.
        || made_links::keeps_review(
            model,
            call.command_text.or_else(|| {
                call.payload
                    .pointer("/tool_input/command")
                    .and_then(serde_json::Value::as_str)
            }),
            &workspace,
        )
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
            call.command_text.or_else(|| {
                call.payload
                    .pointer("/tool_input/command")
                    .and_then(serde_json::Value::as_str)
            }),
        )
        || super::super::post_merge_hook::keeps_review(model, &workspace)
        || super::super::post_merge_hook::shared_commit_keeps_review(model, Path::new(cwd), &workspace)
        || !super::super::post_merge_hook::box_serves_hooks(&workspace)
        || worktree_hooks::keeps_review(
            model,
            call.command_text.or_else(|| {
                call.payload
                    .pointer("/tool_input/command")
                    .and_then(serde_json::Value::as_str)
            }),
            call.context,
            call.execution_environment,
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
        || reach_screens::keeps_review(result, call, model, &workspace)
        // A command not read in full is also judged by its words.
        || unread_parts::keeps_review(result, call, model, controls, Path::new(cwd))
        // Last, since it may ask Git what a command would replace.
        || harm::keeps_review(call, model, &workspace)
    {
        redirect::suggest(result, call, model, Path::new(cwd));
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
    {
        return;
    }
    // The launch searches the whole folder and its refusal has no buttons, so
    // a folder not known to pass keeps the review.
    #[cfg(unix)]
    if !crate::contained_box_fit::fits(
        call.context.guard_home.map(Path::new),
        &box_root(call, &workspace),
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

/// The folder the launch of this call roots its box in.
#[cfg(unix)]
fn box_root(call: &Call<'_>, workspace: &Path) -> std::path::PathBuf {
    let command = call
        .payload
        .pointer("/tool_input/command")
        .and_then(serde_json::Value::as_str)
        .or(call.command_text);
    match (command, call.context.home_dir) {
        (Some(command), Some(home)) => {
            crate::contained_box_fit::box_root(command, workspace, Path::new(home))
        }
        _ => workspace.to_path_buf(),
    }
}

/// Whether the review stands only because the check against the command
/// rules did not finish, and the part that ran found nothing. A rule the
/// partial check already matched keeps the review: the sandbox receipt
/// carries no finding from a check that did not finish.
fn unfinished(result: &PreToolResultV1) -> bool {
    result.reason_code == TIMED_OUT_REVIEW
        && result
            .command_extensions
            .as_ref()
            .is_some_and(|extensions| {
                extensions.evaluation_error.is_some()
                    && extensions.observations.is_empty()
                    && extensions.permission_observations.is_empty()
                    // The error is the only uncertainty the producer counts
                    // when both observation lists are empty.
                    && extensions.binding.uncertainty_count == 1
            })
}

/// Programs whose removal, overwrite or in-place edit the screens below find
/// only through the check's own findings. A check that did not finish found
/// none, so a command that names one keeps its review.
const MUTATING_PROGRAMS: [&str; 25] = [
    "cp", "dd", "ed", "ex", "find", "git", "install", "ln", "mv", "nvim", "patch", "perl", "rm",
    "rmdir", "rsync", "sed", "shred", "srm", "tee", "truncate", "unlink", "vi", "vim", "wipe",
    "xargs",
];
/// Programs that only write a file when given an output option, so their
/// ordinary use stays admitted and only `-o`/`--output` keeps the review.
const OUTPUT_OPTION_PROGRAMS: [&str; 2] = ["shuf", "sort"];
/// Guard's own commands.
const GUARD_PROGRAMS: [&str; 5] = [
    "hol-guard",
    "hol_guard",
    "plugin-ecosystem-scanner",
    "plugin-guard",
    "plugin-scanner",
];
/// Redirections that write nothing a user could lose.
const DISCARDING_REDIRECTIONS: [&str; 6] = [
    ">/dev/null",
    "2>/dev/null",
    "&>/dev/null",
    "2>&1",
    "1>&2",
    ">&2",
];

/// Whether the command names a mutating program, or redirects output into a
/// file, anywhere a check that did not finish could have missed it.
fn visibly_mutates(model: &CanonicalCommandV1) -> bool {
    let mutating =
        |word: &String| MUTATING_PROGRAMS.contains(&super::super::executable_basename(word));
    model.wrapper_chain.iter().any(mutating)
        || model.segments.iter().any(|segment| {
            segment
                .executable
                .iter()
                .chain(&segment.wrapper_chain)
                .chain(segment.tokens.first())
                .any(mutating)
                || segment.tokens.iter().any(|token| {
                    token.contains('>') && !DISCARDING_REDIRECTIONS.contains(&token.as_str())
                })
                || writes_through_output_option(segment)
        })
        || model.normalized_text.contains(">>")
}

/// Whether a `sort` or `shuf` segment names an output file. A short-option
/// cluster holding `o` counts, so `-ro FILE` and `-oFILE` are caught; a
/// cluster that only looks like one keeps a review it may not need.
fn writes_through_output_option(segment: &crate::CommandSegmentV1) -> bool {
    let program = segment
        .executable
        .as_deref()
        .or(segment.tokens.first().map(String::as_str))
        .map(super::super::executable_basename);
    if !program.is_some_and(|name| OUTPUT_OPTION_PROGRAMS.contains(&name)) {
        return false;
    }
    segment.arguments.iter().any(|token| {
        token == "--output"
            || token.starts_with("--output=")
            || (token.starts_with('-') && !token.starts_with("--") && token.contains('o'))
    })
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
    let text = command_text.unwrap_or(&model.normalized_text);
    // Guard's own state and controls keep their review: an agent must never
    // reach them silently, even where the sandbox would deny the write.
    super::super::reaches_guard(model)
        // A `cd` the box cannot follow would fail inside it.
        || super::scratch::entered(model, text, workspace, home).is_err()
        // The box has no stored login to give, and reading one is a review.
        || super::login::reads_a_stored_login(text)
        // Each part again, from the folder and the program it really runs.
        || reach_screens::text_keeps_review(model, text, workspace, home)
        // The screens over segments find nothing in a command not read in full.
        || unread_text_keeps_review(model, text, workspace, home)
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
    match reading.parts.as_deref().and_then(parsed_in_full) {
        // Read in full, so this does not come back here.
        Some((parts, model)) => text_keeps_review(&model, Some(parts), workspace, home),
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

/// The shape the sink runs a command that entered as issued: the exact
/// bytes, whole, with no script read outside the workspace. `None` when the
/// text no longer parses or one of the text screens keeps its review, so a
/// command edited after its decision cannot reach the sandbox this way.
#[cfg(unix)]
pub(crate) fn raw_shape(text: &str, workspace: &Path, home: Option<&Path>) -> Option<super::Shape> {
    let model = parse(text)?;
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

#[path = "workspace_contained_entry_box.rs"]
mod box_probe;

#[path = "workspace_contained_entry_brace_edit.rs"]
mod brace_edit;

#[path = "workspace_contained_entry_harm.rs"]
mod harm;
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

#[path = "workspace_contained_entry_redirect.rs"]
mod redirect;
#[path = "workspace_contained_entry_remote.rs"]
mod remote;
pub(in crate::pretool) use protected::searches_a_linked_secret;
use remote::{acts_on_a_remote_service, hint_program};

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
