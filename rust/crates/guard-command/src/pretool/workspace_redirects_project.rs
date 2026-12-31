//! A command that enters another project by its full path first and writes
//! files there: `cd ~/work/service && make check > build.log 2>&1`.
//!
//! With contained entry on, the launch roots the box in the project the `cd`
//! enters. The reading from the session's own folder sees a write that leaves
//! that folder and keeps the review. Here the text after the `cd` is judged
//! from the project, as in a session started there, and has to earn the
//! sandbox by itself. The whole command has to earn it from the session's
//! folder too, with the files it writes in view, so entering a project never
//! admits what either reading holds.

use std::path::Path;
use std::time::Instant;

use guard_contracts::{GuardExecutionEnvironmentV1, PreToolResultV1};
use serde_json::Value;

use super::super::command_rewrite::payload_with_command;
use super::super::evaluate_envelope;
use super::subfolder::sandboxed;
use crate::native_command_controls::CompiledNativeCommandControls;
use crate::pretool::script_content::fed;
use crate::pretool::workspace_contained::{self, entry};
use crate::pretool::PathContext;

/// The sandbox verdict for `command` when it writes in a project it enters.
/// `None` keeps the decision it has.
#[allow(clippy::too_many_arguments)]
pub(super) fn contained(
    harness: &str,
    event: &str,
    payload: &Value,
    command: &str,
    controls: Option<&CompiledNativeCommandControls>,
    deadline: Option<Instant>,
    context: PathContext<'_>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
) -> Option<PreToolResultV1> {
    if !entry::serves(context.guard_home, harness, event, payload) {
        return None;
    }
    let home = context.home_dir.map(Path::new)?;
    let session = workspace_contained::sandbox_directory(context)?;
    let root = crate::contained_box_fit::launch_root(command, &session, home)?;
    if root != session && another_sessions(harness, payload, &root, context) {
        return None;
    }
    let rest = entry::launch_folder::without_entering(command, &root, Some(home))?;
    let (projected, _, named, _) = super::project_scan(command, Some(&root))?;
    if !named.written.is_empty() && prints_stored_files(&projected) {
        return None;
    }
    entry::raw_shape(command, &root, Some(home))?;
    let inside = PathContext {
        cwd: Some(root.to_str()?),
        ..context
    };
    // The session's own folder is not the one a spelled-out program runs in, so
    // it may do no more than read and write files there. Without a redirect that
    // writes, such a program is all there is to judge.
    match fed::only_reads_and_writes_here(rest, inside) {
        Some(true) => {}
        None if !named.written.is_empty() => {}
        _ => return None,
    }
    let there = super::contained_here(
        harness,
        event,
        &payload_with_command(payload, command, rest),
        rest,
        controls,
        deadline,
        inside,
        execution_environment,
        true,
    )?;
    if !sandboxed(&there) {
        return None;
    }
    let _written = entry::judge_as_written(command, &named.written);
    let mut whole = evaluate_envelope(
        harness,
        event,
        &payload_with_command(payload, command, &projected),
        controls,
        deadline,
        context,
        execution_environment,
        false,
    );
    if sandboxed(&whole) {
        return Some(whole);
    }
    // Steps that need no sandbox without their redirects still write in it.
    // What follows the `cd` was judged above by the same two rules.
    let harmless = whole.minimum_action == "allow" && super::stays_offline(&projected, true);
    let narrower = whole.minimum_action == "sandbox-required"
        && super::super::redirect_projection::redirected_profile(&whole.reason_code);
    if whole.action.sensitive_target || !(harmless || narrower) {
        return None;
    }
    workspace_contained::mark_contained(&mut whole);
    Some(whole)
}

/// The options that make `git log` print what each commit changed.
const PATCHES: [&str; 10] = [
    "-p",
    "-u",
    "-U",
    "-L",
    "--pa",
    "--un",
    "--cc",
    "--bi",
    "--remerge",
    "--diff-m",
];

/// Whether `projected` has Git print a stored version of a file, also from a
/// nested shell. Saved in the project it enters, that version takes the place
/// of a file nobody in this session has read, so the review stays. A log that
/// carries its patches spells the same versions out.
fn prints_stored_files(projected: &str) -> bool {
    let Some(model) = fed::parsed(projected) else {
        return true;
    };
    // `echo` alone prints its words. In a pipe or a substitution they may run.
    let runs_words = projected.contains(['|', '`', '$', '<']);
    model.segments.iter().any(|segment| {
        if !runs_words && matches!(segment.executable.as_deref(), Some("echo" | "printf")) {
            return false;
        }
        let (mut git, mut prints, mut log, mut patch) = (false, false, false, false);
        let words = segment.executable.iter().chain(&segment.arguments);
        for word in words
            .flat_map(|text| text.split(|c: char| !(c.is_ascii_alphanumeric() || "-_".contains(c))))
        {
            git |= word == "git";
            prints |= matches!(word, "show" | "cat-file" | "whatchanged" | "format-patch");
            log |= word == "log";
            patch |= PATCHES.iter().any(|option| word.starts_with(option));
        }
        git && (prints || log && patch)
    })
}

/// Whether `root` holds the files of another agent session. Work there keeps
/// its review, as on the contained entry route.
fn another_sessions(harness: &str, payload: &Value, root: &Path, context: PathContext<'_>) -> bool {
    let _view = crate::contained_box_view::open(
        context.guard_home.map(Path::new),
        harness,
        crate::contained_box_view::session_of(harness, payload),
        root,
        context.home_dir.map(Path::new),
    );
    crate::contained_box_view::another_sessions(root)
}

#[cfg(test)]
#[path = "workspace_redirects_project_tests.rs"]
mod tests;
