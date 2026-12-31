//! The sandbox shape for the exact text about to run.
//!
//! The launcher re-derives a shape from the raw command, so several pre-tool
//! routes need the same derivation to tell whether the text they are about to
//! admit runs as the shape they judged. It sits beside the containment profile
//! it is built from rather than inside the restricted-pytest admission that
//! first needed it.

use super::generic::chain_literals::inert::temp_cd;
use super::generic::{chain_literals, workspace_redirects};
use super::{command_shape, Shape};
use crate::{parse_command, CommandModelRequestV1};
use std::path::Path;

/// How many readings deep a grouped or control-flow command is followed. A
/// loop written inside a conditional needs more than one, and the bound stops
/// a reading another reading rewrites again from running without end. It is
/// the pre-tool pass's own rewrite bound, so the sandbox follows a construct
/// exactly as far as the decision that routed the text here did.
const MAX_READING_ROUNDS: usize = super::MAX_REWRITE_ROUNDS;

/// The sandbox shape for the exact `text` about to run, or `None` when the
/// workspace sandbox cannot bound it. Literal-path redirects are classified
/// without them, chained `$NAME` uses as the literal assigned earlier in the
/// chain, and a `cd "$(mktemp -d)"` as the temporary stand-in; the raw text
/// still runs, so such a shape must run it whole, and the real `mktemp`
/// creates its directory under the sandbox's private `TMPDIR`.
pub(crate) fn exact_shape(text: &str, workspace: &Path) -> Option<Shape> {
    reading_shape(text, workspace, 0)
}

/// Whether the sandbox can launch `text` only as contained entry does: the
/// part a launcher would prepare has no shape of its own. Guard's own sink
/// prepares without contained entry, so it refuses such a call.
///
/// It follows what that sink does first: a projected call and a core peeled
/// at the workspace or a sibling root are asked about again, a call with Git
/// steps after it is split, and any other wrapper is prepared whole. A folder
/// change the box's plan cannot follow leaves no sink that launches it.
pub fn runs_only_with_contained_entry(text: &str, workspace: &Path, home: &str) -> bool {
    // A home tool script has a shape only under the session's home.
    super::workspace_session_home(Some(Path::new(home)), || {
        entry_is_the_only_launcher(text, workspace, home)
    })
}

/// Whether the sink's plan can place every folder change in `text`: the box's
/// own walk follows each one, or the launcher shapes the text as written. A
/// call it cannot place is refused there however its first `cd` reads.
pub fn sink_follows_folder_changes(text: &str, workspace: &Path, home: &str) -> bool {
    let home = Path::new(home);
    super::workspace_contained::scratch::followable(text, workspace, home)
        || super::workspace_session_home(Some(home), || exact_shape(text, workspace).is_some())
}

fn entry_is_the_only_launcher(text: &str, workspace: &Path, home: &str) -> bool {
    let Some(root) = workspace.to_str() else {
        return false;
    };
    // Only the runtime's sink writes a script and then judges its run.
    if super::generic::contained_publish::written::split(text).is_some() {
        return true;
    }
    let context = super::PathContext {
        home_dir: Some(home),
        cwd: Some(root),
        ..Default::default()
    };
    if let Some(projected) = super::generic::contained_target(text, context) {
        return projected != text && entry_is_the_only_launcher(&projected, workspace, home);
    }
    let plan = super::contained_wrapper_plan(text, root, None, Some(home), None);
    // Guard's own sink runs text whose `cd` it cannot take off from the
    // session's workspace, whatever folder the `cd` enters. The runtime's sink
    // starts it in that folder, where it was judged.
    if plan.refusal.is_some() && plan.anchored_sibling_root.is_some() {
        return super::generic::contained_publish::split(text).is_none()
            && exact_shape(text, workspace).is_none();
    }
    if !super::workspace_contained::scratch::followable(text, workspace, Path::new(home)) {
        return false;
    }
    if super::generic::contained_publish::split(text).is_some()
        || exact_shape(text, workspace).is_some()
    {
        return false;
    }
    if plan.worktree_add.is_some() {
        return false;
    }
    let peeled = match plan.plan {
        Some(peeled) if plan.refusal.is_none() => peeled,
        _ => return true,
    };
    let Ok(directory) = std::fs::canonicalize(&peeled.directory) else {
        return true;
    };
    let at_root = std::fs::canonicalize(workspace).is_ok_and(|workspace| workspace == directory)
        || directory.to_str().is_some_and(|query| {
            super::contained_wrapper_plan("", root, None, Some(home), Some(query))
                .project_root
                .and_then(|sibling| std::fs::canonicalize(sibling).ok())
                .is_some_and(|sibling| sibling == directory)
        });
    !at_root || (peeled.core != text && entry_is_the_only_launcher(&peeled.core, &directory, home))
}

fn reading_shape(text: &str, workspace: &Path, round: usize) -> Option<Shape> {
    // `python3 - <<PY` with a body the shell cannot expand runs the bytes
    // `python3 - <<'PY'` runs, and the decision judged it quoted.
    if let Some(shape) = super::generic::inert_unquoted_heredocs::quoted(text)
        .and_then(|projected| reading_shape(&projected, workspace, round))
        .filter(runs_whole)
    {
        return Some(shape);
    }
    // `pytest -q <&-` reads nothing, and the decision judged it reading the
    // null device.
    if let Some(shape) = super::generic::closed_input::as_null_device(text)
        .and_then(|projected| reading_shape(&projected, workspace, round))
        .filter(runs_whole)
    {
        return Some(shape);
    }
    // A command that is nothing but a list of groups models no command of its
    // own. It is read as the list it runs below, not here.
    if !crate::parser_segments::command_has_top_level_group_list(text) {
        // A trailing subshell group runs exactly the command list inside it, so
        // the list's shape is the group's. The group text itself models no
        // command, so without this the sandbox could not plan a group the
        // decision already routed to it.
        if let Some(ungrouped) = super::ungrouped_command_list(text) {
            return reading_shape(&ungrouped, workspace, round).filter(runs_whole);
        }
        if let Some(projected) = temp_cd::project(text) {
            return reading_shape(&projected, workspace, round).filter(runs_whole);
        }
        // `cd /srv/app; T=make; $T check` in a run that starts in `/srv/app`:
        // the step moves nothing, so the text runs what the rest of it runs.
        // The box has a private `HOME`, where `cd ~/app` names another folder,
        // so no home is given and that spelling matches nothing.
        #[cfg(unix)]
        if let Some(shape) = super::workspace_contained::entry::launch_folder::without_entering(
            text,
            workspace,
            Some(Path::new("")),
        )
        .and_then(|rest| reading_shape(rest, workspace, round))
        .filter(runs_whole)
        {
            return Some(shape);
        }
        // `git commit -m "$(cat <<'EOF' ... EOF)"` and
        // `git commit -m "$(printf '...')"` hand the program a literal message.
        // The sandbox runs the raw text, where the real `cat` or `printf`
        // prints exactly the text the projection already wrote, so the words
        // the projection names are the words that run. Only those forms are
        // read here, so any other substitution leaves the text without a shape.
        // `git commit -m "$(git log -1 --format=%B)..."` is the third form:
        // the real `git log` prints the last message into the same slot, a
        // value Git only ever reads as message text, and the read itself runs
        // inside the same sandbox.
        if let Some(shape) = chain_literals::inert::project(text, |body| {
            body == "cat" || body == "printf" || chain_literals::inert::logged_message(body)
        })
        .and_then(|projected| reading_shape(&projected, workspace, round))
        .filter(runs_whole)
        {
            return Some(shape);
        }
        // `TZ=UTC python3 - <<'PY'`: the decision drops an inert setting
        // from the first line of a heredoc script and contains what is left.
        // The setting changes nothing the sandbox bounds, and the raw text
        // still runs whole, so the shape is the projected script's.
        let context = super::PathContext {
            cwd: workspace.to_str(),
            ..super::PathContext::default()
        };
        if let Some(shape) = super::generic::project_heredoc_script(text, context)
            .and_then(|projected| literal_shape(&projected, workspace))
            .filter(runs_whole)
        {
            return Some(shape);
        }
        // `PYTHONPATH=src:$PYTHONPATH pytest`: the parser models only a
        // literal setting, so the shape is read with the inherited value
        // written as the working directory, and the raw text runs whole.
        if let Some(shape) = crate::native_command_controls::literal_inherited_pythonpath(text)
            .and_then(|literal| reading_shape(&literal, workspace, round))
            .filter(runs_whole)
        {
            return Some(shape);
        }
        // The parser reads `$HOME/x` but not the braced spelling of it.
        if let Some(shape) = text
            .contains("${HOME}/")
            .then(|| text.replace("${HOME}/", "$HOME/"))
            .and_then(|plain| reading_shape(&plain, workspace, round))
            .filter(runs_whole)
        {
            return Some(shape);
        }
        // `V=$HOME/app/.venv/bin/python; $V -m pytest` has no shape: the box
        // runs the text as sent under a private `HOME`, where that path is
        // another one.
        let direct = match chain_literals::substitute(text) {
            Some(substituted) => literal_shape(&substituted, workspace).filter(runs_whole),
            None => literal_shape(text, workspace),
        };
        if direct.is_some() {
            return direct;
        }
    }
    list_reading_shape(text, workspace, round)
}

/// The shape of the command list a grouped or control-flow command runs.
///
/// A list of top-level groups is that list with the brackets blanked; a `for`
/// loop over literal words, a conditional, a `while` body and a wrapped list
/// are the list the pre-tool pass rewrites them to. Both are the readings the
/// decision that sent this text to the sandbox was itself made on, and each
/// names every command the construct can run, so `command_shape` screens the
/// contents on their own merits instead of the wrapper being waved through. A
/// construct neither reading represents still has no shape.
///
/// Neither reading tracks where a group leaves the shell standing, so a plan
/// built from one may name a directory the submitted bytes never reach. The
/// sandbox runs those bytes, so such a plan is taken only where it grants
/// nothing outside the workspace at all: it must run the text whole and name
/// no outside file to read. Everything else the sandbox already bounds.
fn list_reading_shape(text: &str, workspace: &Path, round: usize) -> Option<Shape> {
    if round >= MAX_READING_ROUNDS {
        return None;
    }
    let list = crate::parser_segments::blanked_top_level_group_list(text)
        .or_else(|| super::rewritten_command_list(text))?;
    let shape = reading_shape(&list, workspace, round + 1)?;
    (runs_whole(&shape) && shape.read_files.is_empty()).then_some(shape)
}

pub(crate) fn runs_whole(shape: &Shape) -> bool {
    shape.bootstrap.is_none() && shape.prefix.is_none() && shape.remainder.is_none()
}

fn literal_shape(text: &str, workspace: &Path) -> Option<Shape> {
    match workspace_redirects::project_for_workspace(text, workspace) {
        Some(projected) => workspace_redirects::contained_shape(text, &projected, workspace),
        None => {
            let model = parse_command(&CommandModelRequestV1 {
                command: text.to_owned(),
                dialect: "posix".into(),
                transport: "shell_string".into(),
                extraction_provenance: "pre-tool-generic".into(),
            })
            .ok()?;
            command_shape(&model, workspace, Some(text))
        }
    }
}

#[cfg(test)]
#[path = "contained_exact_shape_tests.rs"]
mod tests;
