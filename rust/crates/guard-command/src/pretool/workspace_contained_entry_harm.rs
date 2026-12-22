//! Contained entry keeps the ordinary decision for a command that can do
//! harm the sandbox does not undo, or that Guard stops whether or not the
//! sandbox would also refuse it.
//!
//! The classes are: a write or delete outside the workspace (D1), code that
//! cannot be read (D2), a remote service or database (D3), process or
//! service control (D4), loss of existing work in the workspace (D5), Git
//! history, configuration, hooks or worktrees (D6), and a read outside the
//! workspace (D7).
//!
//! The program lists here are deny lists. A program on none of them runs in
//! the sandbox, with no network and no home directory.

use super::Call;
use crate::pretool::PathContext;
use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::path::Path;

#[path = "workspace_contained_entry_harm_awk.rs"]
mod awk;
#[path = "workspace_contained_entry_harm_joined.rs"]
mod joined;
#[path = "workspace_contained_entry_harm_losses.rs"]
mod losses;
#[path = "workspace_contained_entry_harm_outputs.rs"]
mod outputs;
#[path = "workspace_contained_entry_harm_paths.rs"]
mod paths;
#[path = "workspace_contained_entry_harm_programs.rs"]
mod programs;
#[path = "workspace_contained_entry_harm_quotes.rs"]
pub(super) mod quotes;
#[cfg(all(test, unix))]
#[path = "workspace_contained_entry_harm_tests.rs"]
mod tests;
#[path = "workspace_contained_entry_harm_variables.rs"]
mod variables;
#[path = "workspace_contained_entry_harm_written_over.rs"]
mod written_over;

pub(super) use variables::piped_inputs;
pub(in crate::pretool) use written_over::overwrites_what_it_moved;

/// Whether `model`, about to enter the sandbox, keeps its decision, as it is
/// written or as its quoting reads once it is spelled plainly.
pub(super) fn keeps_review(call: &Call<'_>, model: &CanonicalCommandV1, workspace: &Path) -> bool {
    let Some(readings) = quotes::readings(&model.normalized_text) else {
        crate::pretool::screen_trace::step("wc_entry_harm:48");
        return true;
    };
    does_harm(call, model, workspace)
        || crate::pretool::screen_trace::step("wc_entry_harm:51") || readings[1..]
            .iter()
            .any(|text| parsed(text).is_none_or(|model| does_harm(call, &model, workspace)))
}

/// Text and segment checks come first; the one Git query is last.
fn does_harm(call: &Call<'_>, model: &CanonicalCommandV1, workspace: &Path) -> bool {
    // A heredoc leaves the command not read in full, so code is judged first.
    if runs_unsafe_code(model, call.command_text, call.context) {
        crate::pretool::screen_trace::step("wc_entry_harm:60");
        return true;
    }
    // Keep the review for a command the parser did not split.
    let piped;
    let model = if read_in_full(model) {
        model
    } else {
        // Two unsplit forms are read here: an input redirect, as a pipe, and
        // an `xargs` that starts a program which only reads, as that program.
        let text = variables::piped_inputs(&model.normalized_text)
            .unwrap_or_else(|| model.normalized_text.clone());
        let text = super::reach_screens::reach::without_xargs(&text).unwrap_or(text);
        let read = match parsed(&text).filter(read_in_full) {
            Some(read) => read,
            // The rest is judged by its parts, once every name in it is known.
            None if detaches(&text, true) || variables::left_unknown(&text, true) => return true,
            None => match parts_of(&text) {
                Some(read) => read,
                None => return true,
            },
        };
        if runs_unsafe_code(&read, Some(&read.normalized_text), call.context) {
            crate::pretool::screen_trace::step("wc_entry_harm:82");
            return true;
        }
        piped = read;
        &piped
    };
    // Judge the paths the variables hold, and keep any that stays unknown.
    let text = variables::expanded(&model.normalized_text, call.context.home_dir);
    if variables::left_unknown(&text, false) {
        crate::pretool::screen_trace::step("wc_entry_harm:90");
        return true;
    }
    let substituted;
    let model = if text == model.normalized_text {
        model
    } else {
        let Some(read) = parsed(&text).filter(read_in_full) else {
            crate::pretool::screen_trace::step("wc_entry_harm:97");
            return true;
        };
        substituted = read;
        &substituted
    };
    if detaches(&model.normalized_text, false) {
        crate::pretool::screen_trace::step("wc_entry_harm:103");
        return true;
    }
    let home = call.context.home_dir.map(Path::new);
    let Some(reach) = super::reach_screens::reach::follow(model, workspace, home) else {
        crate::pretool::screen_trace::step("wc_entry_harm:107");
        return true;
    };
    let cwd = call.context.cwd.map_or(workspace, Path::new);
    let mut folders = vec![cwd.to_path_buf()];
    folders.extend(reach.folders.iter().cloned());
    let mut losses = losses::Losses::default();
    // The box is given the temporary folder the command moves into to read,
    // which counts for the parts that run only once it is there.
    let joined = joined::to_the_move(model, &folders, reach.scratch.as_deref());
    let place = paths::Place {
        workspace,
        folders: &folders,
        depth: 0,
        scratch: reach.scratch.as_deref(),
        joined: &joined,
    };
    // The model may have been read without the files the command writes.
    if let Some(written) = super::launch_folder::written() {
        if paths::written_outside(&written.targets, &place)
            || crate::pretool::screen_trace::step("wc_entry_harm:126") || paths::collect(written.replaced(), &folders, &mut losses)
        {
            crate::pretool::screen_trace::step("wc_entry_harm:128");
            return true;
        }
        losses.changes_more = true;
    }
    if paths::reaches_outside(model, &place) || holds(model, &place, &mut losses) {
        crate::pretool::screen_trace::step("wc_entry_harm:133");
        return true;
    }
    for launched in &reach.launched {
        let context = PathContext {
            cwd: launched.folder.to_str(),
            ..call.context
        };
        let below = launched
            .folder
            .strip_prefix(workspace)
            .map_or(0, |folder| folder.components().count());
        let Some(readings) = quotes::readings(&launched.text) else {
            crate::pretool::screen_trace::step("wc_entry_harm:145");
            return true;
        };
        for text in &readings {
            let Some(inner) = parsed(text) else {
                crate::pretool::screen_trace::step("wc_entry_harm:149");
                return true;
            };
            let every = vec![place.all_joined(); inner.segments.len()];
            let place = paths::Place {
                folders: std::slice::from_ref(&launched.folder),
                depth: below,
                joined: &every,
                ..place
            };
            if runs_unsafe_code(&inner, Some(text), context)
                || crate::pretool::screen_trace::step("wc_entry_harm:159") || !read_in_full(&inner)
                || crate::pretool::screen_trace::step("wc_entry_harm:160") || detaches(&inner.normalized_text, false)
                || crate::pretool::screen_trace::step("wc_entry_harm:161") || paths::reaches_outside(&inner, &place)
                || crate::pretool::screen_trace::step("wc_entry_harm:162") || holds(&inner, &place, &mut losses)
            {
                crate::pretool::screen_trace::step("wc_entry_harm:164");
                return true;
            }
        }
    }
    paths::loses_work(losses, call, workspace)
}

fn runs_unsafe_code(
    model: &CanonicalCommandV1,
    command_text: Option<&str>,
    context: PathContext<'_>,
) -> bool {
    super::super::super::script_content::keeps_unsafe_inline_code(model, command_text, context)
}

fn read_in_full(model: &CanonicalCommandV1) -> bool {
    model.confidence == "exact" && !model.segments.is_empty()
}

/// Whether a segment of `model` is held by its program, collecting the
/// existing files it would delete or overwrite. A file it would write outside
/// the workspace holds it too, there yet or not.
fn holds(
    model: &CanonicalCommandV1,
    place: &paths::Place<'_>,
    losses: &mut losses::Losses,
) -> bool {
    let below = super::super::cwd::depths(model, place.workspace);
    paths::collect_redirect_losses(&model.normalized_text, place.folders, losses)
        || crate::pretool::screen_trace::step("wc_entry_harm:193") || model.segments.iter().enumerate().any(|(at, segment)| {
            let place = &paths::Place {
                depth: place.depth + below.get(at).copied().unwrap_or(0),
                ..*place
            };
            let name = program_name(segment);
            programs::held(&name, segment)
                || crate::pretool::screen_trace::step("wc_entry_harm:200") || paths::collect_losses(&name, segment, place, losses)
                || crate::pretool::screen_trace::step("wc_entry_harm:201") || super::super::started::named(&name, segment).any(|(name, inner)| {
                    programs::held(name, &inner)
                        || crate::pretool::screen_trace::step("wc_entry_harm:203") || paths::collect_losses(name, &inner, place, losses)
                })
        })
}

/// The segment's program by base name, so a path spelling names it too. The
/// usual macOS filesystem ignores case, so the name does there as well.
fn program_name(segment: &CommandSegmentV1) -> String {
    let executable = segment.executable.as_deref().unwrap_or_default();
    let name = super::super::super::executable_basename(executable.trim_start_matches('('));
    if cfg!(target_os = "macos") {
        name.to_ascii_lowercase()
    } else {
        name.to_owned()
    }
}

/// The parts of a command the parser did not split, as one command it does.
/// `None` when a part writes, takes a heredoc or cannot be told.
fn parts_of(text: &str) -> Option<CanonicalCommandV1> {
    let reading = super::unread::read(text);
    if reading.keeps.is_some() || !reading.fed.is_empty() {
        crate::pretool::screen_trace::step("wc_entry_harm:225");
        return None;
    }
    super::reach_screens::parts_in_full(reading.parts.as_deref()?).map(|(_, read)| read)
}

/// Whether a lone `&` leaves a part of the command running after it. With
/// `quoted`, one in double quotes counts, since a substitution may hold it.
fn detaches(text: &str, quoted: bool) -> bool {
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut previous = ' ';
    let mut characters = text.chars().peekable();
    while let Some(current) = characters.next() {
        if escaped {
            escaped = false;
        } else {
            match current {
                '\\' if !single => escaped = true,
                '\'' if !double => single = !single,
                '"' if !single => double = !double,
                // `&&`, `>&`, `<&`, `|&` and `&>` are not background jobs.
                '&' if !single
                    && (quoted || !double)
                    && !matches!(previous, '&' | '>' | '<' | '|')
                    && !matches!(characters.peek(), Some('&' | '>')) =>
                {
                    crate::pretool::screen_trace::step("wc_entry_harm:250");
                    return true;
                }
                _ => {}
            }
        }
        previous = current;
    }
    false
}

fn parsed(text: &str) -> Option<CanonicalCommandV1> {
    crate::parse_command(&crate::CommandModelRequestV1 {
        command: text.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .ok()
}
