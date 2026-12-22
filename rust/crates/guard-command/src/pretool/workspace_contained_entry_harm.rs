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
use std::path::{Path, PathBuf};

#[path = "workspace_contained_entry_harm_awk.rs"]
mod awk;
#[path = "workspace_contained_entry_harm_outputs.rs"]
mod outputs;
#[path = "workspace_contained_entry_harm_paths.rs"]
mod paths;
#[path = "workspace_contained_entry_harm_programs.rs"]
mod programs;
#[cfg(all(test, unix))]
#[path = "workspace_contained_entry_harm_tests.rs"]
mod tests;
#[path = "workspace_contained_entry_harm_variables.rs"]
mod variables;

/// Whether `model`, about to enter the sandbox, keeps its decision. Text and
/// segment checks come first; the one Git query is last.
pub(super) fn keeps_review(call: &Call<'_>, model: &CanonicalCommandV1, workspace: &Path) -> bool {
    // A heredoc leaves the command not read in full, so code is judged first.
    if runs_unsafe_code(model, call.command_text, call.context) {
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
        let Some(read) = parsed(&text).filter(read_in_full) else {
            return true;
        };
        if runs_unsafe_code(&read, Some(&read.normalized_text), call.context) {
            return true;
        }
        piped = read;
        &piped
    };
    // Judge the paths the variables hold, and keep any that stays unknown.
    let text = variables::expanded(&model.normalized_text, call.context.home_dir);
    if variables::left_unknown(&text) {
        return true;
    }
    let substituted;
    let model = if text == model.normalized_text {
        model
    } else {
        let Some(read) = parsed(&text).filter(read_in_full) else {
            return true;
        };
        substituted = read;
        &substituted
    };
    if detaches(&model.normalized_text) {
        return true;
    }
    let home = call.context.home_dir.map(Path::new);
    let Some(reach) = super::reach_screens::reach::follow(model, workspace, home) else {
        return true;
    };
    let cwd = call.context.cwd.map_or(workspace, Path::new);
    let mut folders = vec![cwd.to_path_buf()];
    folders.extend(reach.folders.iter().cloned());
    let mut at_risk = Vec::new();
    // The box is given the temporary folder the command moves into to read.
    let scratch = reach.scratch.as_deref();
    if paths::reaches_outside(model, workspace, &folders, 0, scratch)
        || holds(model, &folders, &mut at_risk)
    {
        return true;
    }
    for launched in &reach.launched {
        let Some(inner) = parsed(&launched.text) else {
            return true;
        };
        let context = PathContext {
            cwd: launched.folder.to_str(),
            ..call.context
        };
        let below = launched
            .folder
            .strip_prefix(workspace)
            .map_or(0, |folder| folder.components().count());
        let folder = std::slice::from_ref(&launched.folder);
        if runs_unsafe_code(&inner, Some(&launched.text), context)
            || !read_in_full(&inner)
            || detaches(&inner.normalized_text)
            || paths::reaches_outside(&inner, workspace, folder, below, scratch)
            || holds(&inner, folder, &mut at_risk)
        {
            return true;
        }
    }
    paths::loses_work(at_risk, call, workspace)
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
/// existing files it would delete or overwrite.
fn holds(
    model: &CanonicalCommandV1,
    folders: &[PathBuf],
    at_risk: &mut Vec<(PathBuf, String)>,
) -> bool {
    paths::collect_redirect_losses(&model.normalized_text, folders, at_risk)
        || model.segments.iter().any(|segment| {
            let name = program_name(segment);
            programs::held(&name, segment)
                || paths::collect_losses(&name, segment, folders, at_risk)
                || super::super::started::named(&name, segment).any(|(name, inner)| {
                    programs::held(name, &inner)
                        || paths::collect_losses(name, &inner, folders, at_risk)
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

/// Whether a lone `&` leaves a part of the command running after it.
fn detaches(text: &str) -> bool {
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
                    && !double
                    && !matches!(previous, '&' | '>' | '<' | '|')
                    && !matches!(characters.peek(), Some('&' | '>')) =>
                {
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
