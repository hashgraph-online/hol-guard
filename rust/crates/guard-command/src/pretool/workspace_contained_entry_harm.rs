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

use super::super::super::script_content;
use super::super::started;
use super::Call;
use crate::pretool::PathContext;
use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::path::Path;

#[path = "workspace_contained_entry_harm_archives.rs"]
pub(in crate::pretool) mod archives;
#[path = "workspace_contained_entry_harm_awk.rs"]
mod awk;
#[path = "workspace_contained_entry_harm_databases.rs"]
mod databases;
#[path = "workspace_contained_entry_harm_joined.rs"]
mod joined;
#[path = "workspace_contained_entry_harm_lent_operands.rs"]
mod lent_operands;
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
#[path = "workspace_contained_entry_harm_saves.rs"]
pub(super) mod saves;
#[cfg(all(test, unix))]
#[path = "workspace_contained_entry_harm_tests.rs"]
mod tests;
#[path = "workspace_contained_entry_harm_variables.rs"]
mod variables;
#[path = "workspace_contained_entry_harm_written_over.rs"]
pub(in crate::pretool) mod written_over;

/// Programs judged when one Guard does not know is handed them by name,
/// beside the destructive ones.
const HANDED: &[&str] = &["cp", "gzip", "ln", "mv", "sed", "tar", "tee"];

pub(super) use variables::piped_inputs;

/// Whether `model`, about to enter the sandbox, keeps its decision, as it is
/// written or as its quoting reads once it is spelled plainly.
pub(super) fn keeps_review(call: &Call<'_>, model: &CanonicalCommandV1, workspace: &Path) -> bool {
    let Some(readings) = quotes::readings(&model.normalized_text) else {
        return true;
    };
    does_harm(call, model, workspace)
        || readings[1..]
            .iter()
            .any(|text| parsed(text).is_none_or(|model| does_harm(call, &model, workspace)))
}

/// Text and segment checks come first; the one Git query is last.
fn does_harm(call: &Call<'_>, model: &CanonicalCommandV1, workspace: &Path) -> bool {
    // A value in printf's format position can supply options or conversions.
    // Confining paths does not prove it only displays that value.
    if substituted_printf_format(&model.normalized_text) {
        return true;
    }
    // The value a lookup hands a program is only known once it runs, so the
    // person who reads the command decides, in the sandbox too.
    if crate::native_command_controls::hands_over_a_looked_up_setting(&model.normalized_text) {
        return true;
    }
    // A heredoc leaves the command not read in full, so code is judged first.
    if runs_unsafe_code(model, call.command_text, call.context) {
        return true;
    }
    // A loop that never pauses only burns the machine, in the sandbox too.
    if super::unread::spins(&model.normalized_text) {
        return true;
    }
    // Keep the review for a command the parser did not split.
    let piped;
    let model = if read_in_full(model) {
        model
    } else {
        // Three unsplit forms are read here: an input redirect, as a pipe,
        // code in a heredoc, as the interpreter alone, and
        // an `xargs` that starts a program which only reads, as that program.
        let text = variables::piped_inputs(&model.normalized_text)
            .unwrap_or_else(|| model.normalized_text.clone());
        let text = super::reach_screens::reach::without_xargs(&text).unwrap_or(text);
        // Code in a heredoc that was read whole above is set aside, so the
        // rest is read alone. Any other keeps the command as it was written.
        let text = super::unread::without_read_code(&text)
            .filter(|_| script_content::reads_fed_code_in_full(model, call.context))
            .unwrap_or(text);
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
            return true;
        }
        piped = read;
        &piped
    };
    // Judge the paths the variables hold, and keep any that stays unknown.
    let text = variables::expanded(&model.normalized_text, call.context.home_dir);
    if variables::left_unknown(&text, false) {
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
    if detaches(&model.normalized_text, false) {
        return true;
    }
    let home = call.context.home_dir.map(Path::new);
    let Some(reach) = super::reach_screens::reach::follow(model, workspace, home) else {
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
            || paths::collect(written.replaced(), &folders, &mut losses)
        {
            return true;
        }
        losses.changes_more = true;
    }
    // What a substitution runs is a part of the command wherever it stands.
    if substitutes(&model.normalized_text) {
        let Some(nested) = parts_with_substitutions(&model.normalized_text) else {
            return true;
        };
        if let Some(nested) = nested {
            // It names every part again, so its losses are counted apart.
            let mut losses = losses::Losses::default();
            let every = vec![place.all_joined(); nested.segments.len()];
            let place = paths::Place {
                joined: &every,
                ..place
            };
            if runs_unsafe_code(&nested, Some(&nested.normalized_text), call.context)
                || runs_handed_code(&nested, call.context)
                || paths::reaches_outside(&nested, &place)
                || holds(&nested, &place, &mut losses)
                || paths::loses_work(losses, call, workspace)
            {
                return true;
            }
        }
    }
    if runs_handed_code(model, call.context)
        || paths::reaches_outside(model, &place)
        || holds(model, &place, &mut losses)
    {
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
            return true;
        };
        for text in &readings {
            let Some(inner) = parsed(text) else {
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
                || super::unread::spins(text)
                || !read_in_full(&inner)
                || runs_handed_code(&inner, context)
                || detaches(&inner.normalized_text, false)
                || paths::reaches_outside(&inner, &place)
                || holds(&inner, &place, &mut losses)
            {
                return true;
            }
        }
    }
    paths::loses_work(losses, call, workspace)
}

/// Where a printf's format is supplied by a command substitution. The
/// simple-command scan gives the actual word boundaries, including quotes,
/// so an ordinary literal format followed by a substituted value stays a print.
fn substituted_printf_format(text: &str) -> bool {
    use crate::pretool::simple_commands::simple_commands;

    simple_commands(text).is_some_and(|commands| {
        commands.iter().any(|command| {
            let Some((program, arguments)) = command.words.split_first() else {
                return false;
            };
            if !matches!(
                &text[program.start..program.end],
                "printf" | "'printf'" | r#""printf""#
            ) {
                return false;
            }
            let first = arguments.first();
            let format = if first.is_some_and(|word| &text[word.start..word.end] == "--") {
                arguments.get(1)
            } else {
                first
            };
            format.is_some_and(|word| !word.substitutions.is_empty())
        })
    })
}

fn runs_unsafe_code(
    model: &CanonicalCommandV1,
    command_text: Option<&str>,
    context: PathContext<'_>,
) -> bool {
    script_content::keeps_unsafe_inline_code(model, command_text, context)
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
        || model.segments.iter().enumerate().any(|(at, segment)| {
            let place = &paths::Place {
                depth: place.depth + below.get(at).copied().unwrap_or(0),
                ..*place
            };
            let name = program_name(segment);
            // `rg ?-pre x` may start a program once the shell has read it.
            super::super::super::option_patterns::may_become_an_option(&name, &model.normalized_text, segment)
                || programs::held(&name, segment)
                || paths::collect_losses(&name, segment, place, losses)
                // What a program on the list of wrappers starts is read apart.
                || !super::reach_screens::reach::launches(&name)
                    && started::named(&name, segment, HANDED).any(|(name, inner)| {
                        programs::held(&name, &inner)
                            || paths::collect_losses(&name, &inner, place, losses)
                    })
        })
}

/// Whether a program Guard does not know is handed an interpreter with code
/// on its command line that keeps its review when it is typed alone.
fn runs_handed_code(model: &CanonicalCommandV1, context: PathContext<'_>) -> bool {
    use super::super::super::script_content::is_interpreter;
    use super::reach_screens::reach::{launches, quoted};
    model.segments.iter().any(|segment| {
        let name = program_name(segment);
        let arguments = &segment.arguments;
        !launches(&name)
            && !is_interpreter(&name)
            && !started::TAKES_NO_COMMAND.contains(&name.as_str())
            && arguments.iter().enumerate().any(|(at, word)| {
                let inline = arguments
                    .get(at + 1)
                    .is_some_and(|next| next.starts_with('-'));
                if !inline || !is_interpreter(&started::names::plain_name(word)) {
                    return false;
                }
                let words: Vec<String> = arguments[at..].iter().map(|word| quoted(word)).collect();
                let text = words.join(" ");
                parsed(&text).is_none_or(|inner| runs_unsafe_code(&inner, Some(&text), context))
            })
    })
}

/// Whether `text` holds a substitution the shell would run.
fn substitutes(text: &str) -> bool {
    let (mut single, mut double) = (false, false);
    let mut characters = text.chars().peekable();
    while let Some(current) = characters.next() {
        match current {
            '\\' if !single => {
                characters.next();
            }
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '`' if !single => return true,
            '$' if !single && characters.peek() == Some(&'(') => return true,
            _ => {}
        }
    }
    false
}

/// Every part of `text`, those inside a substitution among them, as one
/// command. `Some(None)` when only heredocs are left, and `None` when the
/// parts cannot be read.
fn parts_with_substitutions(text: &str) -> Option<Option<CanonicalCommandV1>> {
    let Some(parts) = super::unread::read(text).parts else {
        return Some(None);
    };
    super::reach_screens::parts_in_full(&parts).map(|(_, read)| Some(read))
}

/// The segment's program, however it is spelled.
fn program_name(segment: &CommandSegmentV1) -> String {
    started::names::plain_name(segment.executable.as_deref().unwrap_or_default())
}

/// The parts of a command the parser did not split, as one command it does.
/// `None` when a part writes, takes a heredoc or cannot be told.
fn parts_of(text: &str) -> Option<CanonicalCommandV1> {
    let reading = super::unread::read(text);
    if reading.keeps.is_some() || !reading.fed.is_empty() {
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
