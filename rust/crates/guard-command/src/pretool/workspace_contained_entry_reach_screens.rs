//! The entry screens, run again for each folder a command reaches and each
//! command it launches.

use super::harm::quotes::{another_reading, respelled};
use super::{brace_edit, made_links, protected, Call};
use crate::pretool::PathContext;
use crate::CanonicalCommandV1;
use guard_contracts::PreToolResultV1;
use std::cell::Cell;
use std::path::Path;

#[path = "workspace_contained_entry_reach.rs"]
pub(super) mod reach;
#[cfg(test)]
#[path = "workspace_contained_entry_reach_tests.rs"]
mod tests;

thread_local! {
    static JUDGING_LAUNCHED: Cell<bool> = const { Cell::new(false) };
}

/// Marks this thread as judging a launched command until dropped, also when
/// the screens panic.
struct Judging(bool);

impl Judging {
    fn enter() -> Self {
        Self(JUDGING_LAUNCHED.replace(true))
    }
}

impl Drop for Judging {
    fn drop(&mut self) {
        JUDGING_LAUNCHED.set(self.0);
    }
}

/// The screens that read only the text and the workspace.
pub(super) fn text_keeps_review(
    model: &CanonicalCommandV1,
    text: &str,
    workspace: &Path,
    home: Option<&Path>,
) -> bool {
    // A launched command goes through the screens again. Its own folders and
    // launches were already followed from the folder it starts in.
    if JUDGING_LAUNCHED.get() {
        return false;
    }
    let as_written = |model: &CanonicalCommandV1, text: &str| {
        written_text_keeps_review(model, text, workspace, home)
    };
    as_written(model, text)
        || another_reading(text, |model, text| {
            as_written(model, text) || super::unread_text_keeps_review(model, text, workspace, home)
        })
}

fn written_text_keeps_review(
    model: &CanonicalCommandV1,
    text: &str,
    workspace: &Path,
    home: Option<&Path>,
) -> bool {
    let reach = match reach::follow(model, workspace, home) {
        Some(reach) => reach,
        None if !judged_by_its_parts(model, text) => return true,
        None => match reach::listed(model, workspace, home) {
            Some(reach) => reach,
            None => return true,
        },
    };
    reach_keeps_review(&reach, model, text, workspace, home)
}

/// Whether `xargs` is handed names that keep the review by a command that also
/// redirects its input. `zsh` reads the pipe as well as the file, so names the
/// redirection seems to replace are read all the same. Every route into the
/// box asks, since the redirection alone can lead there.
pub(in crate::pretool) fn piped_and_redirected_names_keep_review(
    text: &str,
    workspace: &Path,
    home: Option<&Path>,
) -> bool {
    if !["xargs", "|", "<"].iter().all(|sign| text.contains(sign)) {
        return false;
    }
    let Some(model) = parsed(text) else {
        return true;
    };
    let reach =
        reach::follow(&model, workspace, home).or_else(|| reach::listed(&model, workspace, home));
    let Some(reach) = reach else {
        // A script another shell runs is not split here.
        return reach::fed_twice(&model) || text.contains(" -c") && !text.contains("<<");
    };
    let handed = reach::Reach {
        handed: reach.handed,
        unlisted: reach.unlisted,
        ..reach::Reach::default()
    };
    reach.twice && reach_keeps_review(&handed, &model, text, workspace, home)
}

fn reach_keeps_review(
    reach: &reach::Reach,
    model: &CanonicalCommandV1,
    text: &str,
    workspace: &Path,
    home: Option<&Path>,
) -> bool {
    if reach.unlisted {
        return true;
    }
    let home_text = home.and_then(Path::to_str);
    let judged = |model: &CanonicalCommandV1, text: &str, folder: &Path| {
        super::super::credential_names::names_credential_path(model, folder)
            || protected::names_protected_object(model, Some(text), folder, workspace, home_text)
            || made_links::keeps_review(model, Some(text), folder)
            || brace_edit::expands_braces_into_an_edit(model, Some(text))
            || super::super::find_delete::leaves_workspace(model, folder, workspace)
    };
    reach
        .folders
        .iter()
        .any(|folder| judged(model, text, folder))
        || reach.launched.iter().chain(&reach.handed).any(|launched| {
            // Its folders were followed by the quoting it does not have.
            if respelled(&launched.text).is_some() {
                return true;
            }
            parsed(&launched.text).is_none_or(|inner| {
                let judging = Judging::enter();
                let keeps = super::text_keeps_review(&inner, Some(&launched.text), workspace, home);
                drop(judging);
                keeps || judged(&inner, &launched.text, &launched.folder)
            })
        })
}

/// The screens that also read the decision and the session's facts.
pub(super) fn keeps_review(
    result: &PreToolResultV1,
    call: &Call<'_>,
    model: &CanonicalCommandV1,
    workspace: &Path,
) -> bool {
    let text = call.command_text.unwrap_or(&model.normalized_text);
    written_keeps_review(result, call, model, workspace)
        || another_reading(text, |model, text| {
            let call = Call {
                command_text: Some(text),
                ..*call
            };
            written_keeps_review(result, &call, model, workspace)
        })
}

fn written_keeps_review(
    result: &PreToolResultV1,
    call: &Call<'_>,
    model: &CanonicalCommandV1,
    workspace: &Path,
) -> bool {
    let home = call.context.home_dir.map(Path::new);
    let text = call.command_text.unwrap_or(&model.normalized_text);
    let Some(reach) = reach::follow(model, workspace, home) else {
        return !judged_by_its_parts(model, text);
    };
    let judged = |model: &CanonicalCommandV1, text: &str, folder: &Path| {
        let Some(folder) = folder.to_str() else {
            return true;
        };
        let context = PathContext {
            cwd: Some(folder),
            ..call.context
        };
        let mut scratch = result.clone();
        super::super::super::script_content::keeps_network_review(
            &mut scratch,
            model,
            Some(text),
            context,
        ) || super::super::super::script_content::keeps_system_file_review(
            &mut scratch,
            model,
            Some(text),
            context,
        ) || super::super::super::script_content::keeps_destructive_git_review(
            &mut scratch,
            model,
            Some(text),
            context,
        ) || super::super::removal::rsync_replaces_work(
            model,
            Some(text),
            context,
            call.execution_environment,
        ) || super::super::super::git_local_writes::forms::commit_needs_keyring(
            model,
            context,
            call.execution_environment,
        )
    };
    reach
        .folders
        .iter()
        .any(|folder| judged(model, text, folder))
        || reach.launched.iter().any(|launched| {
            parsed(&launched.text).is_none_or(|inner| {
                super::super::lookups::looks_up_session_definitions(
                    &inner,
                    call.execution_environment
                        .map(|environment| environment.path.as_str()),
                ) || judged(&inner, &launched.text, &launched.folder)
            })
        })
}

/// Whether a command that could not be split is followed all the same: the
/// unread screens send its parts, written out as a command the parser reads in
/// full, back through these screens.
fn judged_by_its_parts(model: &CanonicalCommandV1, text: &str) -> bool {
    !super::unread::read_in_full(model)
        && super::unread::read(text)
            .parts
            .as_deref()
            .and_then(parts_in_full)
            .is_some()
}

/// The parts of an unread command as the parser reads them in full. An
/// `xargs` that starts a program which only reads is read as that program.
pub(super) fn parts_in_full(parts: &str) -> Option<(String, CanonicalCommandV1)> {
    let full = |text: String| {
        let model = parsed(&text).filter(super::unread::read_in_full)?;
        Some((text, model))
    };
    full(parts.to_owned()).or_else(|| full(reach::without_xargs(parts)?))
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
