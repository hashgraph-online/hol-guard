//! A read saved to a file after one `cd`, on Windows:
//! `cd docs && grep -n TODO plan.md > todo.txt`.
//!
//! The same save typed at the project root is already taken. After a `cd` the
//! target check looked in the wrong folder, so the save was reviewed. macOS
//! and Linux run such a list in the workspace sandbox; on Windows that sandbox
//! takes no list that only reads, so the save is proven here instead.
//!
//! The list is taken only when each of these holds:
//!
//! * it starts with one plain `cd` into a folder of the project, joined with
//!   `&&`, and every later step prints, filters or copies, so none changes
//!   directory, renames a file or creates a link;
//! * the rest of the list is a save the root form would take in the folder the
//!   `cd` enters. When a later step could run although the `cd` failed, the
//!   rest is such a save in the folder it starts from as well;
//! * each target, spelled from the project root, passes the same checks, so a
//!   file that is held by its full name stays held.
//!
//! The projected text keeps its `cd`, so the reads are proven as they are
//! without the save.

use super::targets::{bounded_write, safe_output_target};
use super::{project_text, projected_model, RedirectProjection};
use crate::pretool::workspace_contained::host_triggers::is_host_trigger;
use crate::pretool::{chain_temporary, directory_targets, PathContext};
use std::path::{Component, Path};

pub(super) fn project(raw: &str, context: PathContext<'_>) -> Option<RedirectProjection> {
    if !raw.contains('>') {
        return None;
    }
    let (first, rest) = raw.split_once("&&")?;
    let folder = entered_folder(first)?;
    let entered = directory_targets::verified_cwd_target(&folder, context)?;
    let below = below_root(&entered, context.cwd?)?;

    let there = project_text(
        rest,
        PathContext {
            cwd: Some(&entered),
            ..context
        },
    )?;
    let plain = |projection: &RedirectProjection| {
        projection.writes_file
            && projection.bounded_writes
            && !projection.respelled_copy
            && projected_model(&projection.command)
                .is_some_and(|model| chain_temporary::peers_only(&model))
    };
    if !plain(&there) {
        return None;
    }
    if !needs_the_folder(rest) {
        let here = project_text(rest, context)?;
        if !plain(&here) || there.written != here.written {
            return None;
        }
    }
    let held = |target: &String| {
        let path = Path::new(target);
        let named = path
            .components()
            .all(|part| matches!(part, Component::Normal(_) | Component::CurDir));
        let full = format!("{below}{target}");
        !named
            || is_host_trigger(&full)
            || !safe_output_target(&full, context)
            || !bounded_write(&full, context)
    };
    if there.written.iter().any(held) {
        return None;
    }
    Some(RedirectProjection {
        command: format!("{}&& {}", first, there.command),
        // Only the plain write proven above is claimed for the whole list.
        git_chain: None,
        scratch_writes: false,
        init_chain: false,
        ..there
    })
}

/// Whether nothing of `rest` runs when the `cd` before it fails: `&&` and `|`
/// are its only joints. The `&` of `2>&1` is none. A joint inside quotes counts
/// as one, which only asks for the second proof.
fn needs_the_folder(rest: &str) -> bool {
    let joints = rest.replace("&&", " ").replace(">&", " ");
    !joints.contains([';', '&', '\n', '\r']) && !joints.contains("||")
}

/// The one folder a plain `cd` names. Its text holds only characters the shell
/// reads as they are written, or quotes around them, and a `~` only where no
/// quote could keep it from meaning the home folder.
fn entered_folder(step: &str) -> Option<String> {
    let quotes = ['\'', '"'];
    let plain = |value: char| value.is_alphanumeric() || " \t_./~@+-,:'\"".contains(value);
    if !step.chars().all(plain) || (step.contains('~') && step.contains(quotes)) {
        return None;
    }
    let model = projected_model(step)?;
    let [only] = model.segments.as_slice() else {
        return None;
    };
    let exact = model.confidence == "exact"
        && model.uncertainty_reason.is_none()
        && !model.path_overridden
        && model.wrapper_chain.is_empty()
        && only.wrapper_chain.is_empty()
        && only.environment_names.is_empty()
        && !only.path_overridden
        && only.executable.as_deref() == Some("cd");
    match only.arguments.as_slice() {
        [folder] if exact && !folder.starts_with('-') => Some(folder.clone()),
        _ => None,
    }
}

/// The part of `entered` below the project root, ending in a separator, or
/// nothing for the root itself. A folder elsewhere is not the project's.
fn below_root(entered: &str, root: &str) -> Option<String> {
    let entered = std::fs::canonicalize(entered).ok()?;
    let root = std::fs::canonicalize(root).ok()?;
    let mut below = String::new();
    for part in entered.strip_prefix(root).ok()?.components() {
        let Component::Normal(name) = part else {
            return None;
        };
        below.push_str(name.to_str()?);
        below.push('/');
    }
    Some(below)
}

#[cfg(test)]
#[path = "redirect_entered_folder_tests.rs"]
mod tests;
