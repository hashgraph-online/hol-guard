//! The shape the sink gives a command that entered the sandbox as issued.

use super::{issued_text_keeps_review, parse, text_keeps_review, unread};
use crate::CanonicalCommandV1;
use std::path::Path;

/// The shape the sink runs a command that entered as issued: the exact
/// bytes, whole, with no script read outside the workspace. `None` when the
/// text no longer parses or one of the text screens keeps its review, so a
/// command edited after its decision cannot reach the sandbox this way.
pub(crate) fn raw_shape(
    text: &str,
    workspace: &Path,
    home: Option<&Path>,
) -> Option<super::super::Shape> {
    let model = parse(text)?;
    let keeps = match without_its_outputs(&model, text, workspace) {
        Some((bare, read)) => {
            issued_text_keeps_review(&model, Some(text), workspace, home)
                || crate::pretool::screen_trace::step("wc_entry_raw_shape:20") || text_keeps_review(&read, Some(&bare), workspace, home)
        }
        None => text_keeps_review(&model, Some(text), workspace, home),
    };
    (!keeps).then(|| super::super::Shape {
        bootstrap: None,
        prefix: None,
        remainder: None,
        init_span: None,
        read_files: Vec::new(),
    })
}

/// `text` without the files it writes, as the hook read it. A redirection
/// leaves the command not split, and every screen over the text as issued
/// still sees it. `None` when a target is not a plain name in the workspace
/// or runs something itself, and when the rest is not read in full either.
fn without_its_outputs(
    model: &CanonicalCommandV1,
    text: &str,
    workspace: &Path,
) -> Option<(String, CanonicalCommandV1)> {
    if unread::read_in_full(model)
        || crate::pretool::screen_trace::step("wc_entry_raw_shape:43") || ["`", "$(", ">(", "<<"]
            .iter()
            .any(|form| text.contains(form))
    {
        crate::pretool::screen_trace::step("wc_entry_raw_shape:47");
        return None;
    }
    let plain = super::super::reach::redirect_targets(text)
        .all(|target| !target.contains(['$', '*', '?', '[', '{', '~', '\\']));
    if !plain || super::super::redirect_leaves(text, workspace, &[]) {
        crate::pretool::screen_trace::step("wc_entry_raw_shape:52");
        return None;
    }
    let bare = crate::native_command_controls::without_output_redirections(text);
    if bare == text {
        crate::pretool::screen_trace::step("wc_entry_raw_shape:56");
        return None;
    }
    if let Some(read) = parse(&bare).filter(unread::read_in_full) {
        return Some((bare, read));
    }
    // A file it reads, or `xargs` before a program that only reads, is read as
    // the hook does. Anything else hides something: judged as issued.
    let fed = super::harm::piped_inputs(&bare)?;
    let fed = super::reach_screens::reach::without_xargs(&fed).unwrap_or(fed);
    let read = parse(&fed).filter(unread::read_in_full)?;
    Some((fed, read))
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
#[path = "workspace_contained_entry_raw_shape_tests.rs"]
mod tests;
