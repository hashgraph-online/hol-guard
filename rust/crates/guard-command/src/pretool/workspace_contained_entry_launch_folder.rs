//! The folder an admitted command is judged from.
//!
//! A command that enters a repository beside the session's own is launched with
//! the box rooted in that repository. The hook judges it from the same folder,
//! so what the hook reads and what the box protects cannot differ.

#[cfg(unix)]
use super::workspace_admissible;
use super::Call;
use serde_json::Value;
use std::borrow::Cow;
use std::cell::RefCell;
use std::path::{Path, PathBuf};

/// A command judged without its output redirections, and the files those
/// write. The model and the call's text name neither.
#[derive(Clone)]
pub(super) struct Written {
    text: String,
    pub(super) targets: Vec<String>,
}

thread_local! {
    static WRITTEN: RefCell<Option<Written>> = const { RefCell::new(None) };
}

/// Keeps the text as written in view of the checks here until dropped.
pub(in crate::pretool) struct WrittenView(Option<Written>);

impl Drop for WrittenView {
    fn drop(&mut self) {
        let before = self.0.take();
        WRITTEN.with(|written| *written.borrow_mut() = before);
    }
}

/// Judge what follows as `text`, which also writes `targets`. A projection of
/// a projection still writes what the first one named.
pub(in crate::pretool) fn judge_as_written(text: &str, targets: &[String]) -> WrittenView {
    let before = written();
    let now = match before.clone() {
        Some(mut outer) => {
            outer.targets.extend_from_slice(targets);
            Some(outer)
        }
        None => (!targets.is_empty()).then(|| Written {
            text: text.to_owned(),
            targets: targets.to_vec(),
        }),
    };
    WRITTEN.with(|written| *written.borrow_mut() = now);
    WrittenView(before)
}

/// Judge what follows with the text as written spelled as `spell` spells it.
/// `None` when a written text is in view that has no such spelling.
pub(in crate::pretool) fn judge_written_as(
    spell: impl FnOnce(&str) -> Option<String>,
) -> Option<WrittenView> {
    let before = written();
    let now = match before.clone() {
        Some(issued) => Some(Written {
            text: spell(&issued.text)?,
            ..issued
        }),
        None => None,
    };
    WRITTEN.with(|written| *written.borrow_mut() = now);
    Some(WrittenView(before))
}

pub(super) fn written() -> Option<Written> {
    WRITTEN.with(|written| written.borrow().clone())
}

impl Written {
    /// The command as it was issued.
    pub(super) fn text(&self) -> &str {
        &self.text
    }

    /// The files replaced, and not only added to.
    pub(super) fn replaced(&self) -> Vec<String> {
        let bare = |text: &str| text.replace([' ', '\t', '"', '\'', '\\'], "");
        let text = bare(&self.text);
        let single = text.replace(">>", "");
        let added = |target: &str| {
            let word = bare(target);
            text.contains(&format!(">>{word}"))
                && !single.contains(&format!(">{word}"))
                && !text.contains(&format!(">|{word}"))
        };
        let targets = self.targets.iter();
        targets.filter(|target| !added(target)).cloned().collect()
    }
}

/// The command as it was issued. A heredoc body is only here, not in the
/// parsed model, and neither is a file it writes its output to.
pub(super) fn issued_text<'a>(call: &Call<'a>) -> Option<Cow<'a, str>> {
    if let Some(written) = written() {
        return Some(Cow::Owned(written.text));
    }
    let text = call.command_text.or_else(|| {
        call.payload
            .pointer("/tool_input/command")
            .and_then(Value::as_str)
    });
    text.map(Cow::Borrowed)
}

/// The folder the launch of this call roots its box in: `workspace`, or the
/// repository beside it that the command enters. `None` when that folder
/// cannot be told or may not hold a box, which keeps the review.
#[cfg(unix)]
pub(super) fn launch_folder(
    call: &Call<'_>,
    text: Option<&str>,
    workspace: PathBuf,
) -> Option<PathBuf> {
    // The launch reads the payload, so the folder is read from it too.
    let command = call
        .payload
        .pointer("/tool_input/command")
        .and_then(Value::as_str)
        .or(text);
    let (Some(command), Some(home)) = (command, call.context.home_dir.map(Path::new)) else {
        return Some(workspace);
    };
    let root = crate::contained_box_fit::launch_root(command, &workspace, home)?;
    if root == workspace {
        return Some(root);
    }
    let root = workspace_admissible(&root, Some(home))?;
    // A folder a launch refused is not searched for again: its review stands,
    // and an answer from now would be used after the folder has changed.
    if !crate::contained_box_refusal::refused(call.context.guard_home.map(Path::new), &root) {
        crate::contained_box_fit::prime(&root, Some(home));
    }
    Some(root)
}

/// The sink reads its steps from the payload, so the folder is read from it.
#[cfg(not(unix))]
pub(super) fn launch_folder(call: &Call<'_>, _: Option<&str>, _: PathBuf) -> Option<PathBuf> {
    let command = call.payload.pointer("/tool_input/command")?.as_str()?;
    super::windows::launch_root(call.context, command)
}

/// The directory the command starts in: the call's own when the box is
/// rooted there, else the box's root.
pub(super) fn launch_cwd<'a>(root: &'a Path, cwd: &'a str) -> Option<&'a str> {
    if std::fs::canonicalize(cwd).ok()? == std::fs::canonicalize(root).ok()? {
        Some(cwd)
    } else {
        root.to_str()
    }
}
