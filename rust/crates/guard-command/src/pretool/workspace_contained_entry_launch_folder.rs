//! The folder an admitted command is judged from.
//!
//! A command that enters a repository beside the session's own is launched with
//! the box rooted in that repository. The hook judges it from the same folder,
//! so what the hook reads and what the box protects cannot differ.

#[cfg(unix)]
use super::workspace_admissible;
use super::{parse, Call, PathContext};
use crate::CanonicalCommandV1;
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

/// Whether the command being judged also writes a file its text no longer shows.
pub(in crate::pretool) fn judged_beside_a_write() -> bool {
    written().is_some()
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

/// Starts early the search a launch from this call's folder will run.
#[cfg(unix)]
pub(super) fn prime_session(call: &Call<'_>) {
    if !crate::contained_entry::enabled(call.context.guard_home.map(Path::new), call.harness) {
        return;
    }
    let (home, cwd) = (call.context.home_dir.map(Path::new), call.context.cwd);
    if let Some(workspace) = cwd.and_then(|cwd| workspace_admissible(Path::new(cwd), home)) {
        let guard_home = call.context.guard_home.map(Path::new);
        crate::contained_box_fit::prime_session(guard_home, &workspace, home);
    }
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

/// `text` after a first `cd` that enters `folder`, the folder the box starts
/// it in. That step moves nothing, so what follows does what it would do
/// alone. `None` when the folder is spelled another way, and when the rest
/// could tell that a step came before it: `cd -`, `~-`, `$OLDPWD` and `$_`.
pub(in crate::pretool) fn without_entering<'a>(
    text: &'a str,
    folder: &Path,
    home: Option<&Path>,
) -> Option<&'a str> {
    let (target, next) =
        super::super::super::contained_wrapper_plan::leading_cd(text, home?.to_str()?)?;
    // After a link, `..` is not the folder above the one that was reached. The
    // links macOS keeps for `/tmp` and `/var` lead to folders of that name.
    let direct = super::super::scratch::behind_root_alias(&target);
    if direct != folder || std::fs::canonicalize(&target).ok()? != folder {
        return None;
    }
    let rest = ["&&", ";", "\n"]
        .iter()
        .find_map(|operator| next.strip_prefix(operator))?
        .trim_start();
    let bare = rest.replace(['"', '\'', '\\', '{'], "");
    let words: Vec<&str> = bare.split_whitespace().collect();
    let looks_back = ["OLDPWD", "~-", "$_"]
        .iter()
        .any(|word| bare.contains(word))
        || words
            .windows(2)
            .any(|pair| pair[0].ends_with("cd") && pair[1].starts_with('-'));
    (!rest.is_empty() && !looks_back).then_some(rest)
}

/// Whether a command that starts in another folder than the session's keeps
/// its review there: the folder is another agent session's scratch folder,
/// which is never this session's box, or [`changes_another_project`].
pub(super) fn keeps_review(
    issued: &Call<'_>,
    call: &Call<'_>,
    model: &CanonicalCommandV1,
    folder: &Path,
) -> bool {
    let session = issued.context.cwd;
    session != call.context.cwd
        && (crate::contained_box_view::another_sessions(folder)
            || changes_another_project(session, folder, model, call.command_text, call.context))
}

/// Whether `folder` is another project than the session's, and the command's
/// Python code may change files there under a name the harm screen does not
/// read. Every way into a box rooted in another project asks this.
pub(in crate::pretool) fn changes_another_project(
    session: Option<&str>,
    folder: &Path,
    model: &CanonicalCommandV1,
    command_text: Option<&str>,
    context: PathContext<'_>,
) -> bool {
    !own_project(session, folder)
        && crate::pretool::script_content::changes_by_another_name(model, command_text, context)
}

/// Whether `folder` is the project the session already sits in, at or above
/// its directory, with no other repository between the two.
fn own_project(session: Option<&str>, folder: &Path) -> bool {
    let Some(session) = session.and_then(|cwd| std::fs::canonicalize(cwd).ok()) else {
        return false;
    };
    session.starts_with(folder)
        && session
            .ancestors()
            .take_while(|directory| *directory != folder)
            .all(|directory| std::fs::symlink_metadata(directory.join(".git")).is_err())
}

/// The call without a first `cd` into the folder its box starts in.
pub(super) struct Entered {
    model: CanonicalCommandV1,
    text: String,
    _written: WrittenView,
}

impl Entered {
    pub(super) fn call<'a>(&'a self, call: &Call<'a>) -> Call<'a> {
        Call {
            model: Some(&self.model),
            command_text: call.command_text.and(Some(&self.text)),
            ..*call
        }
    }
}

pub(super) fn entered(call: &Call<'_>, folder: &Path) -> Option<Entered> {
    let home = call.context.home_dir.map(Path::new);
    let peel = |text: &str| without_entering(text, folder, home).map(str::to_owned);
    let text = match call.command_text {
        Some(text) => peel(text)?,
        None => peel(&issued_text(call)?)?,
    };
    Some(Entered {
        model: parse(&text)?,
        text,
        _written: judge_written_as(peel)?,
    })
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::without_entering;

    #[test]
    fn only_a_plain_step_into_the_folder_the_box_starts_in_is_left_out() {
        let made = tempfile::tempdir().expect("folder");
        let home = std::fs::canonicalize(made.path()).expect("home");
        let project = home.join("project");
        std::fs::create_dir_all(project.join("src")).expect("project");
        std::os::unix::fs::symlink(&project, home.join("linked")).expect("link");
        let at = project.display();
        let rest = |text: &str| without_entering(text, &project, Some(&home)).map(str::to_owned);

        for text in [
            format!("cd {at} && make"),
            format!("cd {at}; make"),
            format!("cd {at}\nmake"),
            format!("cd \"{at}\" && make"),
            "cd ~/project && make".to_owned(),
        ] {
            assert_eq!(rest(&text).as_deref(), Some("make"), "{text}");
        }
        // The same folder through the link macOS keeps for its temporary ones.
        if let Ok(short) = project.strip_prefix("/private") {
            let text = format!("cd /{} && make", short.display());
            assert_eq!(rest(&text).as_deref(), Some("make"), "{text}");
        }
        for text in [
            format!("cd {at}"),
            format!("cd {at} || make"),
            format!("cd {at} | make"),
            format!("cd {at} & make"),
            format!("cd {at}/src && make"),
            format!("cd {at}/src/.. && make"),
            format!("cd {}/linked && make", home.display()),
            format!("cd {}/missing\nmake", home.display()),
            "cd project && make".to_owned(),
            format!("cd {at} > made.txt && make"),
            format!("cd {at} && cd - && make"),
            format!("cd {at} && \\cd '-' && make"),
            format!("cd {at} && ls \"$OLDPWD\""),
            format!("cd {at} && ls ~-"),
            format!("cd {at} && ls ${{_}}"),
            format!("X=1 cd {at} && make"),
        ] {
            assert_eq!(rest(&text), None, "{text}");
        }
    }
}
