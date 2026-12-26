//! A trailing `> <scratch log> 2>&1` the sink writes itself.
//!
//! Agents save a long run's output to a scratch file and print only a short
//! report: `tsc --noEmit > /tmp/tsc.log 2>&1 && echo CLEAN || echo FAILED`.
//! The workspace sandbox cannot open a file outside the workspace, so this
//! write used to send the whole command to review. The sink instead peels
//! the redirect, runs the core contained with its output captured, and
//! writes the capture to the file itself. Only a plain file name directly in
//! the system temporary directory, or in the user's private macOS one, or in
//! a folder of the user's own below them that holds no project, is taken, and
//! only a regular file of the user's own with a single link is ever replaced,
//! so the write cannot reach a file the run could not have made.

use std::path::{Path, PathBuf};

/// The longest file name the sink writes.
const NAME_LIMIT: usize = 128;
/// The extensions a scratch log may carry.
const LOG_EXTENSIONS: &[&str] = &[".log", ".txt", ".out"];

/// The trailing `> FILE`, `> FILE 2>&1` or `&> FILE` of `characters`: where
/// the redirect starts, the file it names, and whether standard error joins
/// standard output. `None` unless the redirect is the whole of what follows
/// the command and names a [`log_target`].
///
/// The `>` must stand alone after a blank, so `1>`, `2>`, `>>` and `>|`
/// are never read as this redirect, and the file must be spelled in plain
/// characters, so no quote or expansion can make the shell open another.
#[cfg(test)]
pub(super) fn log_redirect(characters: &[char]) -> Option<(usize, PathBuf, bool)> {
    redirect_to(characters, log_target)
}

/// [`log_redirect`] for a command issued in `workspace`, which also takes a
/// log in a folder of the user's own below the temporary directory.
pub(super) fn log_redirect_from(
    characters: &[char],
    workspace: &Path,
    home: Option<&Path>,
) -> Option<(usize, PathBuf, bool)> {
    redirect_to(characters, |spelled| {
        log_target(spelled).or_else(|| nested_target(spelled, workspace, home?))
    })
}

fn redirect_to(
    characters: &[char],
    target: impl Fn(&str) -> Option<PathBuf>,
) -> Option<(usize, PathBuf, bool)> {
    let mut end = characters.len();
    while end > 0 && blank(characters[end - 1]) {
        end -= 1;
    }
    let mut merge = false;
    if end >= 5 && characters[end - 4..end] == ['2', '>', '&', '1'] && blank(characters[end - 5]) {
        merge = true;
        end -= 4;
        while end > 0 && blank(characters[end - 1]) {
            end -= 1;
        }
    }
    let mut word = end;
    while word > 0 && plain(characters[word - 1]) {
        word -= 1;
    }
    if word == end {
        return None;
    }
    let spelled: String = characters[word..end].iter().collect();
    let mut operator = word;
    while operator > 0 && blank(characters[operator - 1]) {
        operator -= 1;
    }
    if operator == 0 || characters[operator - 1] != '>' {
        return None;
    }
    let mut start = operator - 1;
    if start > 0 && characters[start - 1] == '&' && !merge {
        merge = true;
        start -= 1;
    }
    if start == 0 || !blank(characters[start - 1]) {
        return None;
    }
    let target = target(&spelled)?;
    while start > 0 && blank(characters[start - 1]) {
        start -= 1;
    }
    (start > 0).then_some((start, target, merge))
}

fn blank(character: char) -> bool {
    character == ' ' || character == '\t'
}

fn plain(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-' | '/')
}

/// `spelled` as the file the sink may write: an absolute path whose parent
/// resolves to the system temporary directory or the user's private macOS
/// one, named in plain characters with a log extension and no leading dot.
/// A file already there must be the user's own regular file with one link,
/// so neither a symlink nor a hard link planted in the shared directory can
/// carry the write elsewhere. `None` for anything else, which leaves the
/// redirect to the review it has always had.
#[cfg(unix)]
pub(in crate::pretool) fn log_target(spelled: &str) -> Option<PathBuf> {
    let (parent, name) = log_name(spelled)?;
    let uid = nix::unistd::geteuid().as_raw();
    let scratch = std::fs::canonicalize("/tmp").is_ok_and(|tmp| parent == tmp)
        || crate::pretool::git_routes::private_temporary_base(&parent, uid)
            .is_some_and(|base| parent == base);
    scratch.then(|| own_file(parent.join(name))).flatten()
}

/// The standing folder `spelled` names, resolved, and its plain log name.
#[cfg(unix)]
fn log_name(spelled: &str) -> Option<(PathBuf, &str)> {
    let path = Path::new(spelled);
    // `run.log/` names a folder, though its last part reads like the file.
    let name = spelled.rsplit('/').next()?;
    if !path.is_absolute()
        || path.file_name()?.to_str() != Some(name)
        || name.len() > NAME_LIMIT
        || name.starts_with('.')
        || !name
            .chars()
            .all(|character| plain(character) && character != '/')
        || !LOG_EXTENSIONS
            .iter()
            .any(|extension| name.len() > extension.len() && name.ends_with(extension))
    {
        return None;
    }
    Some((std::fs::canonicalize(path.parent()?).ok()?, name))
}

/// `target` when nothing is there, or a plain file of the user's own.
#[cfg(unix)]
fn own_file(target: PathBuf) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let uid = nix::unistd::geteuid().as_raw();
    match std::fs::symlink_metadata(&target) {
        Ok(metadata) => {
            (metadata.file_type().is_file() && metadata.uid() == uid && metadata.nlink() == 1)
                .then_some(target)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(target),
        Err(_) => None,
    }
}

/// `spelled` as a log in a folder below a temporary directory. Every folder on
/// the way is the user's own and closed to others, none is hidden or another
/// agent session's, and none is a project or lies in one, whose files other
/// commands read. The workspace and the home folder keep their own rules when they lie
/// there themselves.
#[cfg(unix)]
fn nested_target(spelled: &str, workspace: &Path, home: &Path) -> Option<PathBuf> {
    use crate::pretool::workspace_contained::scratch::{in_temporary, own_steps};
    let (parent, name) = log_name(spelled)?;
    let apart = [workspace, home].into_iter().all(|kept| {
        std::fs::canonicalize(kept)
            .is_ok_and(|kept| !parent.starts_with(&kept) && !kept.starts_with(&parent))
    });
    let hidden = Path::new(spelled)
        .components()
        .chain(parent.components())
        .any(|part| match part {
            std::path::Component::Normal(name) => name.as_encoded_bytes().starts_with(b"."),
            std::path::Component::RootDir => false,
            _ => true,
        });
    let project = !crate::pretool::nested_project::outside_projects(&parent);
    // The peel runs before a session's own scratch tree is known, so a log in
    // any session's tree keeps its review, this session's included.
    let another_sessions = crate::contained_box_view::another_sessions(&parent);
    (apart && !hidden && !project && !another_sessions)
        .then_some(())
        .filter(|()| in_temporary(&parent) && own_steps(&parent))
        .and_then(|()| own_file(parent.join(name)))
}

#[cfg(not(unix))]
fn nested_target(_spelled: &str, _workspace: &Path, _home: &Path) -> Option<PathBuf> {
    None
}

#[cfg(not(unix))]
pub(in crate::pretool) fn log_target(_spelled: &str) -> Option<PathBuf> {
    None
}

/// Whether the sink writes `command`'s trailing scratch log itself, issued
/// from `context.cwd`: the peel takes the redirect, and the core runs from
/// the root of the workspace or of the sibling repository it names, where
/// the sink asks about the core again on its own. A directory below a root
/// runs the text whole in the workspace sandbox, which cannot open the file.
/// The sink reads the command from the workspace with its links resolved, so
/// it is read from there here as well.
pub(in crate::pretool) fn sink_writes(
    command: &str,
    context: crate::pretool::PathContext<'_>,
) -> bool {
    let Some(workspace) = context.cwd else {
        return false;
    };
    let Ok(inside) = std::fs::canonicalize(workspace) else {
        return false;
    };
    let Some(resolved_workspace) = inside.to_str() else {
        return false;
    };
    let plan = crate::pretool::contained_wrapper_plan(
        command,
        resolved_workspace,
        None,
        context.home_dir,
        None,
    );
    if plan.refusal.is_some() || plan.worktree_add.is_some() {
        return false;
    }
    let Some(peeled) = plan.plan else {
        return false;
    };
    if peeled
        .output
        .as_ref()
        .is_none_or(|output| output.file.is_none())
    {
        return false;
    }
    let Ok(resolved) = std::fs::canonicalize(&peeled.directory) else {
        return false;
    };
    let root = if resolved.starts_with(&inside) && plan.nested_project.is_none() {
        Some(inside)
    } else {
        context
            .home_dir
            .and_then(|home| {
                super::contained_wrapper::project_root(
                    &peeled.directory,
                    home,
                    super::contained_wrapper::ProjectRoots::RepositoryOrPackage,
                )
            })
            .and_then(|root| std::fs::canonicalize(root).ok())
    };
    root.is_some_and(|root| peeled.directory == root)
}

#[cfg(test)]
#[path = "sink_peel_log_tests.rs"]
mod tests;
