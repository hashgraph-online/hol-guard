//! A script outside the workspace that the sandbox may read, and only it.
//!
//! Agents routinely write a scratch script to a temporary directory and run
//! it. Such a launch is workspace work once its source is read and found to
//! need neither the network nor a credential store, or, for a shell script,
//! once it is a plain file: the sandbox still bounds every effect, and it is
//! granted read access to that one file. The grant is
//! never a directory, never a symbolic link, and never a path the secret-path
//! screen names or that sits below a hidden directory, apart from a tool
//! folder directly below home that the read screen already opens.

use crate::CommandSegmentV1;
use std::path::{Component, Path, PathBuf};

use super::super::script_content::{self, Language};

#[path = "workspace_contained_script_home.rs"]
mod home;
pub(crate) use home::with_session_home;
pub(super) use home::SessionHome;

/// Scripts this large are not read whole, so they are not granted.
const MAX_SCRIPT_BYTES: u64 = 256 * 1024;

/// The operand and canonical file of the script `segment` launches when it
/// lies outside `workspace` and qualifies for a bounded read grant.
pub(super) fn outside_script(
    segment: &CommandSegmentV1,
    workspace: &Path,
) -> Option<(String, PathBuf)> {
    let Some((language, operand)) = script_content::launched_script(segment) else {
        return outside_shell_script(segment, workspace);
    };
    let canonical = grantable(language, operand, workspace)?;
    script_content::clean_within(language, &canonical, workspace)
        .then(|| (operand.to_owned(), canonical))
}

/// The operand and canonical file of a shell script `segment` runs
/// (`bash /tmp/check.sh`) when it lies outside `workspace`, on the same
/// file terms as a Python or Node script. A shell script is not read for its
/// effects: the sandbox bounds every command it runs exactly as it bounds a
/// script kept in the workspace, and the grant only lets the shell read the
/// file it was told to run. A script that posts a credential is still refused
/// before containment is considered.
fn outside_shell_script(segment: &CommandSegmentV1, workspace: &Path) -> Option<(String, PathBuf)> {
    let operand = crate::parser_wrappers::file_shell_script(
        &segment.text,
        segment.executable.as_deref(),
        &segment.arguments,
    )?;
    if !matches!(
        Path::new(operand).extension()?.to_str()?,
        "sh" | "bash" | "zsh"
    ) {
        return None;
    }
    let canonical = grantable_file(operand, workspace)
        .or_else(|| home::home_tool_script(operand, workspace))?;
    Some((operand.to_owned(), canonical))
}

/// The operand and canonical file of the message file `git commit -F <file>`
/// or `git commit --file <file>` reads when it lies outside `workspace`.
///
/// Agents write a long message to a temporary file and commit with it. Git
/// reads that file only as message text, so the sandbox may read it on the
/// same terms as a scratch script: one plain file, never a directory, a link,
/// a hidden path or one the secret-path screen names. The file must also sit
/// in a system temporary directory: a message read from anywhere else, such
/// as a document in the home folder, would enter the repository's history
/// without review. `-F -` reads standard input and names no file.
pub(super) fn outside_message_file(
    segment: &CommandSegmentV1,
    workspace: &Path,
) -> Option<(String, PathBuf)> {
    outside_message_file_within(segment, workspace, &temp_roots())
}

/// The system temporary directories a commit message file may come from,
/// resolved through the macOS `/private` root link. `TMPDIR` is not trusted
/// here: a caller could point it at the home folder.
fn temp_roots() -> Vec<PathBuf> {
    ["/tmp", "/var/tmp", "/var/folders"]
        .into_iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .collect()
}

fn outside_message_file_within(
    segment: &CommandSegmentV1,
    workspace: &Path,
    temp_roots: &[PathBuf],
) -> Option<(String, PathBuf)> {
    let executable = segment.executable.as_deref()?;
    if super::super::executable_basename(executable) != "git" {
        return None;
    }
    let [commit, rest @ ..] = segment.arguments.as_slice() else {
        return None;
    };
    if commit != "commit" {
        return None;
    }
    let mut operands = rest
        .windows(2)
        .filter(|pair| pair[0] == "-F" || pair[0] == "--file")
        .map(|pair| pair[1].as_str());
    let operand = operands.next()?;
    if operands.next().is_some() || operand == "-" {
        return None;
    }
    let canonical = grantable_file(operand, workspace)?;
    temp_roots
        .iter()
        .any(|root| canonical.starts_with(root) && canonical != *root)
        .then(|| (operand.to_owned(), canonical))
}

fn grantable(language: Language, operand: &str, workspace: &Path) -> Option<PathBuf> {
    let extension = Path::new(operand).extension()?.to_str()?;
    if language == Language::Python && extension != "py" {
        return None;
    }
    grantable_file(operand, workspace).or_else(|| home::home_tool_script(operand, workspace))
}

fn grantable_file(operand: &str, workspace: &Path) -> Option<PathBuf> {
    if operand.contains(['$', '~', '`', '*', '?', '[', '\\', '\n']) {
        return None;
    }
    let lexical = Path::new(operand);
    if !lexical.is_absolute()
        || lexical.starts_with(workspace)
        || lexical.components().any(|component| match component {
            Component::ParentDir | Component::CurDir => true,
            Component::Normal(name) => name.to_str().is_none_or(|name| name.starts_with('.')),
            _ => false,
        })
    {
        return None;
    }
    // The leaf itself may not be a link: a swap after the check would point
    // the grant's name at another file.
    let metadata = std::fs::symlink_metadata(lexical).ok()?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_SCRIPT_BYTES {
        return None;
    }
    let canonical = std::fs::canonicalize(lexical).ok()?;
    if canonical.starts_with(workspace)
        || !same_location(lexical, &canonical)
        || crate::secret_path_probe::is_request_secret_path(operand, Some(workspace), None)
        || crate::secret_path_probe::is_request_secret_path(
            canonical.to_str()?,
            Some(workspace),
            None,
        )
    {
        return None;
    }
    Some(canonical)
}

/// The lexical path names the canonical file directly, or through the one
/// root link macOS keeps for `/tmp`, `/var` and `/etc`. Any other redirected
/// directory could send the script's name somewhere the grant does not cover.
fn same_location(lexical: &Path, canonical: &Path) -> bool {
    lexical == canonical
        || Path::new("/private").join(lexical.strip_prefix("/").unwrap_or(lexical)) == canonical
}

#[cfg(all(test, unix))]
#[path = "workspace_contained_script_tests.rs"]
mod tests;
