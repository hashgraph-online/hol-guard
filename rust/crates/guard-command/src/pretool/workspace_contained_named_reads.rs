//! Files outside the workspace that a plain reader names.
//!
//! `cat /tmp/build.log` or `grep -n error /home/me/notes/run.txt` reads one
//! file the command spells out. The sandbox may read exactly that file,
//! read-only, so the command runs contained instead of being reviewed for
//! naming a path outside the workspace.
//!
//! The grant is narrow. Only the programs in [`READERS`] get it: each opens
//! its operands to read and writes what it prints, so a command that would
//! change or remove the file is never admitted by it. The operand must be an
//! absolute path, spelled as the file really is, to one regular file the user
//! owns, with one name, under the account home or a temporary directory. It
//! passes the prompt-read screens (no hidden component, not Guard's home, no
//! credential name, nothing in the box's secret class) and its content must
//! be bounded text that holds no credential.
//!
//! `~/`, `$HOME/` and `${HOME}/` are read as the account home. In the box they
//! expand to a private home, so the launcher links each granted file there
//! under the same relative path.

use crate::CommandSegmentV1;
use std::borrow::Cow;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Programs that only read the files they are handed. `sort -o`, `uniq`'s
/// second operand, `sed -i` and `find -delete` write, so none of those
/// programs is here.
const READERS: &[&str] = &[
    "cat",
    "cmp",
    "cut",
    "diff",
    "egrep",
    "fgrep",
    "grep",
    "head",
    "jq",
    "md5",
    "md5sum",
    "nl",
    "rg",
    "sha1sum",
    "sha256sum",
    "shasum",
    "stat",
    "tail",
    "wc",
];

/// The most files one command is granted.
pub(super) const MAX_FILES: usize = 8;
/// The most bytes of one file, all of them screened for a credential.
const MAX_BYTES: u64 = 512 * 1024;

/// The canonical file the sandbox may read for `operand` of `program`, or
/// `None`. A file inside the workspace is already readable and gets `None`.
pub(super) fn grantable(program: &str, operand: &str, workspace: &Path) -> Option<PathBuf> {
    if !READERS.contains(&program)
        || operand.contains(['$', '~', '`', '*', '?', '[', '{', '\\', '\n'])
    {
        return None;
    }
    let written = Path::new(operand);
    if !written.is_absolute() {
        return None;
    }
    let home = crate::workspace_roots::host_home_directory();
    let guard_home = crate::browser_guard_origin::current_guard_home();
    let canonical = crate::contained_prompt_reads::admissible(
        written,
        workspace,
        home.as_deref(),
        guard_home.as_deref(),
    )?;
    // No link anywhere on the way: a swapped link would move the grant.
    if canonical != written && canonical != behind_root_alias(written) {
        return None;
    }
    if !under_home_or_temp(&canonical, home.as_deref()) {
        return None;
    }
    let metadata = std::fs::symlink_metadata(&canonical).ok()?;
    // A second name for the file could be a credential's own.
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.len() > MAX_BYTES
    {
        return None;
    }
    let read = guard_secure_fs::read_bounded(&canonical, MAX_BYTES as usize).ok()?;
    let text = std::str::from_utf8(&read.bytes).ok()?;
    (!super::super::literal_secrets::holds_literal_secret(text)).then_some(canonical)
}

/// `segment` with each home-relative operand that earns a grant written as
/// the file it names, so the reach check reads what the shell will open.
/// `full_command` is the whole command: once it assigns or unsets `HOME`, no
/// home path in it means the account home.
pub(super) fn respelled<'a>(
    segment: Cow<'a, CommandSegmentV1>,
    program: &str,
    workspace: &Path,
    full_command: &str,
) -> Cow<'a, CommandSegmentV1> {
    // `stat` would report the launcher's link rather than the file.
    if program == "stat" || rebinds_home(full_command) {
        return segment;
    }
    let Some(home) = crate::workspace_roots::host_home_directory() else {
        return segment;
    };
    let mut spelled = segment;
    for index in 0..spelled.arguments.len() {
        let written = spelled.arguments[index].clone();
        let Some(rest) = ["~/", "$HOME/", "${HOME}/"]
            .iter()
            .find_map(|prefix| written.strip_prefix(prefix))
        else {
            continue;
        };
        let target = home.join(rest);
        let Some(target) = target.to_str() else {
            continue;
        };
        // Only a file spelled as it is, so the link stands where the shell looks.
        if grantable(program, target, workspace).is_some_and(|found| found == Path::new(target))
            && !target.contains([' ', '\t', '\'', '"'])
        {
            let segment = spelled.to_mut();
            segment.text = segment.text.replace(&written, target);
            segment.arguments[index] = target.to_owned();
        }
    }
    spelled
}

/// Whether `command` names `HOME` other than by expanding it.
fn rebinds_home(command: &str) -> bool {
    command
        .match_indices("HOME")
        .any(|(at, _)| !(command[..at].ends_with('$') || command[..at].ends_with("${")))
}

/// Whether an option hands the program another program to run.
fn runs_a_program(program: &str, arguments: &[String]) -> bool {
    program == "rg"
        && arguments
            .iter()
            .any(|argument| argument.starts_with("--pre") || argument.starts_with("--hostname-bin"))
}

/// The files `segment` names that the sandbox may read, without repeats.
pub(super) fn files(segment: &CommandSegmentV1, program: &str, workspace: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    if runs_a_program(program, &segment.arguments) {
        return found;
    }
    for argument in &segment.arguments {
        let value = match argument.split_once('=') {
            Some((option, value)) if option.starts_with('-') => value,
            _ => argument,
        };
        if let Some(path) = grantable(program, value, workspace) {
            if !found.contains(&path) {
                found.push(path);
            }
        }
    }
    found
}

/// `path` with the root links macOS keeps (`/tmp`, `/var`) resolved.
fn behind_root_alias(path: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        for alias in ["/tmp", "/var"] {
            if let Ok(rest) = path.strip_prefix(alias) {
                return Path::new("/private")
                    .join(alias.trim_start_matches('/'))
                    .join(rest);
            }
        }
    }
    path.to_path_buf()
}

/// Whether `path` lies under the account home, outside the macOS `Library`
/// folder that holds application data, or under a temporary directory.
fn under_home_or_temp(path: &Path, home: Option<&Path>) -> bool {
    let temporary = [
        "/tmp",
        "/private/tmp",
        "/var/folders",
        "/private/var/folders",
    ]
    .iter()
    .any(|root| path.starts_with(root));
    temporary
        || home
            .is_some_and(|home| path.starts_with(home) && !path.starts_with(home.join("Library")))
}

#[cfg(all(test, unix))]
#[path = "workspace_contained_named_reads_tests.rs"]
mod tests;
