//! The `--body-file` of a review-conversation write: one plain, bounded
//! UTF-8 file in the work tree, in an owned temporary directory, or owned by
//! the home owner directly in the sticky shared temporary root. On Windows a
//! `/tmp/...` operand is checked at every path a shell may hand to `gh`.

use std::io::Read;
use std::path::Path;

/// Longest body file read, in bytes.
const MAX_FILE_BYTES: u64 = 64 * 1024;

/// The text of the body file `value` names, or `None` when it is standard
/// input, a link, a special or oversized file, sensitive, outside the work
/// tree `root` (or inside its `.git`) and every owned temporary directory,
/// or not UTF-8 text. The caller scans the text for credentials.
pub(super) fn body_file_text(
    value: &str,
    context: super::super::PathContext<'_>,
    root: &Path,
) -> Option<String> {
    if value.is_empty() || value == "-" || value.starts_with('~') || value.len() > 4096 {
        return None;
    }
    // Every file `gh` could open for this operand must exist-and-pass or be
    // absent, at least one must exist, and all that exist must hold the same
    // text: then whichever one the shell hands to `gh`, its content was read.
    let mut found: Option<String> = None;
    for candidate in candidate_paths(value, context)? {
        match std::fs::symlink_metadata(&candidate) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
            Ok(_) => {}
        }
        let text = checked_text(&candidate, context, root)?;
        if found.as_ref().is_some_and(|seen| *seen != text) {
            return None;
        }
        found = Some(text);
    }
    found
}

/// The files `gh` may open for `value`. Off Windows that is the one path the
/// shell resolves.
#[cfg(not(windows))]
fn candidate_paths(
    value: &str,
    context: super::super::PathContext<'_>,
) -> Option<Vec<std::path::PathBuf>> {
    let path = Path::new(value);
    Some(vec![if path.is_absolute() {
        path.to_path_buf()
    } else {
        Path::new(context.cwd?).join(path)
    }])
}

/// On Windows a rooted POSIX operand such as `/tmp/pr-body.md` names
/// different files under different shells: Git Bash rewrites `/tmp` to the
/// user's temporary directory before `gh.exe` starts, while a shell that
/// passes argv through unchanged (Oh My Pi's embedded shell) leaves `gh.exe`
/// to open `\tmp\pr-body.md` on the working directory's drive. The hook cannot
/// tell which shell ran the command, so every reading is a candidate. Any
/// other rooted operand without a drive, and a drive-relative `C:name`, is
/// refused: its target depends on state the hook does not see.
#[cfg(windows)]
fn candidate_paths(
    value: &str,
    context: super::super::PathContext<'_>,
) -> Option<Vec<std::path::PathBuf>> {
    use std::path::{Component, PathBuf};
    let path = Path::new(value);
    let cwd = Path::new(context.cwd?);
    if path.is_absolute() {
        return Some(vec![path.to_path_buf()]);
    }
    match path.components().next() {
        Some(Component::Prefix(_)) => return None,
        Some(Component::RootDir) => {}
        _ => return Some(vec![cwd.join(path)]),
    }
    let rest = value.strip_prefix("/tmp/")?;
    if rest.is_empty() || !cwd.is_absolute() {
        return None;
    }
    let mut candidates = vec![cwd.join(path)];
    let profile = context
        .home_dir
        .map(|home| Path::new(home).join("AppData").join("Local").join("Temp"));
    let inherited = ["TEMP", "TMP"]
        .iter()
        .filter_map(|name| std::env::var_os(name))
        .map(PathBuf::from);
    for root in profile.into_iter().chain(inherited) {
        if !root.is_absolute() {
            return None;
        }
        let candidate = root.join(rest);
        if !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    }
    Some(candidates)
}

/// The text of one existing candidate, under every screen below.
fn checked_text(
    candidate: &Path,
    context: super::super::PathContext<'_>,
    root: &Path,
) -> Option<String> {
    let metadata = std::fs::symlink_metadata(candidate).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES || !single_link(&metadata) {
        return None;
    }
    let canonical = std::fs::canonicalize(candidate).ok()?;
    let in_work_tree = canonical.strip_prefix(root).is_ok_and(|relative| {
        !relative
            .components()
            .any(|part| part.as_os_str().eq_ignore_ascii_case(".git"))
    });
    // System roots, another user's home, credential families and
    // credential-named files stay out even inside the work tree. The macOS
    // private temporary directory sits below `/private/var`; once it is
    // proven the home owner's own, the system-root screen does not apply.
    let temporary = private_temporary(&canonical, context);
    if !(in_work_tree || temporary)
        || !super::super::read_paths::resolved_location_allowed(
            &canonical,
            context.home_dir,
            context.cwd,
            temporary,
        )
    {
        return None;
    }
    let mut bytes = Vec::new();
    crate::pretool::regular_file::open_regular(&canonical)
        .ok()?
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_FILE_BYTES || bytes.contains(&0) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// A second hard link could name a credential file outside the workspace.
#[cfg(unix)]
fn single_link(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.nlink() == 1
}

#[cfg(not(unix))]
fn single_link(_metadata: &std::fs::Metadata) -> bool {
    true
}

/// A file in a temporary directory no other user can add an entry to: one
/// below `/tmp` that the home owner owns and no one else can write, down from
/// `/tmp`, or the home owner's private macOS temporary directory. A file the
/// home owner owns and alone can write, directly in the sticky `/tmp` (on
/// Windows, a `<drive>:\tmp` only the user and administrators can change),
/// counts too: another user can neither replace it nor change what it holds.
fn private_temporary(canonical: &Path, context: super::super::PathContext<'_>) -> bool {
    canonical
        .parent()
        .is_some_and(|parent| super::super::git_routes::private_temporary_parent(parent, context))
        || super::super::git_routes::owned_file_in_shared_root(canonical, context)
}

#[cfg(all(test, windows))]
#[path = "github_conversation_files_windows_tests.rs"]
mod windows_tests;
