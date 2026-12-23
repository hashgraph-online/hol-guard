//! The `--body-file` of a review-conversation write: one plain, bounded
//! UTF-8 file in the work tree, in an owned temporary directory, or owned by
//! the home owner directly in the sticky shared temporary root. On Windows a
//! `/tmp/...` operand is checked at every path a shell may hand to `gh`.

use std::io::Read;
use std::path::Path;

#[path = "github_conversation_shell_root.rs"]
mod shell_root;

/// Whether the shell that runs a Windows `/tmp/...` operand may map it to a
/// folder `candidate_paths` cannot name: the session's environment is
/// unknown, or it is a Cygwin or full MSYS2 shell whose `/tmp` is its own
/// install root. Git for Windows' bash keeps `/tmp` on the user's temporary
/// directory, which the candidates hold. Off Windows `/tmp` is one path.
pub(super) fn tmp_root_unknown(
    value: &str,
    environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    inline_names: &[String],
) -> bool {
    cfg!(windows) && value.starts_with("/tmp/") && shell_root::unknown(environment, inline_names)
}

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
    checked_candidates(candidate_paths(value, context)?, context, root)
}

/// For an ambiguous shell mapping, all existing candidates must be stable
/// and agree. Missing alternatives may be skipped only when no untrusted
/// account can create them before the shell starts.
fn checked_candidates(
    candidates: Vec<std::path::PathBuf>,
    context: super::super::PathContext<'_>,
    root: &Path,
) -> Option<String> {
    let mut found: Option<String> = None;
    #[cfg(windows)]
    let ambiguous = candidates.len() > 1;
    for candidate in candidates {
        match std::fs::symlink_metadata(&candidate) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                #[cfg(windows)]
                if ambiguous && stable_candidate(&candidate, false) {
                    continue;
                }
                return None;
            }
            Err(_) => return None,
            Ok(_) => {}
        }
        #[cfg(windows)]
        if ambiguous && !stable_candidate(&candidate, true) {
            return None;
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
/// refused: its target depends on state the hook does not see. So is an
/// operand that names a single candidate: with no profile or temporary
/// directory to compare, no reading is ruled out. The temporary directories
/// the process environment names are the resident's, which are checked as
/// well but may differ from the session's; the session's own are not carried
/// in the stamp, so a session that moved its temporary directory off both is
/// not covered.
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
    if rest.is_empty()
        || !cwd.is_absolute()
        || !Path::new(rest)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return None;
    }
    let profile = context
        .home_dir
        .map(|home| Path::new(home).join("AppData").join("Local").join("Temp"));
    let inherited = ["TEMP", "TMP"]
        .iter()
        .filter_map(|name| std::env::var_os(name))
        .map(PathBuf::from);
    tmp_candidates(cwd, path, rest, profile.into_iter().chain(inherited))
}

/// `<cwd drive>:\tmp\<rest>` and `<root>\<rest>` for every temporary root,
/// or `None` when a root is relative or fewer than two files are named.
#[cfg(windows)]
fn tmp_candidates(
    cwd: &Path,
    operand: &Path,
    rest: &str,
    roots: impl IntoIterator<Item = std::path::PathBuf>,
) -> Option<Vec<std::path::PathBuf>> {
    let mut candidates = vec![cwd.join(operand)];
    for root in roots {
        if !root.is_absolute() {
            return None;
        }
        let candidate = root.join(rest);
        if !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    }
    (candidates.len() > 1).then_some(candidates)
}

/// An alternative must stay absent or retain its scanned content. The
/// directory that decides who can create it is its parent when that exists,
/// or else the nearest ancestor that does: only the current user, LocalSystem
/// and Administrators may add entries there, so no other account can create
/// the missing folders and plant the body file. That directory and every
/// ancestor above it must be a real directory, not a reparse point, that no
/// other account can replace. A missing `C:\tmp` below a default drive root,
/// where every signed-in user may create folders, is not stable.
#[cfg(windows)]
fn stable_candidate(candidate: &Path, exists: bool) -> bool {
    use guard_runtime_windows_process as process;
    use std::os::windows::fs::MetadataExt;
    use std::path::{Component, Prefix};

    let mut parts = candidate.components();
    if !matches!(
        parts.next(),
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    ) || !matches!(parts.next(), Some(Component::RootDir))
        || !parts.all(|part| matches!(part, Component::Normal(_)))
    {
        return false;
    }
    let Some(parent) = candidate.parent() else {
        return false;
    };
    let mut anchor = None;
    for ancestor in parent.ancestors() {
        match std::fs::symlink_metadata(ancestor) {
            Ok(_) => {
                anchor = Some(ancestor);
                break;
            }
            Err(error) if !exists && error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return false,
        }
    }
    let Some(anchor) = anchor else {
        return false;
    };
    const REPARSE_POINT: u32 = 0x400;
    if !process::owned_by_current_user(anchor)
        || !process::writable_only_by_trusted(anchor)
        || !anchor
            .ancestors()
            .take_while(|ancestor| ancestor.is_absolute())
            .all(|ancestor| {
                std::fs::symlink_metadata(ancestor).is_ok_and(|metadata| {
                    metadata.is_dir() && metadata.file_attributes() & REPARSE_POINT == 0
                }) && process::closed_to_replacement(ancestor)
            })
    {
        return false;
    }
    !exists
        || (std::fs::symlink_metadata(candidate).is_ok_and(|metadata| {
            metadata.is_file() && metadata.file_attributes() & REPARSE_POINT == 0
        }) && process::owned_by_current_user(candidate)
            && process::writable_only_by_trusted(candidate)
            && process::regular_file_id(candidate, false).is_ok_and(|(_, links)| links == 1))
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
