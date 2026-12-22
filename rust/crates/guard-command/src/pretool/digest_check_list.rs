//! The files a checksum list names, for `shasum -c LIST` and `sha256sum --check LIST`.
//!
//! The check form opens every file the list names and prints one `name: OK`
//! or `name: FAILED` line for each, so it reads exactly what the digest of
//! those names would read and prints less. The proof screens each listed name
//! the way it screens a digest operand.
//!
//! The list is read here and again by the program, so it must not change in
//! between: it has to be a regular file the user owns, closed to other
//! writers, in a directory nobody else can swap it out of. A line the screen
//! cannot read keeps the review rather than being skipped: an escaped name
//! (`\` before the digest) or a name that names standard input is not a path
//! this screen can follow.

use std::path::{Path, PathBuf};

const MAX_LIST_BYTES: u64 = 64 * 1024;
const MAX_LISTED: usize = 64;

/// The names `operand` lists, or `None` when the list cannot be trusted to
/// hold what the screen read or a line is not one it can follow.
pub(super) fn listed_files(operand: &str, context: super::PathContext<'_>) -> Option<Vec<String>> {
    let written = resolve(operand, context)?;
    // The directories are judged where they resolve and along the path as
    // written, since the program walks the written path and a link on it can
    // be swapped by whoever may write the directory that holds it. The list
    // itself must not be a link.
    let path = std::fs::canonicalize(written.parent()?)
        .ok()?
        .join(written.file_name()?);
    let metadata = std::fs::symlink_metadata(&path).ok()?;
    if !metadata.is_file()
        || metadata.len() > MAX_LIST_BYTES
        || !steady(&path, &metadata)
        || !written_path_closed(&written)
    {
        return None;
    }
    let bytes = crate::pretool::regular_file::read_regular(&path).ok()?;
    if bytes.len() as u64 > MAX_LIST_BYTES || bytes.contains(&0) {
        return None;
    }
    let text = String::from_utf8(bytes).ok()?;
    let mut names = Vec::new();
    // Split on newlines only: `shasum` keeps a carriage return in the name.
    for line in text.split('\n') {
        if line.is_empty() {
            continue;
        }
        names.push(listed_name(line)?.to_owned());
        if names.len() > MAX_LISTED {
            return None;
        }
    }
    (!names.is_empty()).then_some(names)
}

/// A list named by a plain path: the shell would expand anything else first.
pub(super) fn resolve(operand: &str, context: super::PathContext<'_>) -> Option<PathBuf> {
    if !plain_name(operand) {
        return None;
    }
    if let Some(rest) = operand.strip_prefix("~/") {
        // The shell expands `~` from its own `HOME`; `~//x` is still below it.
        if !context.shell_home_matches {
            return None;
        }
        return Some(Path::new(context.home_dir?).join(rest.trim_start_matches('/')));
    }
    if operand.starts_with('~') {
        return None;
    }
    let path = Path::new(operand);
    if path.is_absolute() {
        return Some(path.to_path_buf());
    }
    let cwd = Path::new(context.cwd?);
    cwd.is_absolute().then(|| cwd.join(path))
}

/// `HEX  NAME`, `HEX *NAME` or the tagged `ALGO (NAME) = HEX`.
fn listed_name(line: &str) -> Option<&str> {
    let name = if let Some((head, digest)) = line.rsplit_once(") = ") {
        let (algorithm, name) = head.split_once(" (")?;
        if algorithm.is_empty()
            || !algorithm
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || !hex_digest(digest)
        {
            return None;
        }
        name
    } else {
        let (digest, rest) = line.split_once(' ')?;
        if !hex_digest(digest) {
            return None;
        }
        rest.strip_prefix([' ', '*'])?
    };
    // The target screen trims a name; the program opens it as written.
    (name != "-" && name == name.trim() && plain_name(name) && !name.starts_with('~'))
        .then_some(name)
}

fn hex_digest(value: &str) -> bool {
    value.len() >= 8 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// A name the program opens as written and the screen reads the same way: no
/// quoting, expansion, wildcard or control character for either to differ on.
fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && !name.bytes().any(|byte| {
            byte.is_ascii_control()
                || matches!(
                    byte,
                    b'\\' | b'$' | b'`' | b'*' | b'?' | b'[' | b']' | b'{' | b'}' | b'"' | b'\''
                )
        })
}

pub(super) fn closed_input(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| {
        metadata.is_file() && steady(path, &metadata) && written_path_closed(path)
    })
}

/// The user owns the list and nobody else can write it, and every directory
/// above it belongs to the user or root and is closed to others or sticky, so
/// the list cannot be rewritten or swapped between the screen and the program.
#[cfg(unix)]
fn steady(path: &Path, metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    let me = nix::unistd::geteuid().as_raw();
    metadata.uid() == me
        && metadata.mode() & 0o022 == 0
        && path.ancestors().skip(1).all(|directory| {
            std::fs::symlink_metadata(directory).is_ok_and(|directory| closed(&directory, me))
        })
}

/// Every step of the path as written belongs to the user or root, and every
/// directory on it is closed to others or sticky. A link on the path counts
/// as a step: the directory holding it is itself a step, so nobody else can
/// replace the link with one that points at a different list.
#[cfg(unix)]
fn written_path_closed(written: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let me = nix::unistd::geteuid().as_raw();
    written.ancestors().skip(1).all(|step| {
        std::fs::symlink_metadata(step).is_ok_and(|step| {
            if step.file_type().is_symlink() {
                step.uid() == me || step.uid() == 0
            } else {
                closed(&step, me)
            }
        })
    })
}

#[cfg(unix)]
fn closed(directory: &std::fs::Metadata, me: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    (directory.uid() == me || directory.uid() == 0)
        && (directory.mode() & 0o022 == 0 || directory.mode() & 0o1000 != 0)
}

/// The Windows counterpart: the list is a regular file with one name that
/// the user owns and only the user, LocalSystem and the Administrators group
/// may change, and every directory from the user's profile down to the list
/// is owned and closed the same way. Every directory above the profile, such
/// as `C:\Users` and the drive root, must be owned by a trusted account and
/// closed to other accounts' deletes and renames, so a relocated profile
/// under a shared folder keeps its review. A list outside the profile keeps
/// its review too.
#[cfg(windows)]
fn steady(path: &Path, metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    let trusted = |object: &Path| {
        guard_runtime_windows_process::owned_by_current_user(object)
            && guard_runtime_windows_process::writable_only_by_trusted(object)
    };
    let Some(profile) = guard_runtime_windows_process::user_profile_directory()
        .and_then(|profile| std::fs::canonicalize(profile).ok())
    else {
        return false;
    };
    let Some(relative) = path
        .parent()
        .and_then(|parent| parent.strip_prefix(&profile).ok())
    else {
        return false;
    };
    let mut directory = profile.clone();
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
        && trusted(path)
        && guard_runtime_windows_process::is_single_link_file(path).unwrap_or(false)
        && profile
            .ancestors()
            .skip(1)
            .all(guard_runtime_windows_process::closed_to_replacement)
        && trusted(&directory)
        && relative.components().all(|part| {
            directory.push(part);
            trusted(&directory)
        })
}

/// No step of the path as written is a link or junction, so the program
/// walks the same directories the screen judged.
#[cfg(windows)]
fn written_path_closed(written: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    written.ancestors().skip(1).all(|step| {
        step.as_os_str().is_empty()
            || std::fs::symlink_metadata(step)
                .is_ok_and(|step| step.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
    })
}

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[cfg(not(any(unix, windows)))]
fn steady(_path: &Path, _metadata: &std::fs::Metadata) -> bool {
    false
}

#[cfg(not(any(unix, windows)))]
fn written_path_closed(_written: &Path) -> bool {
    false
}
