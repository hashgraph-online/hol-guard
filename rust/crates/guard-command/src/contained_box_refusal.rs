//! The note a workspace sandbox launch leaves when it refuses a folder.
//!
//! The launch's refusal has no approval buttons, so the hook reads the note
//! and reviews the same command instead of sending it to the sandbox again. A
//! note can only turn the sandbox off for a folder, never on.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// How long a launch's refusal keeps a folder out of the box. A [`TOO_LARGE`]
/// one stands until a search finds the folder small enough.
pub(crate) const REFUSAL_AGE: Duration = Duration::from_secs(3600);
pub(crate) const REFUSALS: &str = "contained-box-refused-v1";
/// What the note holds when the folder was too large to search. Such a note
/// stands until a search in the background finds the folder small enough.
pub(crate) const TOO_LARGE: &[u8] = b"too large\n";
/// What the note holds when the search ran out of time. That says how busy the
/// machine was, so the note ages like any other and is looked at again sooner.
pub(crate) const SLOW: &[u8] = b"slow\n";
const REFUSED: &[u8] = b"refused\n";

/// What tells a folder from another one that later takes its path.
fn identity(folder: &std::fs::Metadata) -> [u64; 2] {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        [folder.dev(), folder.ino()]
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        [folder.creation_time(), 0]
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = folder;
        [0, 0]
    }
}

fn note(guard_home: &Path, workspace: &Path, command: Option<&str>) -> Option<PathBuf> {
    let path = workspace.canonicalize().ok()?;
    let identity = identity(&std::fs::metadata(&path).ok()?);
    let mut digest = Sha256::new();
    digest.update(path.as_os_str().as_encoded_bytes());
    for part in identity {
        digest.update(part.to_le_bytes());
    }
    if let Some(command) = command {
        digest.update(b"\0command\0");
        digest.update(command.as_bytes());
    }
    Some(
        guard_home
            .join(REFUSALS)
            .join(format!("{:x}", digest.finalize())),
    )
}

/// Where the note about the folder itself is kept.
pub(crate) fn folder_note(guard_home: &Path, workspace: &Path) -> Option<PathBuf> {
    note(guard_home, workspace, None)
}

/// Note that a launch refused `workspace`, so the next hook reviews instead.
/// `false` when the note could not be written.
pub fn record(guard_home: &Path, workspace: &Path) -> bool {
    folder_note(guard_home, workspace).is_some_and(|note| {
        // A folder noted as too large is still too large after another refusal.
        let too_large = says_too_large(&note);
        write(&note, if too_large { TOO_LARGE } else { REFUSED })
    })
}

/// Note that `workspace` was too large for the launch to search. The note
/// stands for as long as that is so, so no later command is refused for it.
pub fn record_too_large(guard_home: &Path, workspace: &Path) -> bool {
    folder_note(guard_home, workspace).is_some_and(|note| write(&note, TOO_LARGE))
}

/// Note that the launch ran out of time searching `workspace`. A folder noted
/// as too large stays so noted.
pub fn record_slow(guard_home: &Path, workspace: &Path) -> bool {
    folder_note(guard_home, workspace).is_some_and(|note| {
        let too_large = says_too_large(&note);
        write(&note, if too_large { TOO_LARGE } else { SLOW })
    })
}

/// Note a refusal of one command, when the folder itself is not the reason.
pub fn record_command(guard_home: &Path, workspace: &Path, command: &str) -> bool {
    note(guard_home, workspace, Some(command)).is_some_and(|note| write(&note, REFUSED))
}

fn write(note: &Path, text: &[u8]) -> bool {
    note.parent()
        .is_some_and(|parent| std::fs::create_dir_all(parent).is_ok())
        && std::fs::write(note, text).is_ok()
}

pub(crate) fn says_too_large(note: &Path) -> bool {
    says(note, TOO_LARGE)
}

pub(crate) fn says_slow(note: &Path) -> bool {
    says(note, SLOW)
}

fn says(note: &Path, wanted: &[u8]) -> bool {
    std::fs::symlink_metadata(note)
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() == wanted.len() as u64)
        && std::fs::read(note).is_ok_and(|text| text == wanted)
}

pub(crate) fn written(note: &Path) -> Option<SystemTime> {
    std::fs::symlink_metadata(note).ok()?.modified().ok()
}

/// Whether a note was written less than `age` ago. One dated in the future
/// counts as new.
pub(crate) fn younger_than(written: SystemTime, age: Duration) -> bool {
    SystemTime::now()
        .duration_since(written)
        .map_or(true, |since| since < age)
}

pub(crate) fn recent(written: SystemTime) -> bool {
    younger_than(written, REFUSAL_AGE)
}

/// Whether a launch refused `workspace` recently, or refused it for its size
/// and no search since has found it small enough.
pub fn refused(guard_home: Option<&Path>, workspace: &Path) -> bool {
    guard_home
        .and_then(|guard_home| folder_note(guard_home, workspace))
        .is_some_and(|note| {
            written(&note).is_some_and(|written| recent(written) || says_too_large(&note))
        })
}

/// Whether a launch refused this one command in `workspace` recently.
pub fn refused_command(guard_home: &Path, workspace: &Path, command: &str) -> bool {
    note(guard_home, workspace, Some(command))
        .and_then(|note| written(&note))
        .is_some_and(recent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_note_holds_for_its_own_folder_only() {
        let home = tempfile::tempdir().unwrap();
        let folders = tempfile::tempdir().unwrap();
        let (one, two) = (folders.path().join("one"), folders.path().join("two"));
        std::fs::create_dir(&one).unwrap();
        std::fs::create_dir(&two).unwrap();
        assert!(!refused(Some(home.path()), &one));
        assert!(record(home.path(), &one));
        assert!(refused(Some(home.path()), &one));
        assert!(!refused(Some(home.path()), &two));
        assert!(!refused(None, &one));
        assert!(!refused_command(home.path(), &one, "tool a"));
        assert!(record_command(home.path(), &two, "tool a"));
        assert!(refused_command(home.path(), &two, "tool a"));
        assert!(!refused_command(home.path(), &two, "tool b"));
        assert!(!refused(Some(home.path()), &two));
        assert!(!record(home.path(), &folders.path().join("missing")));
    }

    #[test]
    fn an_old_note_no_longer_counts() {
        let home = tempfile::tempdir().unwrap();
        let folder = tempfile::tempdir().unwrap();
        assert!(record(home.path(), folder.path()));
        let written = note(home.path(), folder.path(), None).unwrap();
        let old = SystemTime::now() - REFUSAL_AGE - Duration::from_secs(1);
        std::fs::File::options()
            .write(true)
            .open(written)
            .unwrap()
            .set_modified(old)
            .unwrap();
        assert!(!refused(Some(home.path()), folder.path()));
    }
}
