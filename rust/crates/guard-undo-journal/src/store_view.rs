//! Opening the journal to read it without changing it, and marking a
//! record whose settling walk was incomplete.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use super::{CallWriter, Journal, LOCK, RESTORE_LOCK};
use crate::{unavailable, JournalError, Result};

impl Journal {
    /// The journal under `guard_home` for reading alone: nothing is created
    /// and no permission is changed. Each directory must already exist, be
    /// a directory this user owns and be writable by no one else.
    pub fn open_existing(guard_home: &Path) -> Result<Journal> {
        let mut path = guard_home.to_path_buf();
        for part in ["journal", "v1", "sessions"] {
            path.push(part);
            let meta =
                fs::symlink_metadata(&path).map_err(unavailable("cannot open the journal"))?;
            if !meta.is_dir()
                || meta.uid() != nix::unistd::geteuid().as_raw()
                || meta.mode() & 0o022 != 0
            {
                return Err(JournalError::Unavailable(
                    "the journal is not a directory only this user can change",
                ));
            }
        }
        let lock = path.with_file_name(LOCK);
        let restore_lock = path.with_file_name(RESTORE_LOCK);
        Ok(Journal {
            sessions: path,
            lock,
            restore_lock,
        })
    }
}

impl CallWriter {
    /// Keeps the committed record provisional: a settling walk could not
    /// judge every entry it holds.
    pub(crate) fn keep_provisional(&mut self) {
        self.record.provisional = true;
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::Journal;

    #[test]
    fn reading_never_creates_the_journal() {
        let home = tempfile::tempdir().unwrap();
        assert!(Journal::open_existing(home.path()).is_err());
        assert!(!home.path().join("journal").exists());
    }

    #[test]
    fn reading_leaves_the_journal_permissions_alone() {
        let home = tempfile::tempdir().unwrap();
        Journal::open(home.path()).unwrap();
        let sessions = home.path().join("journal/v1/sessions");
        fs::set_permissions(&sessions, fs::Permissions::from_mode(0o750)).unwrap();
        let journal = Journal::open_existing(home.path()).unwrap();
        assert!(journal.sessions().unwrap().is_empty());
        let mode = fs::metadata(&sessions).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o750);
    }

    #[test]
    fn a_journal_others_can_change_is_refused() {
        let home = tempfile::tempdir().unwrap();
        Journal::open(home.path()).unwrap();
        let sessions = home.path().join("journal/v1/sessions");
        fs::set_permissions(&sessions, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(Journal::open_existing(home.path()).is_err());
    }
}
