//! Groups expiry has begun to remove: `<guard home>/journal/v1/expiring/<marker>`,
//! where the marker is a digest of the group, so any group name is safe.
//!
//! The records one restore or one contained command writes share a group and
//! go together. Removing them takes one directory removal per record, and
//! any of those can fail, so expiry first writes a marker for the group.
//! While the marker exists every reader leaves the whole group out, so a
//! removal that stops part way never leaves a part of the group to restore.
//! The next expiry finishes the removal and then drops the marker.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use crate::locks::Sweep;
use sha2::{Digest, Sha256};

use crate::store::{owner_only_dir, Journal};
use crate::{unavailable, JournalError, Result};

const EXPIRING: &str = "expiring";

/// The marker name of a group.
pub(crate) fn marker(group: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"guard-undo-group\0");
    hasher.update(group.as_bytes());
    hex::encode(&hasher.finalize()[..16])
}

fn is_marker(name: &str) -> bool {
    name.len() == 32
        && name
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

impl Journal {
    fn expiring_dir(&self) -> PathBuf {
        self.sessions_dir().with_file_name(EXPIRING)
    }

    /// The markers of groups whose removal has begun. A marker that cannot be read fails
    /// the read rather than showing a group that may be partly gone.
    pub(crate) fn expired_groups(&self) -> Result<HashSet<String>> {
        let listing = match fs::read_dir(self.expiring_dir()) {
            Ok(listing) => listing,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(HashSet::new()),
            Err(_) => return Err(JournalError::Unavailable("cannot read the journal")),
        };
        let mut groups = HashSet::new();
        for entry in listing {
            let entry = entry.map_err(unavailable("cannot read the journal"))?;
            if let Some(name) = entry.file_name().to_str().filter(|name| is_marker(name)) {
                groups.insert(name.to_owned());
            }
        }
        Ok(groups)
    }

    /// Marks a group as being removed, durably, before any member goes.
    pub(crate) fn expire_group(&self, _sweep: &Sweep, group: &str) -> Result<()> {
        let dir = self.expiring_dir();
        owner_only_dir(&dir)?;
        let marker = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(dir.join(marker(group)))
            .map_err(unavailable("cannot expire a record group"))?;
        marker
            .sync_all()
            .map_err(unavailable("cannot expire a record group"))?;
        File::open(&dir)
            .and_then(|dir| dir.sync_all())
            .map_err(unavailable("cannot expire a record group"))
    }

    /// Drops the marker of a group none of whose records is left.
    pub(crate) fn forget_group(&self, _sweep: &Sweep, group: &str) {
        let _ = fs::remove_file(self.expiring_dir().join(marker(group)));
    }

    /// Drops the markers in `marked` that no group in `gone` holds: their
    /// records went in an earlier expiry that stopped before the marker did.
    pub(crate) fn forget_orphan_markers(
        &self,
        _sweep: &Sweep,
        marked: &HashSet<String>,
        gone: &HashSet<&str>,
    ) {
        let live: HashSet<String> = gone.iter().map(|group| marker(group)).collect();
        for orphan in marked.difference(&live) {
            let _ = fs::remove_file(self.expiring_dir().join(orphan));
        }
    }
}
