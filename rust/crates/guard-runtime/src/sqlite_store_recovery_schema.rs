//! Build a fresh standalone database for the quarantine transaction.

use std::fs::{self, OpenOptions};
use std::io;
use std::path::Path;

use rusqlite::{Connection, OpenFlags};

// Keep the numbered parts in generator order and apply them in one transaction.
const SCHEMA: &str = concat!(
    include_str!("../data/sqlite-recovery-schema/part-01.sql"),
    include_str!("../data/sqlite-recovery-schema/part-02.sql"),
    include_str!("../data/sqlite-recovery-schema/part-03.sql"),
    include_str!("../data/sqlite-recovery-schema/part-04.sql"),
    include_str!("../data/sqlite-recovery-schema/part-05.sql"),
);

pub(super) fn validate_staging_path(home: &Path, staged: &Path) -> Option<()> {
    let directory = staged.parent()?;
    let suffix = directory
        .file_name()?
        .to_str()?
        .strip_prefix("sqlite-recovery-")?;
    (directory.parent()? == home
        && staged.file_name()?.to_str()? == "guard.db"
        && !suffix.is_empty()
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && fs::symlink_metadata(directory).ok()?.is_dir())
    .then_some(())
}

pub(super) fn stage(home: &Path, staged: &Path) -> Result<(), String> {
    let error = || "sqlite_store_quarantine_stage_failed".to_owned();
    validate_staging_path(home, staged).ok_or_else(error)?;
    let path = super::canonical_parent_path(staged).ok_or_else(error)?;
    stage_private(&path).map_err(|_| error())
}

fn stage_private(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    connection.execute_batch("pragma journal_mode=delete; pragma synchronous=full;")?;
    connection.execute_batch(SCHEMA)?;
    let invalid = connection.prepare("pragma foreign_key_check")?.exists([])?;
    if invalid {
        return Err(io::Error::other("recovery schema violates a foreign key").into());
    }
    connection.close().map_err(|(_, error)| error)?;
    file.sync_all()?;
    Ok(())
}
