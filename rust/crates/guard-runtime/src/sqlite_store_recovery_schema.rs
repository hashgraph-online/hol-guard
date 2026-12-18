//! Build a fresh standalone database for the quarantine transaction.

use std::io;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};

// Keep the numbered parts in generator order and apply them in one transaction.
const SCHEMA: &str = concat!(
    include_str!("../data/sqlite-recovery-schema/part-01.sql"),
    include_str!("../data/sqlite-recovery-schema/part-02.sql"),
    include_str!("../data/sqlite-recovery-schema/part-03.sql"),
    include_str!("../data/sqlite-recovery-schema/part-04.sql"),
    include_str!("../data/sqlite-recovery-schema/part-05.sql"),
);

pub(super) fn stage(home: &Path) -> Result<(tempfile::TempDir, PathBuf), String> {
    stage_private(home).map_err(|_| "sqlite_store_quarantine_stage_failed".to_owned())
}

fn stage_private(home: &Path) -> Result<(tempfile::TempDir, PathBuf), Box<dyn std::error::Error>> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("sqlite-recovery-").rand_bytes(12);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let directory = builder.tempdir_in(home)?;
    let path = directory.path().join("guard.db");
    let file = crate::hook_evidence_store_gate::open_storage_file(&path, true)?;
    let connection = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    connection.execute_batch("pragma journal_mode=delete; pragma synchronous=full;")?;
    connection.execute_batch(SCHEMA)?;
    let invalid = connection.prepare("pragma foreign_key_check")?.exists([])?;
    if invalid {
        return Err(io::Error::other("recovery schema violates a foreign key").into());
    }
    connection.close().map_err(|(_, error)| error)?;
    file.sync_all()?;
    Ok((directory, path))
}
