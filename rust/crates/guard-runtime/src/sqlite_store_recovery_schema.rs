//! Build a fresh standalone database for the quarantine transaction.

use std::fs::{self, OpenOptions};
use std::io;
use std::path::Path;

use rusqlite::{Connection, OpenFlags};

// Evidence-notice recovery retains the exact generated schema.
const SCHEMA: &str = include!("../data/sqlite-recovery-schema/include.rs");

enum StageSchema {
    GeneratedEvidence,
    NativeQuarantineFresh,
}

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

/// Existing evidence-recovery staging stays on the generated schema.
pub(super) fn stage(home: &Path, staged: &Path) -> Result<(), String> {
    stage_with_schema(home, staged, StageSchema::GeneratedEvidence)
}

/// The existing quarantine_fresh operation alone uses the native initializer.
pub(super) fn stage_fresh(home: &Path, staged: &Path) -> Result<(), String> {
    stage_with_schema(home, staged, StageSchema::NativeQuarantineFresh)
}

fn stage_with_schema(home: &Path, staged: &Path, schema: StageSchema) -> Result<(), String> {
    let error = || "sqlite_store_quarantine_stage_failed".to_owned();
    validate_staging_path(home, staged).ok_or_else(error)?;
    let path = super::canonical_parent_path(staged).ok_or_else(error)?;
    stage_private(&path, schema).map_err(|_| error())
}

fn stage_private(path: &Path, schema: StageSchema) -> Result<(), Box<dyn std::error::Error>> {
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
    let connection = match schema {
        StageSchema::GeneratedEvidence => {
            connection.execute_batch(SCHEMA)?;
            connection
        }
        StageSchema::NativeQuarantineFresh => {
            connection.execute_batch("pragma auto_vacuum=incremental;")?;
            crate::sqlite_store_complete_schema_engine::initialize_recovery_stage(connection)?
        }
    };
    if !connection.is_autocommit() {
        return Err(io::Error::other("recovery schema left an open transaction").into());
    }
    let invalid = connection.prepare("pragma foreign_key_check")?.exists([])?;
    if invalid {
        return Err(io::Error::other("recovery schema violates a foreign key").into());
    }
    connection.close().map_err(|(_, error)| error)?;
    file.sync_all()?;
    Ok(())
}
