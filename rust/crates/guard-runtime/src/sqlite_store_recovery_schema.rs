//! Build a fresh standalone database for the quarantine transaction.

use std::fs::{self, OpenOptions};
use std::io;
use std::path::Path;

use rusqlite::{Connection, OpenFlags};

// Keep the numbered parts in generator order and apply them in one transaction.
const SCHEMA: &str = include!("../data/sqlite-recovery-schema/include.rs");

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
    stage_private(&path, false).map_err(|_| error())
}

fn stage_private(path: &Path, wal: bool) -> Result<(), Box<dyn std::error::Error>> {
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
    if !connection.is_autocommit() {
        return Err(io::Error::other("recovery schema left an open transaction").into());
    }
    let invalid = connection.prepare("pragma foreign_key_check")?.exists([])?;
    if invalid {
        return Err(io::Error::other("recovery schema violates a foreign key").into());
    }
    if wal {
        let mode: String =
            connection.query_row("pragma journal_mode=wal", [], |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(io::Error::other("fresh store could not enable WAL").into());
        }
    }
    connection.close().map_err(|(_, error)| error)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum FreshSchemaError {
    BeforePublication,
    AlreadyExists,
    PublishedDurabilityUnconfirmed,
}

/// Under the caller's existing migration lock, publish only a missing default store.
/// Never replace a file or symlink, and never retry a publication with unknown durability.
#[cfg(unix)]
pub(super) fn publish_fresh(home: &Path, staged: &Path) -> Result<(), FreshSchemaError> {
    use FreshSchemaError::*;
    validate_staging_path(home, staged).ok_or(BeforePublication)?;
    let path = super::canonical_parent_path(staged).ok_or(BeforePublication)?;
    let parent = path
        .parent()
        .and_then(Path::parent)
        .ok_or(BeforePublication)?;
    // The caller passes the resolved Guard home. A swapped staging directory
    // must not redirect publication into a different parent.
    if parent != home || path.as_path() != staged {
        return Err(BeforePublication);
    }
    let directory = fs::File::open(parent).map_err(|_| BeforePublication)?;
    let target = parent.join("guard.db");
    stage_private(&path, true).map_err(|_| BeforePublication)?;
    for name in ["guard.db-wal", "guard.db-shm", "guard.db-journal"] {
        match fs::symlink_metadata(path.with_file_name(name)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            _ => return Err(BeforePublication),
        }
    }
    match fs::hard_link(&path, target) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Err(AlreadyExists),
        Err(_) => return Err(BeforePublication),
    }
    directory.sync_all().map_err(|_| PublishedDurabilityUnconfirmed)
}

#[cfg(all(test, unix))]
mod fresh_tests {
    use super::*;

    #[test]
    fn fresh_publish_rejects_redirected_staging_directory() {
        let temporary = tempfile::tempdir().unwrap();
        let home = temporary.path().canonicalize().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let redirected = home.join("sqlite-recovery-redirected");
        std::os::unix::fs::symlink(outside.path(), &redirected).unwrap();
        assert_eq!(
            publish_fresh(&home, &redirected.join("guard.db")),
            Err(FreshSchemaError::BeforePublication)
        );
        assert!(!outside.path().join("guard.db").exists());
        assert!(!home.join("guard.db").exists());
    }

    #[test]
    fn fresh_publish_has_current_schema_and_never_replaces_a_store() {
        let temporary = tempfile::tempdir().unwrap();
        let home = temporary.path().canonicalize().unwrap();
        let prepare = |label: &str| {
            let directory = home.join(label);
            fs::create_dir(&directory).unwrap();
            directory.join("guard.db")
        };
        let initial = prepare("sqlite-recovery-first");
        publish_fresh(&home, &initial).unwrap();
        let target = home.join("guard.db");
        let db = Connection::open(&target).unwrap();
        let journal: String = db.query_row("pragma journal_mode", [], |row| row.get(0)).unwrap();
        assert_eq!(journal, "wal");
        let version: i64 = db.query_row(
            "select version from local_cli_schema_migration where singleton = 1",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(version, 14);
        assert!(!db.prepare("pragma foreign_key_check").unwrap().exists([]).unwrap());
        db.execute_batch("CREATE TABLE private_migration_test_sentinel (value INTEGER);").unwrap();
        assert_eq!(
            publish_fresh(&home, &prepare("sqlite-recovery-second")),
            Err(FreshSchemaError::AlreadyExists)
        );
        assert!(db.prepare("select value from private_migration_test_sentinel").is_ok());
    }
}

/// Standalone bootstrap command: no resident, keyring or GuardStore dependency.
#[cfg(unix)]
pub(crate) fn fresh_command(bytes: &[u8]) -> Result<serde_json::Value, String> {
    use sha2::{Digest, Sha256};

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        schema: String,
        schema_sha256: String,
        request_id: String,
        home: std::path::PathBuf,
        stage: std::path::PathBuf,
    }

    let request: Request = serde_json::from_slice(bytes).map_err(|_| "invalid fresh store request")?;
    let digest = format!("{:x}", Sha256::digest(SCHEMA.as_bytes()));
    if request.schema != "guard-sqlite-store-fresh-init-request.v1"
        || request.schema_sha256 != digest
        || request.request_id.len() != 32
        || !request.request_id.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !request.home.is_absolute()
        || !request.stage.is_absolute()
    {
        return Err("invalid fresh store request".to_owned());
    }
    let status = match publish_fresh(&request.home, &request.stage) {
        Ok(()) => "installed",
        Err(FreshSchemaError::AlreadyExists) => "exists",
        Err(FreshSchemaError::BeforePublication) => "refused",
        Err(FreshSchemaError::PublishedDurabilityUnconfirmed) => "publication_unconfirmed",
    };
    Ok(serde_json::json!({
        "schema":"guard-sqlite-store-fresh-init-result.v1",
        "schema_sha256":digest,
        "request_id":request.request_id,
        "status":status,
    }))
}
