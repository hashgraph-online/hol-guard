//! Build a fresh standalone database for the quarantine transaction.

use std::fs::{self, OpenOptions};
use std::io;
use std::path::Path;

use rusqlite::{Connection, OpenFlags};

// Evidence-notice recovery retains the exact generated schema.
const SCHEMA: &str = include!("../data/sqlite-recovery-schema/include.rs");

// Recovery manifests deliberately normalize whitespace-only lines. A fresh
// database also has to preserve the historical sqlite_schema.sql spelling
// that the Python initializer and the schema parity vector pin.
#[cfg(unix)]
const HOOK_RECEIPT_BLANK: &str = concat!(
    "      command_extensions_json text check (command_extensions_json is null or ",
    "length(command_extensions_json) between 2 and 2048),\n\n",
    "      recorded_at text not null\n    );",
);

#[cfg(unix)]
fn fresh_schema_sql() -> io::Result<String> {
    if SCHEMA.matches(HOOK_RECEIPT_BLANK).count() != 1 {
        return Err(io::Error::other("fresh store schema spelling changed"));
    }
    let legacy = HOOK_RECEIPT_BLANK.replacen("\n\n", "\n      \n", 1);
    Ok(SCHEMA.replacen(HOOK_RECEIPT_BLANK, &legacy, 1))
}

#[derive(Clone, Copy)]
enum StageSchema {
    GeneratedEvidence,
    NativeQuarantineFresh,
    #[cfg(unix)]
    DefaultFresh,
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
    let (file, connection) = build_private(path, schema)?;
    connection.close().map_err(|(_, error)| error)?;
    file.sync_all()?;
    Ok(())
}

fn build_private(
    path: &Path,
    schema: StageSchema,
) -> Result<(fs::File, Connection), Box<dyn std::error::Error>> {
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
        #[cfg(unix)]
        StageSchema::DefaultFresh => {
            connection.execute_batch(&fresh_schema_sql()?)?;
            connection
        }
    };
    if !connection.is_autocommit() {
        return Err(io::Error::other("recovery schema left an open transaction").into());
    }
    let invalid = connection.prepare("pragma foreign_key_check")?.exists([])?;
    if invalid {
        return Err(io::Error::other("recovery schema violates a foreign key").into());
    }
    #[cfg(unix)]
    if matches!(schema, StageSchema::DefaultFresh) {
        // Keep SQLite's exclusive lock across the publication boundary. A
        // reader of the new name cannot create WAL/SHM sidecars until the
        // staging connection closes. No transaction remains open.
        let locking: String =
            connection.query_row("pragma locking_mode=exclusive", [], |row| row.get(0))?;
        if !locking.eq_ignore_ascii_case("exclusive") {
            return Err(io::Error::other("fresh store could not obtain exclusive locking").into());
        }
        connection.execute_batch("begin exclusive; commit;")?;
        let mode: String = connection.query_row("pragma journal_mode=wal", [], |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(io::Error::other("fresh store could not enable WAL").into());
        }
    }
    Ok((file, connection))
}

#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum FreshSchemaError {
    BeforePublication,
    AlreadyExists,
    PublishedDurabilityUnconfirmed,
}

/// A missing destination is proved only by lstat's NotFound. A dangling
/// link or inaccessible entry is not permission to initialize a new store.
#[cfg(unix)]
fn require_missing_target(target: &Path) -> Result<(), FreshSchemaError> {
    match fs::symlink_metadata(target) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(FreshSchemaError::AlreadyExists),
        Err(_) => Err(FreshSchemaError::BeforePublication),
    }
}

#[cfg(unix)]
fn sidecars_absent(database: &Path) -> bool {
    ["guard.db-wal", "guard.db-shm", "guard.db-journal"]
        .into_iter()
        .all(|name| {
            matches!(
                fs::symlink_metadata(database.with_file_name(name)),
                Err(error) if error.kind() == io::ErrorKind::NotFound
            )
        })
}

/// Under the caller's existing migration lock, publish only a missing default store.
/// Never replace a file or symlink, and never retry a publication with unknown durability.
#[cfg(unix)]
pub(super) fn publish_fresh(home: &Path, staged: &Path) -> Result<(), FreshSchemaError> {
    publish_fresh_with(home, staged, |_| {})
}

#[cfg(unix)]
fn publish_fresh_with(
    home: &Path,
    staged: &Path,
    after_link: impl FnOnce(&Path),
) -> Result<(), FreshSchemaError> {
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
    require_missing_target(&target)?;
    if !sidecars_absent(&path) || !sidecars_absent(&target) {
        return Err(BeforePublication);
    }
    let (file, connection) =
        build_private(&path, StageSchema::DefaultFresh).map_err(|_| BeforePublication)?;
    file.sync_all().map_err(|_| BeforePublication)?;
    let same_file = |candidate: &Path| -> bool {
        use std::os::unix::fs::MetadataExt;
        let Ok(original) = file.metadata() else {
            return false;
        };
        let Ok(current) = fs::symlink_metadata(candidate) else {
            return false;
        };
        current.is_file() && original.dev() == current.dev() && original.ino() == current.ino()
    };
    if !same_file(&path) {
        return Err(BeforePublication);
    }
    // Neither side of the publication may hold another SQLite generation.
    // Recheck the destination after staging, immediately before linking.
    require_missing_target(&target)?;
    if !sidecars_absent(&path) || !sidecars_absent(&target) {
        return Err(BeforePublication);
    }
    match fs::hard_link(&path, &target) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Err(AlreadyExists),
        Err(_) => return Err(BeforePublication),
    }
    after_link(&target);
    directory
        .sync_all()
        .map_err(|_| PublishedDurabilityUnconfirmed)?;
    if !same_file(&target) || !sidecars_absent(&target) {
        // Publication may already be visible; never remove it or retry.
        return Err(PublishedDurabilityUnconfirmed);
    }
    connection
        .close()
        .map_err(|_| PublishedDurabilityUnconfirmed)?;
    file.sync_all()
        .map_err(|_| PublishedDurabilityUnconfirmed)?;
    Ok(())
}

#[cfg(all(test, unix))]
mod fresh_tests {
    use super::*;

    #[test]
    fn fresh_publish_excludes_readers_until_sidecar_free_commit() {
        use std::time::Duration;

        let temporary = tempfile::tempdir().unwrap();
        let home = temporary.path().canonicalize().unwrap();
        let stage = home.join("sqlite-recovery-reader");
        fs::create_dir(&stage).unwrap();
        publish_fresh_with(&home, &stage.join("guard.db"), |target| {
            let reader = Connection::open_with_flags(
                target,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .unwrap();
            reader.busy_timeout(Duration::ZERO).unwrap();
            let error = reader
                .query_row("select count(*) from schema_migrations", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap_err();
            assert!(matches!(
                error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
            ));
            assert!(sidecars_absent(target));
        })
        .unwrap();
        let db = Connection::open(home.join("guard.db")).unwrap();
        assert!(
            db.query_row("select count(*) from schema_migrations", [], |row| row
                .get::<_, i64>(0))
                .unwrap()
                > 0
        );
        assert_eq!(
            db.query_row("pragma journal_mode", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "wal"
        );
    }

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
    fn fresh_publish_refuses_an_orphaned_real_wal_without_touching_it() {
        let temporary = tempfile::tempdir().unwrap();
        let home = temporary.path().canonicalize().unwrap();
        let source = tempfile::tempdir().unwrap();
        let old = source.path().join("guard.db");
        let old_connection = Connection::open(&old).unwrap();
        old_connection
            .execute_batch(
                "pragma journal_mode=wal; pragma wal_autocheckpoint=0; \
                 create table old_store_sentinel(value text); \
                 insert into old_store_sentinel values ('synthetic-old-generation');",
            )
            .unwrap();
        // Copy only the real committed WAL while its source connection keeps
        // it live. The destination has no main database.
        let old_wal = fs::read(old.with_file_name("guard.db-wal")).unwrap();
        assert!(old_wal.len() > 32);
        let orphan = home.join("guard.db-wal");
        fs::write(&orphan, &old_wal).unwrap();
        let stage = home.join("sqlite-recovery-orphan");
        fs::create_dir(&stage).unwrap();
        assert_eq!(
            publish_fresh(&home, &stage.join("guard.db")),
            Err(FreshSchemaError::BeforePublication)
        );
        assert!(!home.join("guard.db").exists());
        assert!(!stage.join("guard.db").exists());
        assert_eq!(fs::read(&orphan).unwrap(), old_wal);
        assert_eq!(
            old_connection
                .query_row("select value from old_store_sentinel", [], |row| row
                    .get::<_, String>(0))
                .unwrap(),
            "synthetic-old-generation"
        );

        // A genuinely missing, sidecar-free destination still initializes.
        let clean = tempfile::tempdir().unwrap();
        let clean_home = clean.path().canonicalize().unwrap();
        let stage = clean_home.join("sqlite-recovery-clean");
        fs::create_dir(&stage).unwrap();
        publish_fresh(&clean_home, &stage.join("guard.db")).unwrap();
        let connection = Connection::open(clean_home.join("guard.db")).unwrap();
        assert!(!connection
            .prepare("select 1 from sqlite_master where name='old_store_sentinel'")
            .unwrap()
            .exists([])
            .unwrap());
        assert!(connection
            .prepare("select version from local_cli_schema_migration")
            .is_ok());
    }

    #[test]
    fn fresh_publish_refuses_every_destination_sidecar_entry() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        for name in ["guard.db-wal", "guard.db-shm", "guard.db-journal"] {
            for dangling in [false, true] {
                let temporary = tempfile::tempdir().unwrap();
                let home = temporary.path().canonicalize().unwrap();
                let sidecar = home.join(name);
                if dangling {
                    symlink(home.join("absent"), &sidecar).unwrap();
                } else {
                    fs::write(&sidecar, b"synthetic stale bytes").unwrap();
                    fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o000)).unwrap();
                }
                let stage = home.join("sqlite-recovery-sidecar");
                fs::create_dir(&stage).unwrap();
                assert_eq!(
                    publish_fresh(&home, &stage.join("guard.db")),
                    Err(FreshSchemaError::BeforePublication),
                    "{name}, dangling={dangling}"
                );
                assert!(!home.join("guard.db").exists());
                let metadata = fs::symlink_metadata(&sidecar).unwrap();
                assert_eq!(metadata.file_type().is_symlink(), dangling);
                if !dangling {
                    assert_eq!(metadata.permissions().mode() & 0o777, 0);
                }
            }
        }
    }

    #[test]
    fn fresh_publish_does_not_open_an_orphaned_staging_sidecar() {
        let temporary = tempfile::tempdir().unwrap();
        let home = temporary.path().canonicalize().unwrap();
        let stage = home.join("sqlite-recovery-stale-stage");
        fs::create_dir(&stage).unwrap();
        let sidecar = stage.join("guard.db-wal");
        fs::write(&sidecar, b"synthetic staging sidecar").unwrap();
        assert_eq!(
            publish_fresh(&home, &stage.join("guard.db")),
            Err(FreshSchemaError::BeforePublication)
        );
        assert!(!home.join("guard.db").exists());
        assert!(!stage.join("guard.db").exists());
        assert_eq!(fs::read(sidecar).unwrap(), b"synthetic staging sidecar");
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
        let journal: String = db
            .query_row("pragma journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(journal, "wal");
        let version: i64 = db
            .query_row(
                "select version from local_cli_schema_migration where singleton = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(version, 14);
        assert!(!db
            .prepare("pragma foreign_key_check")
            .unwrap()
            .exists([])
            .unwrap());
        let hook_ddl: String = db
            .query_row(
                "select sql from sqlite_schema where name = 'native_hook_decision_receipts'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(hook_ddl.contains("\n      \n      recorded_at text not null"));
        db.execute_batch("CREATE TABLE private_migration_test_sentinel (value INTEGER);")
            .unwrap();
        assert_eq!(
            publish_fresh(&home, &prepare("sqlite-recovery-second")),
            Err(FreshSchemaError::AlreadyExists)
        );
        assert!(db
            .prepare("select value from private_migration_test_sentinel")
            .is_ok());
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

    let request: Request =
        serde_json::from_slice(bytes).map_err(|_| "invalid fresh store request")?;
    let digest = format!("{:x}", Sha256::digest(SCHEMA.as_bytes()));
    if request.schema != "guard-sqlite-store-fresh-init-request.v1"
        || request.schema_sha256 != digest
        || request.request_id.len() != 32
        || !request
            .request_id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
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
