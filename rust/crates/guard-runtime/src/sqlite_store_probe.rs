//! `sqlite-store-probe --stdin`: prove a Guard store unusable before
//! destructive recovery, and move a quarantined store back when it still
//! passes integrity (`sqlite_store_probe_detail` and
//! `restore_readable_sqlite_store` in `guard/sqlite_recovery.py` before they
//! moved here).
//!
//! A store is proven unusable only when two read-only `quick_check` probes
//! report corruption, the Guard home still accepts a fresh SQLite write in
//! between, and the store, WAL and shared-memory files keep one identity
//! across every probe. A transient I/O failure or a replaced file is never
//! proof.
//!
//! The caller classifies the original error and sends the remaining
//! connection budget of its storage operation; each probe waits at most that
//! long for a lock.

use std::ffi::c_int;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::types::Value as SqlValue;
use rusqlite::{ffi, Connection, OpenFlags, OptionalExtension};
use serde::Deserialize;
use serde_json::json;

const COMMAND: &str = "sqlite-store-probe";
const SCHEMA: &str = "sqlite-store-probe.v1";
const MAX_REQUEST_BYTES: u64 = 64 * 1024;
const PROBE_WAIT: Duration = Duration::from_secs(1);
const WRITE_PROBE_WAIT: Duration = Duration::from_millis(100);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    /// `detail` revalidates `path`; `restore` moves `quarantined` to `path`.
    op: String,
    path: String,
    #[serde(default)]
    guard_home: Option<String>,
    #[serde(default)]
    quarantined: Option<String>,
    #[serde(default)]
    quarantine_id: Option<String>,
    #[serde(default)]
    staged: Option<String>,
    #[serde(default)]
    recovery_facts: Option<crate::store_quarantine_forensics::Facts>,
    #[serde(default)]
    expected_stamp: Option<[i128; 4]>,
    #[serde(default)]
    evidence_recovery: Option<EvidenceRecovery>,
    /// The remaining connection budget of the caller's storage operation.
    wait_seconds: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceRecovery {
    code: String,
    store_key: Option<String>,
    accept_healthy: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Fatal,
    Healthy,
    Io,
    Unknown,
}

impl State {
    fn as_str(self) -> &'static str {
        match self {
            Self::Fatal => "fatal",
            Self::Healthy => "healthy",
            Self::Io => "io",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Detail {
    proven_unusable: bool,
    first_state: State,
    second_state: Option<State>,
    guard_home_accepts_write: Option<bool>,
    identity_stable: bool,
}

/// `(st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns)` of one file.
type Stamp = [i128; 5];

pub(crate) fn is_command(command: &str) -> bool {
    command == COMMAND
}

pub(crate) fn run_command(reader: impl Read) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "sqlite_store_probe_request_unreadable".to_owned())?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err("sqlite_store_probe_request_too_large".to_owned());
    }
    let invalid = || "sqlite_store_probe_request_invalid".to_owned();
    let request: Request = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    let wait = Duration::try_from_secs_f64(request.wait_seconds)
        .ok()
        .filter(|wait| !wait.is_zero())
        .ok_or_else(invalid)?;
    let path = absolute(&request.path).ok_or_else(invalid)?;
    if request.schema != SCHEMA {
        return Err(invalid());
    }
    let answer = match (
        request.op.as_str(),
        request.guard_home,
        request.quarantined,
        request.quarantine_id,
        request.staged,
        request.recovery_facts,
        request.expected_stamp,
        request.evidence_recovery,
    ) {
        ("detail", Some(guard_home), None, None, None, None, None, None) => {
            let guard_home = absolute(&guard_home).ok_or_else(invalid)?;
            let deadline = Instant::now().checked_add(wait).ok_or_else(invalid)?;
            let detail = recovery_detail(&path, &guard_home, deadline);
            json!({
                "proven_unusable": detail.proven_unusable,
                "first_state": detail.first_state.as_str(),
                "second_state": detail.second_state.map(State::as_str),
                "guard_home_accepts_write": detail.guard_home_accepts_write,
                "identity_stable": detail.identity_stable,
            })
        }
        ("restore", None, Some(quarantined), None, None, None, None, None) => {
            let quarantined = absolute(&quarantined).ok_or_else(invalid)?;
            json!({"restored": restore(&path, &quarantined, PROBE_WAIT.min(wait))})
        }
        (
            "quarantine",
            Some(guard_home),
            None,
            Some(quarantine_id),
            Some(staged),
            recovery_facts,
            expected_stamp,
            None,
        ) => {
            let guard_home = absolute(&guard_home).ok_or_else(invalid)?;
            let staged = absolute(&staged).ok_or_else(invalid)?;
            if path != guard_home.join("guard.db") {
                return Err(invalid());
            }
            quarantine::quarantine(
                &guard_home,
                &quarantine_id,
                &staged,
                recovery_facts,
                expected_stamp.map(quarantine::ExpectedStore::Stamp),
                wait,
            )?
            .reply
        }
        (
            "quarantine_fresh",
            Some(guard_home),
            None,
            Some(quarantine_id),
            Some(staged),
            recovery_facts,
            Some(expected_stamp),
            None,
        ) => {
            let guard_home = absolute(&guard_home).ok_or_else(invalid)?;
            let staged = absolute(&staged).ok_or_else(invalid)?;
            if path != guard_home.join("guard.db")
                || !crate::store_quarantine_forensics::quarantine_id_is_valid(&quarantine_id)
            {
                return Err(invalid());
            }
            let deadline = Instant::now().checked_add(wait).ok_or_else(invalid)?;
            recovery_schema::stage(&guard_home, &staged)?;
            quarantine::quarantine(
                &guard_home,
                &quarantine_id,
                &staged,
                recovery_facts,
                Some(quarantine::ExpectedStore::Stamp(expected_stamp)),
                deadline.saturating_duration_since(Instant::now()),
            )?
            .reply
        }
        ("resume_recovery", Some(guard_home), None, None, None, None, None, None) => {
            let guard_home = absolute(&guard_home).ok_or_else(invalid)?;
            if path != guard_home.join("guard.db") {
                return Err(invalid());
            }
            let deadline = Instant::now().checked_add(wait).ok_or_else(invalid)?;
            quarantine::resume(&guard_home, deadline)?.reply
        }
        ("recover_evidence", Some(guard_home), None, None, staged, None, None, Some(notice)) => {
            let guard_home = absolute(&guard_home).ok_or_else(invalid)?;
            if path != guard_home.join("guard.db") {
                return Err(invalid());
            }
            let staged = staged
                .as_deref()
                .map(|path| {
                    let path = absolute(path).ok_or_else(invalid)?;
                    recovery_schema::validate_staging_path(&guard_home, &path)
                        .ok_or_else(invalid)?;
                    Ok::<_, String>(path)
                })
                .transpose()?;
            let deadline = Instant::now().checked_add(wait).ok_or_else(invalid)?;
            evidence_recovery::recover_legacy_notice(
                &guard_home,
                &notice.code,
                notice.store_key.as_deref(),
                notice.accept_healthy,
                deadline,
                staged.as_deref(),
            )
            .unwrap_or_else(|| json!({"status": "unverified"}))
        }
        _ => return Err(invalid()),
    };
    serde_json::to_vec(&answer).map_err(|_| "sqlite_store_probe_response_unencodable".to_owned())
}

fn absolute(path: &str) -> Option<PathBuf> {
    let path = PathBuf::from(path);
    path.is_absolute().then_some(path)
}

fn recovery_detail(path: &Path, home: &Path, deadline: Instant) -> Detail {
    let mut proof = detail(
        path,
        |path| bounded_probe(path, deadline, PROBE_WAIT),
        || {
            let wait = WRITE_PROBE_WAIT.min(deadline.saturating_duration_since(Instant::now()));
            !wait.is_zero() && guard_home_accepts_write(home, wait)
        },
    );
    if Instant::now() >= deadline {
        proof.proven_unusable = false;
    }
    proof
}

/// Probes twice around a write check, refusing proof once any file changes.
fn detail(
    path: &Path,
    mut probe: impl FnMut(&Path) -> State,
    accepts_write: impl FnOnce() -> bool,
) -> Detail {
    let initial = identity(path);
    let first_state = probe(path);
    let confirmed = identity(path);
    let unproven = |identity_stable, accepts_write| Detail {
        proven_unusable: false,
        first_state,
        second_state: None,
        guard_home_accepts_write: accepts_write,
        identity_stable,
    };
    if initial != confirmed || first_state != State::Fatal {
        return unproven(initial == confirmed, None);
    }
    if !accepts_write() {
        return unproven(true, Some(false));
    }
    let second_state = probe(path);
    let identity_stable = confirmed == identity(path);
    Detail {
        proven_unusable: second_state == State::Fatal && identity_stable,
        first_state,
        second_state: Some(second_state),
        guard_home_accepts_write: Some(true),
        identity_stable,
    }
}

fn quick_check(connection: &Connection) -> rusqlite::Result<Option<SqlValue>> {
    connection
        .query_row("pragma quick_check", [], |row| row.get::<_, SqlValue>(0))
        .optional()
}

fn probe_state(result: rusqlite::Result<Option<SqlValue>>) -> State {
    match result {
        Ok(Some(SqlValue::Text(text))) if text == "ok" => State::Healthy,
        Ok(_) => State::Fatal,
        Err(rusqlite::Error::SqliteFailure(failure, _)) => classify(failure.extended_code),
        Err(_) => State::Unknown,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ObservedStoreHealth {
    Healthy,
    Corrupt,
    Unknown,
}

/// One read-only check of the current store under the caller's exclusive
/// storage gate. This cannot prove a store unusable or authorize repair.
pub(crate) fn observe_store_health(path: &Path, deadline: Instant) -> ObservedStoreHealth {
    let Some(before) = usable_identity(path) else {
        return ObservedStoreHealth::Unknown;
    };
    let state = bounded_probe(path, deadline, Duration::ZERO);
    let Some(after) = usable_identity(path) else {
        return ObservedStoreHealth::Unknown;
    };
    if Instant::now() >= deadline {
        return ObservedStoreHealth::Unknown;
    }
    match state {
        State::Healthy if before == after || initialized_empty_wal(&before, &after) => {
            ObservedStoreHealth::Healthy
        }
        State::Fatal if before == after => ObservedStoreHealth::Corrupt,
        _ => ObservedStoreHealth::Unknown,
    }
}

/// The first read of a closed WAL database can initialize an empty WAL and
/// its shared-memory index. Existing files must retain their identities.
fn initialized_empty_wal(
    before: &[Option<ReadIdentity>; 4],
    after: &[Option<ReadIdentity>; 4],
) -> bool {
    let [database, wal, shared_memory, journal] = before;
    let [new_database, new_wal, new_shared_memory, new_journal] = after;
    database == new_database
        && journal == new_journal
        && wal.is_none()
        && shared_memory.is_none()
        && new_wal
            .as_ref()
            .is_some_and(|identity| identity.stamp[2] == 0)
        && new_shared_memory.is_some()
}

fn bounded_probe(path: &Path, deadline: Instant, wait: Duration) -> State {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return State::Unknown;
    }
    let Some(path) = canonical_parent_path(path) else {
        return State::Unknown;
    };
    probe_state(
        Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .and_then(|mut connection| {
            connection
                .busy_timeout(wait.min(deadline.saturating_duration_since(Instant::now())))?;
            connection.progress_handler(1_000, Some(move || Instant::now() >= deadline))?;
            quick_check(&connection)
        }),
    )
}

fn canonical_parent_path(path: &Path) -> Option<PathBuf> {
    // SQLite's no-follow flag also rejects symlinks in parent directories.
    // Resolve the containing directory first and keep its final leaf intact.
    Some(path.parent()?.canonicalize().ok()?.join(path.file_name()?))
}

#[derive(PartialEq, Eq)]
struct ReadIdentity {
    stamp: Stamp,
    #[cfg(windows)]
    file_id: guard_runtime_windows_process::FileId,
}

fn usable_identity(path: &Path) -> Option<[Option<ReadIdentity>; 4]> {
    let database = regular_identity(path)??;
    // SQLite can update the WAL index in place even during a read-only open.
    // Keep its filesystem identity and presence, but compare content stamps
    // only on the database and WAL, which the read-only probe cannot change.
    let shared_memory = regular_identity(&suffixed(path, "-shm"))?.map(|mut identity| {
        identity.stamp[2..].fill(0);
        identity
    });
    Some([
        Some(database),
        regular_identity(&suffixed(path, "-wal"))?,
        shared_memory,
        regular_identity(&suffixed(path, "-journal"))?,
    ])
}

/// Distinguish absent sidecars from unreadable or unsuitable files.
fn regular_identity(path: &Path) -> Option<Option<ReadIdentity>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(None),
        _ => return None,
    };
    #[cfg(windows)]
    let (file_id, _) = guard_runtime_windows_process::regular_file_id(path, false).ok()?;
    Some(Some(ReadIdentity {
        stamp: stamp_metadata(&metadata),
        #[cfg(windows)]
        file_id,
    }))
}

/// Routes on the primary code an extended code keeps in its low byte.
fn classify(extended_code: c_int) -> State {
    match extended_code & 0xFF {
        ffi::SQLITE_CORRUPT | ffi::SQLITE_NOTADB => State::Fatal,
        ffi::SQLITE_IOERR => State::Io,
        _ => State::Unknown,
    }
}

/// Whether a fresh database in the Guard home takes a write, so a failing
/// disk or full volume is never mistaken for a corrupt store.
fn guard_home_accepts_write(guard_home: &Path, wait: Duration) -> bool {
    let mut nonce = [0_u8; 16];
    if getrandom::fill(&mut nonce).is_err() {
        return false;
    }
    let probe = guard_home.join(format!("storage-probe-{}.db", hex::encode(nonce)));
    let written = write_probe(&probe, wait).is_ok() && probe.is_file();
    let _ = fs::remove_file(&probe);
    written
}

fn write_probe(path: &Path, wait: Duration) -> rusqlite::Result<()> {
    let connection = Connection::open(path)?;
    connection.busy_timeout(wait)?;
    connection.execute_batch(
        "begin; create table probe (value integer); insert into probe values (1); commit;",
    )
}

/// Moves a quarantined store and its sidecars back when the store still
/// passes `quick_check`, undoing every move when one fails. The store moves
/// last, so a helper stopped part way never leaves it beside a missing WAL;
/// the caller finds the split sidecars still quarantined beside it.
fn restore(destination: &Path, quarantined: &Path, wait: Duration) -> bool {
    let Some(deadline) = Instant::now().checked_add(wait) else {
        return false;
    };
    if fs::symlink_metadata(destination).is_ok()
        || bounded_probe(quarantined, deadline, wait) != State::Healthy
        || Instant::now() >= deadline
    {
        return false;
    }
    quarantine::planned_moves(quarantined, destination)
        .and_then(|moves| quarantine::move_store(&moves))
        .is_ok()
}

fn identity(path: &Path) -> [Option<Stamp>; 4] {
    [
        stamp(path),
        stamp(&suffixed(path, "-wal")),
        stamp(&suffixed(path, "-shm")),
        stamp(&suffixed(path, "-journal")),
    ]
}

fn stamp(path: &Path) -> Option<Stamp> {
    fs::metadata(path).ok().as_ref().map(stamp_metadata)
}

fn stamp_metadata(metadata: &fs::Metadata) -> Stamp {
    let nanos = |time: std::io::Result<SystemTime>| {
        let magnitude =
            |duration: Duration| i128::try_from(duration.as_nanos()).unwrap_or(i128::MAX);
        time.map_or(0, |time| match time.duration_since(UNIX_EPOCH) {
            Ok(since) => magnitude(since),
            Err(before) => -magnitude(before.duration()),
        })
    };
    // Windows reports its creation time as `st_ctime`.
    let stamp = [
        0,
        0,
        i128::from(metadata.len()),
        nanos(metadata.modified()),
        nanos(metadata.created()),
    ];
    #[cfg(unix)]
    let stamp = {
        use std::os::unix::fs::MetadataExt;
        [
            i128::from(metadata.dev()),
            i128::from(metadata.ino()),
            stamp[2],
            stamp[3],
            i128::from(metadata.ctime()) * 1_000_000_000 + i128::from(metadata.ctime_nsec()),
        ]
    };
    stamp
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut text = path.as_os_str().to_owned();
    text.push(suffix);
    PathBuf::from(text)
}

#[cfg(test)]
#[path = "sqlite_store_probe_tests.rs"]
mod tests;

#[path = "sqlite_store_evidence_recovery.rs"]
mod evidence_recovery;
#[path = "sqlite_store_quarantine.rs"]
mod quarantine;
#[path = "sqlite_store_recovery_receipt.rs"]
mod recovery_receipt;
pub(crate) use evidence_recovery::{
    proves_store_health, recover_evidence_store, recover_evidence_store_identity,
    refreshed_corrupt_store_key, start_evidence_store_recovery, RecoveredStore,
};
pub(crate) use quarantine::file_key as evidence_store_key;
#[path = "sqlite_store_recovery_schema.rs"]
mod recovery_schema;
