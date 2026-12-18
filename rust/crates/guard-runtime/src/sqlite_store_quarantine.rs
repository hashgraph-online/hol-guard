//! Quarantine an unusable Guard store under the native exclusive storage gate.

use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{
    bounded_probe, canonical_parent_path, observe_store_health, recovery_detail, regular_identity,
    suffixed, usable_identity, Connection, ObservedStoreHealth, OpenFlags, ReadIdentity, State,
};
use crate::hook_evidence_store_gate::{
    hold_recovery_storage_gate, open_storage_file, try_recovery_storage_gate,
    QUARANTINE_PENDING_FILE as PENDING_FILE,
};
use crate::sqlite_store_salvage::salvage_recovery_state;
use crate::store_quarantine_forensics::{
    finish_native_recovery, quarantine_id_is_valid, record_native_recovery, Facts,
};

const SIDECARS: [&str; 3] = ["-wal", "-shm", "-journal"];
const SIDECARS_AND_STORE: [&str; 4] = [SIDECARS[0], SIDECARS[1], SIDECARS[2], ""];
const REPLACEMENT_FILE: &str = "guard.db.recovery-replacement";
const PLAN_LIMIT: u64 = 4096;
const PLAN_VERSION: u8 = 1;

pub(super) struct RecoveryOutcome {
    pub(super) reply: Value,
    pub(super) verified_key: Option<String>,
}

impl RecoveryOutcome {
    fn status(status: &str) -> Self {
        Self {
            reply: json!({"status": status}),
            verified_key: None,
        }
    }
}

pub(super) fn resume(guard_home: &Path, deadline: Instant) -> Result<RecoveryOutcome, String> {
    let Ok(_gate) = try_recovery_storage_gate(guard_home) else {
        return Ok(RecoveryOutcome::status("gate_unavailable"));
    };
    let source = guard_home.join("guard.db");
    match reconcile(guard_home, deadline)
        .map_err(|_| "sqlite_store_quarantine_reconcile_failed".to_owned())?
    {
        Reconciled::Installed(plan) => Ok(installed(&plan)),
        Reconciled::Quarantined(plan) => install(guard_home, &source, plan, deadline),
        Reconciled::AwaitingValidation => Ok(RecoveryOutcome::status("unproven")),
        Reconciled::Ready => Ok(RecoveryOutcome::status("ready")),
    }
}

pub(super) fn quarantine(
    guard_home: &Path,
    quarantine_id: &str,
    staged: &Path,
    recovery_facts: Option<Facts>,
    expected_store: Option<ExpectedStore<'_>>,
    wait: Duration,
) -> Result<RecoveryOutcome, String> {
    if !quarantine_id_is_valid(quarantine_id) {
        return Err("sqlite_store_quarantine_invalid_id".to_owned());
    }
    let deadline = Instant::now()
        .checked_add(wait)
        .ok_or_else(|| "sqlite_store_quarantine_invalid_budget".to_owned())?;
    let Ok(_gate) = hold_recovery_storage_gate(guard_home, deadline) else {
        return Ok(RecoveryOutcome::status("gate_unavailable"));
    };
    let source = guard_home.join("guard.db");
    let target = guard_home.join(format!("guard.db.corrupt-{quarantine_id}"));
    let interrupted = reconcile(guard_home, deadline)
        .map_err(|_| "sqlite_store_quarantine_reconcile_failed".to_owned())?;
    match interrupted {
        Reconciled::Installed(previous) => return Ok(installed(&previous)),
        Reconciled::Quarantined(plan) => return install(guard_home, &source, plan, deadline),
        Reconciled::AwaitingValidation => return Ok(RecoveryOutcome::status("unproven")),
        Reconciled::Ready => {}
    }
    if Instant::now() >= deadline {
        return Ok(RecoveryOutcome::status("unproven"));
    }
    let matches_expected = |identity: &ReadIdentity| match &expected_store {
        Some(ExpectedStore::Stamp(stamp)) => identity.stamp[..4] == *stamp,
        Some(ExpectedStore::Key(key)) => file_key_for(identity) == *key,
        None => true,
    };
    if expected_store.is_some()
        && !regular_identity(&source)
            .flatten()
            .as_ref()
            .is_some_and(matches_expected)
    {
        return Ok(RecoveryOutcome::status("changed"));
    }
    if prepared_replacement(guard_home, staged, deadline).is_none() {
        return Ok(RecoveryOutcome::status("replacement_unavailable"));
    }
    planned_moves(&source, &target)
        .map_err(|_| "sqlite_store_quarantine_preflight_failed".to_owned())?;
    let identity = usable_identity(&source);
    if expected_store.is_some()
        && !identity
            .as_ref()
            .and_then(|files| files[0].as_ref())
            .is_some_and(matches_expected)
    {
        return Ok(RecoveryOutcome::status("changed"));
    }
    let proof = recovery_detail(&source, guard_home, deadline);
    if !proof.proven_unusable {
        // A read-only WAL probe can create empty sidecars. Confirm health with
        // those files in place without weakening the proof required to move anything.
        if proof.second_state.unwrap_or(proof.first_state) == State::Healthy
            && Instant::now() < deadline
            && (proof.identity_stable
                || (identity
                    .as_ref()
                    .and_then(|files| files[0].as_ref())
                    .is_some_and(|primary| {
                        regular_identity(&source).flatten().as_ref() == Some(primary)
                    })
                    && observe_store_health(&source, deadline) == ObservedStoreHealth::Healthy))
        {
            return Ok(RecoveryOutcome {
                reply: json!({"status": "healthy"}),
                verified_key: identity
                    .as_ref()
                    .and_then(|files| files[0].as_ref())
                    .map(file_key_for),
            });
        }
        return Ok(RecoveryOutcome::status("unproven"));
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    let salvage_deadline = deadline - (remaining / 2).min(Duration::from_secs(2));
    let salvage = salvage_recovery_state(&source, staged, Some(salvage_deadline));
    let Some(replacement) = publishable_replacement(guard_home, staged, deadline) else {
        return Ok(RecoveryOutcome::status("replacement_unavailable"));
    };
    let moves = planned_moves(&source, &target)
        .map_err(|_| "sqlite_store_quarantine_preflight_failed".to_owned())?;
    let mut plan = MovePlan::from_source(&source, quarantine_id)
        .map_err(|_| "sqlite_store_quarantine_preflight_failed".to_owned())?;
    if identity.is_none() || identity != usable_identity(&source) || Instant::now() >= deadline {
        return Ok(RecoveryOutcome::status("unproven"));
    }
    plan.replacement = Some(replacement);
    plan.salvage = salvage;
    let saved_replacement = guard_home.join(REPLACEMENT_FILE);
    if !matches!(file_key(&saved_replacement), Ok(None)) {
        return Err("sqlite_store_quarantine_stage_conflict".to_owned());
    }
    if let Some(facts) = recovery_facts {
        let probe = serde_json::Map::from_iter([
            ("first_state".to_owned(), json!(proof.first_state.as_str())),
            (
                "second_state".to_owned(),
                json!(proof.second_state.map(State::as_str)),
            ),
            (
                "guard_home_accepts_write".to_owned(),
                json!(proof.guard_home_accepts_write),
            ),
            ("identity_stable".to_owned(), json!(proof.identity_stable)),
        ]);
        plan.forensics_initial_failed =
            record_native_recovery(guard_home, quarantine_id, facts, probe).is_err();
    }
    plan.publish(guard_home)
        .map_err(|_| "sqlite_store_quarantine_journal_failed".to_owned())?;
    if file_key(staged).ok().flatten() != plan.replacement {
        return Err("sqlite_store_quarantine_replacement_changed".to_owned());
    }
    rename_no_replace(staged, &saved_replacement)
        .and_then(|()| sync_directory(guard_home))
        .map_err(|_| "sqlite_store_quarantine_stage_failed".to_owned())?;
    move_store(&moves).map_err(|_| "sqlite_store_quarantine_move_failed".to_owned())?;
    install(guard_home, &source, plan, deadline)
}

fn publishable_replacement(home: &Path, staged: &Path, deadline: Instant) -> Option<String> {
    prepared_replacement(home, staged, deadline)?;
    let connection = Connection::open_with_flags(
        canonical_parent_path(staged)?,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .ok()?;
    connection.busy_timeout(Duration::ZERO).ok()?;
    // Publish without WAL so even readers that do not use the gate cannot
    // create active sidecars while reconciliation still owns the file.
    if connection
        .query_row("pragma journal_mode=DELETE", [], |row| {
            row.get::<_, String>(0)
        })
        .ok()?
        != "delete"
    {
        return None;
    }
    connection.close().ok()?;
    if SIDECARS
        .iter()
        .any(|suffix| !matches!(file_key(&suffixed(staged, suffix)), Ok(None)))
        || Instant::now() >= deadline
    {
        return None;
    }
    open_storage_file(staged, false).ok()?.sync_all().ok()?;
    file_key(staged).ok()?
}

fn prepared_replacement(home: &Path, staged: &Path, deadline: Instant) -> Option<String> {
    super::recovery_schema::validate_staging_path(home, staged)?;
    let key = file_key(staged).ok()??;
    if bounded_probe(staged, deadline, Duration::ZERO) != State::Healthy
        || Instant::now() >= deadline
        || file_key(staged).ok()?.as_ref() != Some(&key)
        || SIDECARS
            .iter()
            .any(|suffix| !matches!(file_key(&suffixed(staged, suffix)), Ok(None)))
    {
        return None;
    }
    open_storage_file(staged, false).ok()?.sync_all().ok()?;
    Some(key)
}

fn install(
    home: &Path,
    source: &Path,
    mut plan: MovePlan,
    deadline: Instant,
) -> Result<RecoveryOutcome, String> {
    let journal_error = |_| "sqlite_store_quarantine_journal_failed".to_owned();
    sync_directory(home).map_err(journal_error)?;
    let staged = home.join(REPLACEMENT_FILE);
    if plan.replacement.is_none() || file_key(&staged).map_err(journal_error)? != plan.replacement {
        return Err("sqlite_store_quarantine_replacement_changed".to_owned());
    }
    rename_no_replace(&staged, source)
        .map_err(|_| "sqlite_store_quarantine_install_failed".to_owned())?;
    if finish_install(home, source, &mut plan, deadline).map_err(journal_error)? {
        Ok(installed(&plan))
    } else {
        Ok(RecoveryOutcome::status("unproven"))
    }
}

fn finish_install(
    home: &Path,
    source: &Path,
    plan: &mut MovePlan,
    deadline: Instant,
) -> io::Result<bool> {
    // Keep the identity-bound plan until this exact replacement opens and
    // passes SQLite's health check under the recovery gate. Retrying does
    // not need to stage a new database or move the original again.
    if bounded_probe(source, deadline, Duration::ZERO) != State::Healthy
        || Instant::now() >= deadline
        || file_key(source)? != plan.replacement
    {
        return Ok(false);
    }
    if let (Some(original), Some(replacement)) = (&plan.identities[3], &plan.replacement) {
        super::recovery_receipt::publish(home, &plan.quarantine_id, original, replacement)?;
    }
    record_outcome(home, plan);
    finish_plan(home)?;
    plan.wal_enable_failed = enable_replacement_wal(source).is_none();
    Ok(true)
}

/// Only change the published file's identity after the plan is durably gone.
/// An unsuccessful mode change leaves a usable store in rollback-journal mode.
fn enable_replacement_wal(path: &Path) -> Option<()> {
    let connection = Connection::open_with_flags(
        canonical_parent_path(path)?,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .ok()?;
    connection.busy_timeout(Duration::ZERO).ok()?;
    let mode = connection
        .query_row("pragma journal_mode=WAL", [], |row| row.get::<_, String>(0))
        .ok()?;
    (mode == "wal").then_some(())
}

fn outcome(plan: &MovePlan) -> &'static str {
    if plan.salvage.0 || plan.salvage.1 {
        "reinitialized_salvaged"
    } else {
        "reinitialized"
    }
}

fn record_outcome(home: &Path, plan: &mut MovePlan) {
    let (cloud_review, local_cli) = plan.salvage;
    let salvage = serde_json::Map::from_iter([
        ("cloud_review".to_owned(), json!(cloud_review)),
        ("local_cli".to_owned(), json!(local_cli)),
    ]);
    plan.forensics_outcome_failed =
        finish_native_recovery(home, &plan.quarantine_id, outcome(plan), salvage).is_err();
}

fn installed(plan: &MovePlan) -> RecoveryOutcome {
    let (cloud_review, local_cli) = plan.salvage;
    let mut response = json!({
        "status": outcome(plan),
        "quarantine_id": plan.quarantine_id,
        "salvage": { "cloud_review": cloud_review, "local_cli": local_cli },
    });
    if plan.forensics_initial_failed || plan.forensics_outcome_failed {
        response["forensics_write_failed"] = json!(true);
    }
    if plan.wal_enable_failed {
        response["wal_enable_failed"] = json!(true);
    }
    RecoveryOutcome {
        reply: response,
        verified_key: plan.replacement.clone(),
    }
}

pub(super) fn planned_moves(source: &Path, target: &Path) -> io::Result<Vec<(PathBuf, PathBuf)>> {
    let mut moves = Vec::with_capacity(SIDECARS_AND_STORE.len());
    // Keep the database name in place until every regular sidecar has moved.
    for suffix in SIDECARS_AND_STORE {
        let source = suffixed(source, suffix);
        let target = suffixed(target, suffix);
        match fs::symlink_metadata(&target) {
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Ok(_) => return Err(ErrorKind::AlreadyExists.into()),
            Err(error) => return Err(error),
        }
        match fs::symlink_metadata(&source) {
            Ok(metadata) if metadata.is_file() => moves.push((source, target)),
            Err(error) if !suffix.is_empty() && error.kind() == ErrorKind::NotFound => {}
            Ok(_) => return Err(ErrorKind::InvalidData.into()),
            Err(error) => return Err(error),
        }
    }
    Ok(moves)
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MovePlan {
    version: u8,
    quarantine_id: String,
    identities: [Option<String>; SIDECARS_AND_STORE.len()],
    #[serde(default)]
    replacement: Option<String>,
    #[serde(default)]
    salvage: (bool, bool),
    #[serde(default)]
    forensics_initial_failed: bool,
    #[serde(skip)]
    forensics_outcome_failed: bool,
    #[serde(skip)]
    wal_enable_failed: bool,
}

impl MovePlan {
    fn from_source(source: &Path, quarantine_id: &str) -> io::Result<Self> {
        let [wal, shm, rollback, database] =
            SIDECARS_AND_STORE.map(|suffix| file_key(&suffixed(source, suffix)));
        let database = database?.ok_or(ErrorKind::NotFound)?;
        Ok(Self {
            version: PLAN_VERSION,
            quarantine_id: quarantine_id.to_owned(),
            identities: [wal?, shm?, rollback?, Some(database)],
            replacement: None,
            salvage: (false, false),
            forensics_initial_failed: false,
            forensics_outcome_failed: false,
            wal_enable_failed: false,
        })
    }

    fn publish(&self, home: &Path) -> io::Result<()> {
        let mut tempfile = tempfile::NamedTempFile::new_in(home)?;
        serde_json::to_writer(&mut tempfile, self)?;
        tempfile.flush()?;
        tempfile.as_file().sync_all()?;
        tempfile.persist_noclobber(home.join(PENDING_FILE))?;
        sync_directory(home)
    }
}

#[derive(Debug)]
enum Reconciled {
    Ready,
    Quarantined(MovePlan),
    Installed(MovePlan),
    AwaitingValidation,
}

/// Reconcile an interrupted move while the exclusive gate is held. A database
/// at the active name rolls its moved sidecars back. A database at the target
/// name commits the move only when every original sidecar is already there.
fn reconcile(home: &Path, deadline: Instant) -> io::Result<Reconciled> {
    let pending = match open_storage_file(&home.join(PENDING_FILE), false) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Reconciled::Ready),
        Err(error) => return Err(error),
    };
    let metadata = pending.metadata()?;
    if !metadata.is_file() || metadata.len() > PLAN_LIMIT {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::new();
    pending.take(PLAN_LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > PLAN_LIMIT {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut plan: MovePlan = serde_json::from_slice(&bytes)?;
    if plan.version != PLAN_VERSION
        || !quarantine_id_is_valid(&plan.quarantine_id)
        || plan.identities.last().is_none_or(Option::is_none)
    {
        return Err(ErrorKind::InvalidData.into());
    }
    let source = home.join("guard.db");
    let target = home.join(format!("guard.db.corrupt-{}", plan.quarantine_id));
    let mut moved = Vec::new();
    let mut still_active = 0;
    let mut installed = false;
    for (suffix, expected) in SIDECARS_AND_STORE.into_iter().zip(plan.identities.iter()) {
        let source = suffixed(&source, suffix);
        let target = suffixed(&target, suffix);
        match (file_key(&source)?, file_key(&target)?, expected.as_deref()) {
            (None, None, None) => {}
            (Some(active), None, Some(expected)) if active == expected => still_active += 1,
            (None, Some(saved), Some(expected)) if saved == expected => {
                moved.push((source, target))
            }
            (Some(active), Some(saved), Some(expected))
                if suffix.is_empty()
                    && saved == expected
                    && plan.replacement.as_ref() == Some(&active) =>
            {
                installed = true;
                moved.push((source, target));
            }
            _ => return Err(ErrorKind::InvalidData.into()),
        }
    }
    let committed = moved.last().is_some_and(|(path, _)| path == &source);
    if committed && still_active != 0 {
        return Err(ErrorKind::InvalidData.into());
    }
    if installed {
        if file_key(&home.join(REPLACEMENT_FILE))?.is_some() {
            return Err(ErrorKind::InvalidData.into());
        }
        return if finish_install(home, &source, &mut plan, deadline)? {
            Ok(Reconciled::Installed(plan))
        } else {
            Ok(Reconciled::AwaitingValidation)
        };
    }
    if committed {
        return Ok(Reconciled::Quarantined(plan));
    }
    for (source, target) in moved.iter().rev() {
        rename_no_replace(target, source)?;
    }
    let staged = home.join(REPLACEMENT_FILE);
    if let Some(key) = file_key(&staged)? {
        if plan.replacement.as_ref() != Some(&key) {
            return Err(ErrorKind::InvalidData.into());
        }
        fs::remove_file(staged)?;
    }
    finish_plan(home)?;
    Ok(Reconciled::Ready)
}

pub(super) enum ExpectedStore<'a> {
    Stamp([i128; 4]),
    Key(&'a str),
}

pub(crate) fn file_key(path: &Path) -> io::Result<Option<String>> {
    let identity = regular_identity(path).ok_or(ErrorKind::InvalidData)?;
    Ok(identity.as_ref().map(file_key_for))
}

fn file_key_for(identity: &ReadIdentity) -> String {
    #[cfg(windows)]
    let key = identity.file_id.to_hex();
    #[cfg(not(windows))]
    let key = format!("{}:{}", identity.stamp[0], identity.stamp[1]);
    // Renaming may change ctime. Size and mtime remain tied to the
    // bytes examined before the move.
    format!("{key}:{}:{}", identity.stamp[2], identity.stamp[3])
}

fn finish_plan(home: &Path) -> io::Result<()> {
    sync_directory(home)?;
    fs::remove_file(home.join(PENDING_FILE))?;
    sync_directory(home)
}

#[cfg(unix)]
fn sync_directory(home: &Path) -> io::Result<()> {
    fs::File::open(home)?.sync_all()
}

#[cfg(not(unix))]
fn sync_directory(_home: &Path) -> io::Result<()> {
    Ok(())
}

pub(super) fn move_store(moves: &[(PathBuf, PathBuf)]) -> io::Result<()> {
    for (index, (source, target)) in moves.iter().enumerate() {
        if let Err(error) = rename_no_replace(source, target) {
            let mut rollback_error = None;
            for (source, target) in moves[..index].iter().rev() {
                if let Err(error) = rename_no_replace(target, source) {
                    rollback_error.get_or_insert(error);
                }
            }
            return Err(rollback_error.unwrap_or(error));
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rename_no_replace(source: &Path, target: &Path) -> io::Result<()> {
    use rustix::fs::{renameat_with, RenameFlags, CWD};

    renameat_with(CWD, source, CWD, target, RenameFlags::NOREPLACE).map_err(Into::into)
}

#[cfg(windows)]
use guard_runtime_windows_process::rename_no_replace;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn rename_no_replace(_source: &Path, _target: &Path) -> io::Result<()> {
    Err(ErrorKind::Unsupported.into())
}

#[cfg(test)]
#[path = "sqlite_store_quarantine_tests.rs"]
mod tests;
