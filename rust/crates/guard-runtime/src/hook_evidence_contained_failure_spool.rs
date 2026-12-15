//! Contained-run failures the live resident did not take.
//!
//! The workspace sink records a failed contained run with the resident's
//! live evidence writer, within a short budget. On a loaded host that budget
//! runs out, the resident is still starting, or no writer runs for the home
//! yet, and the record used to be lost: the agent saw "could not record" and
//! the failure never reached the approval queue's diagnostics. The sink now
//! saves such a failure here, and the resident's writer records it the next
//! time it runs for the home.
//!
//! Only the names the `contained_run_failed` event carries are saved: the
//! harness, containment kind, reason code, exit code, and why authority was
//! unavailable. The contained call's hook payload never reaches disk outside
//! the evidence writer, so a saved failure records its event and not the
//! failed command activity.
//!
//! Each failure is one private file written by temporary-file rename, so a
//! drain never reads half of one. The directory is bounded, a drain takes a
//! bounded page, and a home is checked at most once per interval, so the
//! writer paths that drain it pay for one clock read in between.
//!
//! A drain never deletes a failure the writer has only queued: the writer's
//! queue is memory. It renames the file to a claim, and a later drain deletes
//! the claims once that same writer has settled everything it accepted with
//! no record dropped. Otherwise (a drop, or another writer) the claims are
//! saved again, as are claims a stopped resident left behind. Delivery is at
//! least once; every copy carries the failure's `failure_id`. A saved copy of
//! a failure the live writer took is held while that writer works, removed
//! once it settles with nothing dropped, and handed over after a drop.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use guard_command::hook_evidence_writer::{
    RuntimeHookEvidenceSettlement, RuntimeHookEvidenceWriter, CONTAINED_RUN_FAILED_EVENT,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::Diagnosis;
use crate::codex_hook_bridge_direct::STATE_DIRECTORY;

pub(crate) const SPOOL_DIRECTORY: &str = "contained-failures.v1";
const SPOOL_SUFFIX: &str = ".json";
/// A saved failure handed to the writer and not yet known to be stored.
const CLAIM_SUFFIX: &str = ".sent";
/// The most failure ids the live writer remembers taking.
const RECENT_IDS: usize = 512;
/// The most saved failures a home keeps. A sink that finds the directory full
/// reports the failure as unrecorded instead of growing it.
const MAX_SPOOLED: usize = 256;
/// The most saved failures one drain records.
const DRAIN_PAGE: usize = 32;
/// How often one home's directory is listed.
const DRAIN_INTERVAL: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SpooledFailure {
    pub(crate) occurred_at: String,
    pub(crate) harness: String,
    pub(crate) kind: String,
    pub(crate) reason_code: String,
    pub(crate) exit_code: i32,
    #[serde(default, skip_serializing_if = "Diagnosis::is_empty")]
    pub(crate) diagnosis: Diagnosis,
    /// Shared with the live attempt, so copies of one failure are one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) failure_id: Option<String>,
}

/// A record the sink saves for the resident's writer to turn into one guard
/// event. Contained-run failures and finished contained runs are both saved
/// this way, each in its own directory.
pub(crate) trait Spooled: Serialize + DeserializeOwned {
    /// The directory under the home's state directory.
    const DIRECTORY: &'static str;
    /// The guard event the writer records.
    const EVENT: &'static str;
    fn is_valid(&self) -> bool;
    fn event(&self) -> Map<String, Value>;
    fn occurred_at(&self) -> &str;
    /// How a drain reading `now` handles this record.
    fn handling(&self, now: RuntimeHookEvidenceSettlement) -> Handling;
    /// A fixed file name, without its suffix, for a record saved more than
    /// once: a later save replaces the earlier one. `None` names each save
    /// afresh.
    fn file_stem(&self) -> Option<String> {
        None
    }
}

#[cfg(test)]
fn spool_directory(guard_home: &Path) -> PathBuf {
    directory_of::<SpooledFailure>(guard_home)
}

fn directory_of<T: Spooled>(guard_home: &Path) -> PathBuf {
    guard_home.join(STATE_DIRECTORY).join(T::DIRECTORY)
}

/// Save `failure` for the resident's writer. False when it was not saved.
pub(crate) fn spool(guard_home: &Path, failure: &SpooledFailure) -> bool {
    save(guard_home, failure)
}

/// Save `record` for the resident's writer. False when it was not saved.
pub(crate) fn save<T: Spooled>(guard_home: &Path, record: &T) -> bool {
    if !guard_home.is_absolute() || !record.is_valid() {
        return false;
    }
    let Ok(bytes) = serde_json::to_vec(record) else {
        return false;
    };
    if bytes.len() as u64 > crate::managed_resident::private_file::PRIVATE_FILE_MAX_BYTES {
        return false;
    }
    let state_base = guard_home.join(STATE_DIRECTORY);
    let directory = directory_of::<T>(guard_home);
    let ready =
        crate::resident_state::ensure_private_directory_under(&state_base, guard_home, true)
            .and_then(|_| {
                crate::resident_state::ensure_private_directory_under(&directory, guard_home, true)
            });
    if ready.is_err() {
        return false;
    }
    let path = match record.file_stem() {
        Some(stem) => directory.join(format!("{stem}{SPOOL_SUFFIX}")),
        None => {
            let mut nonce = [0u8; 8];
            if getrandom::fill(&mut nonce).is_err() {
                return false;
            }
            let millis = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_millis());
            directory.join(format!("{millis:016}-{}{SPOOL_SUFFIX}", hex::encode(nonce)))
        }
    };
    // Replacing a saved record never grows the directory.
    let replaces = fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_file());
    if !replaces && saved_count(&directory) >= MAX_SPOOLED {
        return false;
    }
    crate::managed_resident::private_file::write_private(&path, &bytes, guard_home).is_ok()
}

/// Remove the saved copy of `record`, which has a fixed file name. A record
/// a drain already claimed is left to it.
pub(crate) fn discard<T: Spooled>(guard_home: &Path, record: &T) {
    let (Some(stem), Some(directory)) = (record.file_stem(), checked_directory::<T>(guard_home))
    else {
        return;
    };
    let path = directory.join(format!("{stem}{SPOOL_SUFFIX}"));
    if fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_file()) {
        let _ = fs::remove_file(path);
    }
}

/// The saved failures in `directory`, oldest first.
fn spooled_names(directory: &Path) -> Vec<String> {
    names_ending(directory, SPOOL_SUFFIX)
}

fn names_ending(directory: &Path, suffix: &str) -> Vec<String> {
    let Ok(entries) = fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| !name.starts_with('.') && name.ends_with(suffix))
        .collect();
    names.sort();
    names
}

/// Saved and claimed failures together: both still hold a slot.
fn saved_count(directory: &Path) -> usize {
    spooled_names(directory).len() + names_ending(directory, CLAIM_SUFFIX).len()
}

fn claim_name(name: &str) -> String {
    format!("{}{CLAIM_SUFFIX}", name.trim_end_matches(SPOOL_SUFFIX))
}

/// A failure the live writer took, with that writer's progress around it.
pub(crate) struct Taken {
    pub(crate) id: String,
    /// The writer's instance.
    pub(crate) writer: u64,
    /// Its accepted count after it took the failure.
    pub(crate) accepted: u64,
    /// Its dropped count before.
    pub(crate) dropped: u64,
}

fn recent_ids() -> &'static Mutex<VecDeque<Taken>> {
    static RECENT: OnceLock<Mutex<VecDeque<Taken>>> = OnceLock::new();
    RECENT.get_or_init(|| Mutex::new(VecDeque::new()))
}

/// Remember that the live `writer` took the failure `id`. `dropped` is its
/// dropped count from before it was handed the failure.
pub(crate) fn remember_taken(id: &str, writer: &RuntimeHookEvidenceWriter, dropped: u64) {
    let reading = writer.settlement();
    remember(Taken {
        id: id.to_owned(),
        writer: reading.writer,
        accepted: reading.accepted,
        dropped,
    });
}

pub(crate) fn remember(taken: Taken) {
    let mut recent = recent_ids().lock().unwrap_or_else(|e| e.into_inner());
    if recent.len() >= RECENT_IDS {
        recent.pop_front();
    }
    recent.push_back(taken);
}

/// What a drain does with one saved failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Handling {
    /// Hand it to the writer.
    Submit,
    /// Leave it saved: the live writer has its copy in flight.
    Keep,
    /// Remove it: the live writer stored its copy.
    Remove,
}

/// How a drain reading `now` from its writer handles `failure`.
/// Only the writer that took the live copy, with nothing dropped since, can
/// vouch for it; otherwise the saved copy is handed over.
pub(crate) fn handling(failure: &SpooledFailure, now: RuntimeHookEvidenceSettlement) -> Handling {
    let Some(id) = failure.failure_id.as_deref() else {
        return Handling::Submit;
    };
    let recent = recent_ids().lock().unwrap_or_else(|e| e.into_inner());
    let Some(taken) = recent.iter().rev().find(|taken| taken.id == id) else {
        return Handling::Submit;
    };
    if taken.writer != now.writer || now.accepted < taken.accepted || now.dropped != taken.dropped {
        Handling::Submit
    } else if now.settled {
        Handling::Remove
    } else {
        Handling::Keep
    }
}

/// Failures handed to one writer and not yet known to be stored.
struct Claims {
    /// The writer instance they went to.
    writer: u64,
    /// Its accepted count after they went.
    accepted: u64,
    /// Its dropped count before they went.
    dropped: u64,
    names: Vec<String>,
}

fn claims() -> &'static Mutex<HashMap<PathBuf, Claims>> {
    static CLAIMS: OnceLock<Mutex<HashMap<PathBuf, Claims>>> = OnceLock::new();
    CLAIMS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn last_drains() -> &'static Mutex<HashMap<PathBuf, Instant>> {
    static LAST: OnceLock<Mutex<HashMap<PathBuf, Instant>>> = OnceLock::new();
    LAST.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Record what the sink saved for `guard_home`, when this home was not
/// checked within the interval. The caller holds the home's writer slot.
pub(crate) fn drain_due(guard_home: &Path, writer: &RuntimeHookEvidenceWriter) {
    // The process that drains finished runs is the one that counts their
    // denials, so its collector starts with the first drain.
    crate::contained_denial_collector::ensure_started();
    drain_due_of::<SpooledFailure>(guard_home, writer, false);
    drain_due_of::<super::run::ContainedRun>(guard_home, writer, false);
}

/// Record the contained runs saved for `guard_home` now, without waiting out
/// the interval. The resident's run watcher calls this once [`runs_due`]
/// finds a run ready: the sink never reaches the resident after its run
/// ends, so on a harness whose calls the daemon answers no later submission
/// would drain it.
pub(crate) fn drain_runs_now(guard_home: &Path, writer: &RuntimeHookEvidenceWriter) {
    crate::contained_denial_collector::ensure_started();
    drain_due_of::<super::run::ContainedRun>(guard_home, writer, true);
}

/// Whether a contained run saved for `guard_home` is ready to be recorded.
/// Reads the saved files only and takes no writer slot, so a watcher can ask
/// often without holding up the writer's other callers.
pub(crate) fn runs_due(guard_home: &Path) -> bool {
    let Some(directory) = checked_directory::<super::run::ContainedRun>(guard_home) else {
        return false;
    };
    spooled_names(&directory)
        .into_iter()
        .take(DRAIN_PAGE)
        .any(|name| {
            let Ok(Some(bytes)) = crate::managed_resident::private_file::read_private_bytes(
                &directory.join(&name),
                guard_home,
                "contained_failure_spool",
            ) else {
                return false;
            };
            serde_json::from_slice::<super::run::ContainedRun>(&bytes)
                .ok()
                .filter(Spooled::is_valid)
                .is_some_and(|run| run.due_now())
        })
}

fn drain_due_of<T: Spooled>(
    guard_home: &Path,
    writer: &RuntimeHookEvidenceWriter,
    now_anyway: bool,
) {
    let now = Instant::now();
    let key = directory_of::<T>(guard_home);
    {
        let mut last = last_drains().lock().unwrap_or_else(|e| e.into_inner());
        if !now_anyway
            && last
                .get(&key)
                .is_some_and(|checked| now.duration_since(*checked) < DRAIN_INTERVAL)
        {
            return;
        }
        last.insert(key.clone(), now);
    }
    let mut held = claims().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(claimed) = held.get(&key) {
        // One reading, so a drop cannot land between the count and the check.
        let now = writer.settlement();
        let intact = claimed.writer == now.writer
            && now.accepted >= claimed.accepted
            && now.dropped == claimed.dropped;
        if intact && !now.settled {
            // Still on its way; claim no more until it lands.
            return;
        }
        // Stored with nothing dropped, or possibly lost: delete or save again.
        settle_of::<T>(guard_home, &claimed.names, intact);
        held.remove(&key);
    }
    restore_claims_of::<T>(guard_home);
    let before = writer.settlement();
    let names = claim_with_of::<T>(
        guard_home,
        |record| record.handling(before),
        |record| writer.submit_guard_event(T::EVENT, record.event(), record.occurred_at()),
    );
    if !names.is_empty() {
        let accepted = writer.settlement().accepted;
        held.insert(
            key,
            Claims {
                writer: before.writer,
                accepted,
                dropped: before.dropped,
                names,
            },
        );
    }
}

/// The spool directory, when it and its parent under the home are real
/// directories. A symlink at either is never listed, so a drain cannot reach
/// or remove files elsewhere.
fn checked_directory<T: Spooled>(guard_home: &Path) -> Option<PathBuf> {
    let state = guard_home.join(STATE_DIRECTORY);
    let directory = directory_of::<T>(guard_home);
    let real = |path: &Path| fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir());
    (real(&state) && real(&directory)).then_some(directory)
}

/// Delete claimed failures the writer stored, or save them again.
#[cfg(test)]
pub(crate) fn settle(guard_home: &Path, names: &[String], stored: bool) {
    settle_of::<SpooledFailure>(guard_home, names, stored);
}

fn settle_of<T: Spooled>(guard_home: &Path, names: &[String], stored: bool) {
    let Some(directory) = checked_directory::<T>(guard_home) else {
        return;
    };
    for name in names {
        let claimed = directory.join(claim_name(name));
        if stored {
            let _ = fs::remove_file(&claimed);
        } else {
            let _ = fs::rename(&claimed, directory.join(name));
        }
    }
}

/// Save again every claim no live drain holds: a stopped resident's.
#[cfg(test)]
fn restore_claims(guard_home: &Path) {
    restore_claims_of::<SpooledFailure>(guard_home);
}

fn restore_claims_of<T: Spooled>(guard_home: &Path) {
    let Some(directory) = checked_directory::<T>(guard_home) else {
        return;
    };
    for claimed in names_ending(&directory, CLAIM_SUFFIX) {
        let name = format!("{}{SPOOL_SUFFIX}", claimed.trim_end_matches(CLAIM_SUFFIX));
        let path = directory.join(&claimed);
        // Only a regular file: a planted symlink is never moved.
        if fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_file()) {
            let _ = fs::rename(&path, directory.join(name));
        }
    }
}

/// [`claim`], then treat every claim as stored. Returns how many `submit` took.
#[cfg(test)]
pub(crate) fn drain(guard_home: &Path, submit: impl FnMut(&SpooledFailure) -> bool) -> usize {
    let names = claim(guard_home, submit);
    settle(guard_home, &names, true);
    names.len()
}

/// [`claim_with`], handing over every saved failure.
#[cfg(test)]
pub(crate) fn claim(guard_home: &Path, submit: impl FnMut(&SpooledFailure) -> bool) -> Vec<String> {
    claim_with(guard_home, |_| Handling::Submit, submit)
}

/// Hand saved failures to `submit`, oldest first, and return the names it
/// took. Each file is renamed to a claim first, so no other drain hands it
/// over too; a failure `submit` refuses is renamed back and stays saved.
/// `handling` keeps or removes a failure the live writer took. A file that is
/// not a valid saved failure is removed: nothing can ever record it. Files
/// skipped or removed do not use up the page, so a run of them at the front
/// never hides the failures behind it.
#[cfg(test)]
pub(crate) fn claim_with(
    guard_home: &Path,
    handling: impl FnMut(&SpooledFailure) -> Handling,
    submit: impl FnMut(&SpooledFailure) -> bool,
) -> Vec<String> {
    claim_with_of(guard_home, handling, submit)
}

pub(crate) fn claim_with_of<T: Spooled>(
    guard_home: &Path,
    mut handling: impl FnMut(&T) -> Handling,
    mut submit: impl FnMut(&T) -> bool,
) -> Vec<String> {
    let Some(directory) = checked_directory::<T>(guard_home) else {
        return Vec::new();
    };
    let mut taken = Vec::new();
    for name in spooled_names(&directory).into_iter().take(MAX_SPOOLED) {
        if taken.len() >= DRAIN_PAGE {
            break;
        }
        let path = directory.join(&name);
        let read = crate::managed_resident::private_file::read_private_bytes(
            &path,
            guard_home,
            "contained_failure_spool",
        );
        let (bytes, failure) = match read {
            Ok(Some(bytes)) => {
                let failure = serde_json::from_slice::<T>(&bytes).ok().filter(T::is_valid);
                (bytes, failure)
            }
            // Gone already: another drain took it.
            Ok(None) => continue,
            // Not a private regular file this module wrote. Leave it, so a
            // planted symlink or foreign file is never followed or removed.
            Err(_) => continue,
        };
        let handled = failure.as_ref().map_or(Handling::Remove, &mut handling);
        let Some(failure) = failure.filter(|_| handled == Handling::Submit) else {
            if handled == Handling::Remove {
                let _ = fs::remove_file(&path);
            }
            continue;
        };
        let claimed = directory.join(claim_name(&name));
        if fs::rename(&path, &claimed).is_err() {
            // Another drain claimed it, or the directory is not writable.
            break;
        }
        // A run's finished copy replaces its started one under the same
        // name, so the file claimed may be newer than the one read. Submit
        // only what was read: a replaced file goes back for the next drain.
        let again = crate::managed_resident::private_file::read_private_bytes(
            &claimed,
            guard_home,
            "contained_failure_spool",
        );
        if !matches!(&again, Ok(Some(again)) if *again == bytes) {
            if !path.exists() {
                let _ = fs::rename(&claimed, &path);
            }
            continue;
        }
        if submit(&failure) {
            taken.push(name);
        } else {
            let _ = fs::rename(&claimed, &path);
            break;
        }
    }
    taken
}

impl Spooled for SpooledFailure {
    const DIRECTORY: &'static str = SPOOL_DIRECTORY;
    const EVENT: &'static str = CONTAINED_RUN_FAILED_EVENT;

    fn is_valid(&self) -> bool {
        [&self.harness, &self.kind, &self.reason_code]
            .into_iter()
            .all(|name| super::is_name(name))
            && super::is_name(&self.occurred_at)
            && self.diagnosis.is_valid()
            && self.failure_id.as_deref().is_none_or(super::is_failure_id)
    }

    fn event(&self) -> Map<String, Value> {
        let mut event = super::failure_event(
            &self.harness,
            &self.kind,
            &self.reason_code,
            self.exit_code,
            &self.diagnosis,
            self.failure_id.as_deref(),
        );
        event.insert("spooled".to_owned(), serde_json::Value::Bool(true));
        event
    }

    fn occurred_at(&self) -> &str {
        &self.occurred_at
    }

    fn handling(&self, now: RuntimeHookEvidenceSettlement) -> Handling {
        handling(self, now)
    }
}

#[cfg(test)]
#[path = "hook_evidence_contained_failure_spool_tests.rs"]
mod tests;
