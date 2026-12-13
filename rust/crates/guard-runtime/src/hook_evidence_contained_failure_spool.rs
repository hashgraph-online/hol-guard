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
//! least once; every copy carries the failure's `failure_id`, and a failure
//! the live writer already took in this process is not saved again.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use guard_command::hook_evidence_writer::{RuntimeHookEvidenceWriter, CONTAINED_RUN_FAILED_EVENT};
use serde::{Deserialize, Serialize};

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

fn spool_directory(guard_home: &Path) -> PathBuf {
    guard_home.join(STATE_DIRECTORY).join(SPOOL_DIRECTORY)
}

/// Save `failure` for the resident's writer. False when it was not saved.
pub(crate) fn spool(guard_home: &Path, failure: &SpooledFailure) -> bool {
    if !guard_home.is_absolute() || !failure.is_valid() {
        return false;
    }
    let Ok(bytes) = serde_json::to_vec(failure) else {
        return false;
    };
    if bytes.len() as u64 > crate::managed_resident::private_file::PRIVATE_FILE_MAX_BYTES {
        return false;
    }
    let state_base = guard_home.join(STATE_DIRECTORY);
    let directory = spool_directory(guard_home);
    let ready =
        crate::resident_state::ensure_private_directory_under(&state_base, guard_home, true)
            .and_then(|_| {
                crate::resident_state::ensure_private_directory_under(&directory, guard_home, true)
            });
    if ready.is_err() || saved_count(&directory) >= MAX_SPOOLED {
        return false;
    }
    let mut nonce = [0u8; 8];
    if getrandom::fill(&mut nonce).is_err() {
        return false;
    }
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis());
    let path = directory.join(format!("{millis:016}-{}{SPOOL_SUFFIX}", hex::encode(nonce)));
    crate::managed_resident::private_file::write_private(&path, &bytes, guard_home).is_ok()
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

fn recent_ids() -> &'static Mutex<VecDeque<String>> {
    static RECENT: OnceLock<Mutex<VecDeque<String>>> = OnceLock::new();
    RECENT.get_or_init(|| Mutex::new(VecDeque::new()))
}

/// Remember that the live writer took the failure `id`.
pub(crate) fn remember_taken(id: &str) {
    let mut recent = recent_ids().lock().unwrap_or_else(|e| e.into_inner());
    if recent.len() >= RECENT_IDS {
        recent.pop_front();
    }
    recent.push_back(id.to_owned());
}

fn was_taken(failure: &SpooledFailure) -> bool {
    failure.failure_id.as_ref().is_some_and(|id| {
        recent_ids()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(id)
    })
}

/// Failures handed to one writer and not yet known to be stored.
struct Claims {
    /// The writer they went to, by address while its slot holds it.
    writer: usize,
    /// Its accepted count after they went, so a newer writer at the same
    /// address is told apart.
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
    let now = Instant::now();
    {
        let mut last = last_drains().lock().unwrap_or_else(|e| e.into_inner());
        if last
            .get(guard_home)
            .is_some_and(|checked| now.duration_since(*checked) < DRAIN_INTERVAL)
        {
            return;
        }
        last.insert(guard_home.to_path_buf(), now);
    }
    let address = std::ptr::from_ref(writer) as usize;
    let mut held = claims().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(claimed) = held.get(guard_home) {
        let stats = writer.stats();
        let intact = claimed.writer == address
            && stats.accepted >= claimed.accepted
            && stats.dropped == claimed.dropped;
        if intact && !writer.is_settled() {
            // Still on its way; claim no more until it lands.
            return;
        }
        // Stored with nothing dropped, or possibly lost: delete or save again.
        settle(guard_home, &claimed.names, intact);
        held.remove(guard_home);
    }
    restore_claims(guard_home);
    let dropped = writer.stats().dropped;
    let names = claim(guard_home, |failure| {
        writer.submit_guard_event(
            CONTAINED_RUN_FAILED_EVENT,
            failure.event(),
            &failure.occurred_at,
        )
    });
    if !names.is_empty() {
        let accepted = writer.stats().accepted;
        held.insert(
            guard_home.to_path_buf(),
            Claims {
                writer: address,
                accepted,
                dropped,
                names,
            },
        );
    }
}

/// Delete claimed failures the writer stored, or save them again.
pub(crate) fn settle(guard_home: &Path, names: &[String], stored: bool) {
    let directory = spool_directory(guard_home);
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
fn restore_claims(guard_home: &Path) {
    let directory = spool_directory(guard_home);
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

/// Hand each saved failure to `submit`, oldest first, and return the names it
/// took. Each file is renamed to a claim first, so no other drain hands it
/// over too; a failure `submit` refuses is renamed back and stays saved. A
/// failure the live writer already took is removed without a second copy, as
/// is a file that is not a valid saved failure: nothing can ever record it.
pub(crate) fn claim(
    guard_home: &Path,
    mut submit: impl FnMut(&SpooledFailure) -> bool,
) -> Vec<String> {
    let directory = spool_directory(guard_home);
    let mut taken = Vec::new();
    for name in spooled_names(&directory).into_iter().take(DRAIN_PAGE) {
        let path = directory.join(&name);
        let read = crate::managed_resident::private_file::read_private_bytes(
            &path,
            guard_home,
            "contained_failure_spool",
        );
        let failure = match read {
            Ok(Some(bytes)) => serde_json::from_slice::<SpooledFailure>(&bytes)
                .ok()
                .filter(SpooledFailure::is_valid),
            // Gone already: another drain took it.
            Ok(None) => continue,
            // Not a private regular file this module wrote. Leave it, so a
            // planted symlink or foreign file is never followed or removed.
            Err(_) => continue,
        };
        let Some(failure) = failure.filter(|failure| !was_taken(failure)) else {
            let _ = fs::remove_file(&path);
            continue;
        };
        let claimed = directory.join(claim_name(&name));
        if fs::rename(&path, &claimed).is_err() {
            // Another drain claimed it, or the directory is not writable.
            break;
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

impl SpooledFailure {
    fn is_valid(&self) -> bool {
        [&self.harness, &self.kind, &self.reason_code]
            .into_iter()
            .all(|name| super::is_name(name))
            && super::is_name(&self.occurred_at)
            && self.diagnosis.is_valid()
            && self.failure_id.as_deref().is_none_or(super::is_failure_id)
    }

    fn event(&self) -> serde_json::Map<String, serde_json::Value> {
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
}

#[cfg(test)]
#[path = "hook_evidence_contained_failure_spool_tests.rs"]
mod tests;
