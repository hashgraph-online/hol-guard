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

use std::collections::HashMap;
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
    if ready.is_err() || spooled_names(&directory).len() >= MAX_SPOOLED {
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
    let Ok(entries) = fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| !name.starts_with('.') && name.ends_with(SPOOL_SUFFIX))
        .collect();
    names.sort();
    names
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
    drain(guard_home, |failure| {
        writer.submit_guard_event(
            CONTAINED_RUN_FAILED_EVENT,
            failure.event(),
            &failure.occurred_at,
        )
    });
}

/// Hand each saved failure to `submit`, oldest first, and return how many it
/// took. A file is removed before it is submitted, so a failure that the
/// writer refuses is saved again rather than recorded twice. A file that is
/// not a valid saved failure is removed: nothing can ever record it.
pub(crate) fn drain(guard_home: &Path, mut submit: impl FnMut(&SpooledFailure) -> bool) -> usize {
    let directory = spool_directory(guard_home);
    let mut taken = 0;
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
        if fs::remove_file(&path).is_err() {
            // Recording a file that cannot be removed would repeat it on
            // every drain.
            break;
        }
        let Some(failure) = failure else {
            continue;
        };
        if submit(&failure) {
            taken += 1;
        } else {
            spool(guard_home, &failure);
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
    }

    fn event(&self) -> serde_json::Map<String, serde_json::Value> {
        let mut event = super::failure_event(
            &self.harness,
            &self.kind,
            &self.reason_code,
            self.exit_code,
            &self.diagnosis,
        );
        event.insert("spooled".to_owned(), serde_json::Value::Bool(true));
        event
    }
}

#[cfg(test)]
#[path = "hook_evidence_contained_failure_spool_tests.rs"]
mod tests;
