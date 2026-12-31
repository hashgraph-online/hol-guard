//! The stop and the pause the protocol relay of this process asks about while a driver is
//! connected (BPN-T069, BPN-T070).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use guard_browser_relay::stop::StopCheck;
use rusqlite::Connection;

use super::control;
use crate::local_store_read::{open_read_only, STORE_FILE_NAME};

/// The refusal that holds this process's browser commands while the session is stopped or paused.
/// A command an allowed call covers never reaches the resident, so the pause is read here too. It
/// is read for every command, so a stop or a pause holds from the next one on.
pub(crate) struct SessionHold {
    guard_home: PathBuf,
    key: Option<String>,
    kept: Mutex<Option<Kept>>,
}

/// The store as the last command found it. To open it takes longer than everything else the relay
/// does with a command, because each new connection reads the whole schema first.
struct Kept {
    file: FileName,
    connection: Connection,
}

/// Which file a path leads to. Another one means that the store was replaced.
#[cfg(unix)]
type FileName = (u64, u64);
#[cfg(not(unix))]
type FileName = ();

#[cfg(unix)]
fn file_name(path: &Path) -> Option<FileName> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .ok()
        .map(|file| (file.dev(), file.ino()))
}

/// Windows refuses to replace or remove a file somebody holds open, so nothing is kept there.
#[cfg(not(unix))]
fn file_name(_path: &Path) -> Option<FileName> {
    None
}

impl SessionHold {
    pub(crate) fn new(guard_home: PathBuf) -> Self {
        let session = crate::mcp_relay_resident::request::noise_session();
        let key = crate::browser_grant_scope::session_ref_digest(session.as_deref());
        Self::of(guard_home, key)
    }

    pub(crate) fn of(guard_home: PathBuf, key: Option<String>) -> Self {
        Self {
            guard_home,
            key,
            kept: Mutex::new(None),
        }
    }

    /// The plain line that refuses a command now, or `None` while the session runs.
    pub(crate) fn line(&self) -> Option<&'static str> {
        let key = self.key.as_deref()?;
        let now = super::now_unix();
        let store = self.guard_home.join(STORE_FILE_NAME);
        let file = file_name(&store);
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(held) = kept.take().filter(|held| file.as_ref() == Some(&held.file)) {
            if let Ok(refusal) = control::refusal(&held.connection, key, now) {
                *kept = Some(held);
                return refusal.map(|(_, line)| line);
            }
        }
        let refusal = match open_read_only(&store) {
            Ok(None) => return None,
            Ok(Some(connection)) => {
                let refusal = control::refusal(&connection, key, now).ok();
                // A store replaced while it was opened is opened again for the next command.
                if let Some(file) = file.filter(|_| refusal.is_some() && file_name(&store) == file)
                {
                    *kept = Some(Kept { file, connection });
                }
                refusal
            }
            Err(_) => None,
        };
        match refusal {
            Some(refusal) => refusal.map(|(_, line)| line),
            None => Some(control::UNREADABLE_LINE),
        }
    }
}

/// How many times `stop --all` had been given when this process first asked, which the relay does
/// as it starts. A store that cannot be read yet is asked again at the next use, and a stop given
/// in between still counts as one given since the start.
pub(crate) fn stops_at_start(guard_home: &Path) -> Option<i64> {
    static STARTED: OnceLock<i64> = OnceLock::new();
    static STOPS: OnceLock<i64> = OnceLock::new();
    if let Some(stops) = STOPS.get() {
        return Some(*stops);
    }
    let late = STARTED.get().copied();
    STARTED.get_or_init(super::now_unix);
    let stops = stops_before(guard_home, late)?;
    Some(*STOPS.get_or_init(|| stops))
}

/// The stops given so far. When an earlier read failed, `started_unix` is when it was tried: a
/// last stop given since then is left out, so the relay sees it as new. A stop in that very second
/// is taken as new too.
pub(super) fn stops_before(guard_home: &Path, started_unix: Option<i64>) -> Option<i64> {
    match open_read_only(&guard_home.join(STORE_FILE_NAME)) {
        Ok(None) => Some(0),
        Ok(Some(connection)) => {
            let (stops, last_unix) = control::stops_of_all_since(&connection).ok()?;
            let new = stops > 0 && started_unix.is_some_and(|started| last_unix >= started);
            Some(stops - i64::from(new))
        }
        Err(_) => None,
    }
}

/// Whether the user stopped this process's browser session, or every session since it started.
/// A pause keeps the connection: its commands are refused one by one until the user continues.
/// So is every command while the store cannot be read, which closes nothing ([`SessionHold`]).
pub(crate) fn stop_check(guard_home: PathBuf) -> Arc<StopCheck> {
    stops_at_start(&guard_home);
    let session = crate::mcp_relay_resident::request::noise_session();
    let key = crate::browser_grant_scope::session_ref_digest(session.as_deref());
    Arc::new(move || stopped(&guard_home, key.as_deref(), stops_at_start(&guard_home)))
}

pub(super) fn stopped(guard_home: &Path, key: Option<&str>, stops_at_start: Option<i64>) -> bool {
    let Ok(Some(connection)) = open_read_only(&guard_home.join(STORE_FILE_NAME)) else {
        return false;
    };
    let own = key.and_then(|key| control::refusal(&connection, key, super::now_unix()).ok()?);
    own.is_some_and(|(reason, _)| reason == control::STOPPED_REASON)
        || stops_at_start.is_some_and(|before| {
            control::stops_of_all(&connection).is_ok_and(|stops| stops > before)
        })
}

#[cfg(test)]
#[path = "../browser_live_relay_tests.rs"]
mod tests;
