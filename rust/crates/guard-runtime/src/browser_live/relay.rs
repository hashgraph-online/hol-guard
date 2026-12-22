//! The stop and the pause the protocol relay of this process asks about while a driver is
//! connected (BPN-T069, BPN-T070).

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use guard_browser_relay::stop::StopCheck;

use super::control;
use crate::local_store_read::{open_read_only, STORE_FILE_NAME};

/// How long one read of the session's state answers for. A page load sends many commands.
const FRESH: Duration = Duration::from_millis(300);

/// The refusal that holds this process's browser commands while the session is stopped or paused.
/// A command an allowed call covers never reaches the resident, so the pause is read here too.
pub(crate) struct SessionHold {
    guard_home: PathBuf,
    key: Option<String>,
    read: Option<(Instant, Option<&'static str>)>,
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
            read: None,
        }
    }

    /// The plain line that refuses a command now, or `None` while the session runs.
    pub(crate) fn line(&mut self) -> Option<&'static str> {
        if let Some((at, line)) = self.read {
            if at.elapsed() < FRESH {
                return line;
            }
        }
        let line = self.stored();
        self.read = Some((Instant::now(), line));
        line
    }

    fn stored(&self) -> Option<&'static str> {
        let key = self.key.as_deref()?;
        let refusal = match open_read_only(&self.guard_home.join(STORE_FILE_NAME)) {
            Ok(None) => return None,
            Ok(Some(connection)) => control::refusal(&connection, key, super::now_unix()).ok(),
            Err(_) => None,
        };
        match refusal {
            Some(refusal) => refusal.map(|(_, line)| line),
            None => Some(control::UNREADABLE_LINE),
        }
    }
}

/// How many times `stop --all` had been given when this process first asked, which the relay does
/// as it starts. A store that cannot be read yet is asked again at the next use.
pub(crate) fn stops_at_start(guard_home: &Path) -> Option<i64> {
    static STOPS: OnceLock<i64> = OnceLock::new();
    if let Some(stops) = STOPS.get() {
        return Some(*stops);
    }
    let stops = stops_now(guard_home)?;
    Some(*STOPS.get_or_init(|| stops))
}

fn stops_now(guard_home: &Path) -> Option<i64> {
    match open_read_only(&guard_home.join(STORE_FILE_NAME)) {
        Ok(None) => Some(0),
        Ok(Some(connection)) => control::stops_of_all(&connection).ok(),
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
