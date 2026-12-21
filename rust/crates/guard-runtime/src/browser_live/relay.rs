//! The stop the protocol relay of this process asks about while a driver is connected (BPN-T070).

use std::path::PathBuf;
use std::sync::Arc;

use guard_browser_relay::stop::StopCheck;

use super::control;
use crate::local_store_read::{open_read_only, STORE_FILE_NAME};

/// Whether the user stopped this process's browser session, or every session since it started.
/// A pause keeps the connection: its commands are refused one by one until the user continues.
/// So is every command while the store cannot be read, which closes nothing here.
pub(crate) fn stop_check(guard_home: PathBuf) -> Arc<StopCheck> {
    let started = super::now_unix();
    let session = crate::mcp_relay_resident::request::noise_session();
    let key = crate::browser_grant_scope::session_ref_digest(session.as_deref());
    Arc::new(move || stopped(&guard_home, key.as_deref(), started))
}

pub(super) fn stopped(guard_home: &std::path::Path, key: Option<&str>, started: i64) -> bool {
    let Ok(Some(connection)) = open_read_only(&guard_home.join(STORE_FILE_NAME)) else {
        return false;
    };
    let own = key.and_then(|key| control::refusal(&connection, key, super::now_unix()).ok()?);
    own.is_some_and(|(reason, _)| reason == control::STOPPED_REASON)
        || control::stopped_all_since(&connection, started).unwrap_or(false)
}
