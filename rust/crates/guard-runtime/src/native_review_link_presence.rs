//! Review links an agent reads on a host where the person answers with
//! presence (GSB-T120, PRD section 9.5).
//!
//! Once a presence device is enrolled, Guard Desktop collects the answer to
//! a review and the approval routes ask that device to prove the person is
//! there. A signed link would put a key that opens the approval center into
//! text the agent can read and replay. On such a host the link an agent sees
//! names the request and nothing else: the approval center's own page for
//! that request, unsigned, beside the Desktop link. Hosts without a device
//! keep the signed link, because their only answer is the browser page.

use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, OptionalExtension};

use super::native_review_reason;

const STORE_FILE: &str = "guard.db";
const DEVICES_TABLE: &str = "guard_presence_devices";
/// A review is rendered on the hook path, so a busy store is not waited on.
const BUSY: Duration = Duration::from_millis(250);
/// The harness whose link rule `native_review_reason` applies to an
/// unsigned link: shown as it is, never replaced by a sign-in note.
const UNSIGNED_RULE: &str = "presence";

/// Whether `guard_home`'s store holds a presence device that has not been
/// revoked. A store that exists but cannot be read counts as enrolled, so a
/// doubtful answer leaves the link unsigned rather than carrying a key.
pub(crate) fn presence_enrolled(guard_home: &Path) -> bool {
    let store = guard_home.join(STORE_FILE);
    if !store.exists() {
        return false;
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let Ok(connection) = Connection::open_with_flags(&store, flags) else {
        return true;
    };
    if connection.busy_timeout(BUSY).is_err() {
        return true;
    }
    let table = connection
        .query_row(
            "select 1 from sqlite_master where type = 'table' and name = ?1",
            [DEVICES_TABLE],
            |_| Ok(()),
        )
        .optional();
    match table {
        Ok(None) => false,
        Ok(Some(())) => connection
            .query_row(
                "select 1 from guard_presence_devices where revoked_at is null limit 1",
                [],
                |_| Ok(()),
            )
            .optional()
            .map_or(true, |device| device.is_some()),
        Err(_) => true,
    }
}

/// The daemon key that may sign a review link an agent will read: `None`
/// when presence is enrolled, so the link carries the request id only.
pub(crate) fn agent_link_token(guard_home: &Path) -> Option<String> {
    if presence_enrolled(guard_home) {
        return None;
    }
    crate::daemon_policy_authority::load_guard_daemon_auth_token(guard_home)
}

/// `native_review_reason` for text an agent reads, with the key chosen by
/// `agent_link_token`. With presence enrolled every harness, Codex included,
/// shows the request's unsigned page.
pub(crate) fn agent_review_reason(
    canonical_harness: &str,
    reason: &str,
    approval_url: &str,
    guard_home: &Path,
    now_micros: i64,
) -> Option<String> {
    if presence_enrolled(guard_home) {
        return native_review_reason(UNSIGNED_RULE, reason, approval_url, None, now_micros);
    }
    let token = crate::daemon_policy_authority::load_guard_daemon_auth_token(guard_home);
    native_review_reason(
        canonical_harness,
        reason,
        approval_url,
        token.as_deref(),
        now_micros,
    )
}

#[cfg(test)]
#[path = "native_review_link_presence_tests.rs"]
mod tests;
