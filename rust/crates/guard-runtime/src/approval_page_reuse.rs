//! One automatic approval page at a time for the native Codex bridge.
//!
//! Each waiting hook used to open a page of its own, so a session nobody was
//! watching filled the browser with pages until the machine was too busy for
//! Guard to answer in time. An open approval page already lists every waiting
//! request and moves to the next one after an answer. So while the request
//! the last page was opened for is still unanswered, a later hook leaves that
//! page to show its request too.
//!
//! This only ever withholds a page. Every request is still filed and waited
//! for, and whatever cannot be read or written opens a page as before.

use std::path::Path;

use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::local_store_read::{open_read_only, STORE_FILE_NAME};
use crate::managed_resident::private_file::{read_private_bytes, write_private};

/// How long an unanswered page stands in for the next one. It matches
/// `_BROWSER_OPEN_COOLDOWN_SECONDS`, the daemon's own limit, so a person who
/// closed the page without answering gets a new one.
pub(crate) const REUSE_SECONDS: i64 = 300;
const RECORD_FILE: &str = "codex-approval-page.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenedPage {
    request_id: String,
    opened_at_unix: i64,
}

/// The request id a link of this bridge ends in.
fn request_id(approval_url: &str) -> Option<&str> {
    let (_, tail) = approval_url.rsplit_once("/requests/")?;
    let id = tail.split(['/', '?', '#']).next()?;
    (!id.is_empty()).then_some(id)
}

/// Whether the last page this bridge opened still waits for its answer.
pub(crate) fn page_still_waiting(guard_home: &Path, now_unix: i64) -> bool {
    let record = guard_home.join(RECORD_FILE);
    let Ok(Some(bytes)) = read_private_bytes(&record, guard_home, "approval_page") else {
        return false;
    };
    let Ok(page) = serde_json::from_slice::<OpenedPage>(&bytes) else {
        return false;
    };
    // A clock that went back says nothing about how old the page is.
    let age = now_unix.saturating_sub(page.opened_at_unix);
    if !(0..REUSE_SECONDS).contains(&age) {
        return false;
    }
    let Ok(Some(connection)) = open_read_only(&guard_home.join(STORE_FILE_NAME)) else {
        return false;
    };
    connection
        .prepare("select 1 from approval_requests where request_id = ?1 and status = 'pending'")
        .and_then(|mut statement| statement.exists(params![page.request_id]))
        .unwrap_or(false)
}

/// Opens the page for `approval_url`, or leaves the request to the page that
/// still waits. `browser_url` is the signed link, and the person is given it
/// either way.
pub(crate) fn open_or_reuse(
    guard_home: &Path,
    approval_url: &str,
    browser_url: &str,
    now_unix: i64,
    opener: impl FnOnce(&str) -> bool,
    notify: impl FnOnce(&str),
) {
    if page_still_waiting(guard_home, now_unix) {
        notify(&format!(
            "HOL Guard is waiting for approval in the page it already opened in your browser. \
             If you closed that page, open this request yourself: {browser_url}"
        ));
        return;
    }
    notify(&format!(
        "HOL Guard is waiting for approval in your browser: {browser_url}"
    ));
    if !opener(browser_url) {
        return;
    }
    let Some(request_id) = request_id(approval_url) else {
        return;
    };
    let page = OpenedPage {
        request_id: request_id.to_owned(),
        opened_at_unix: now_unix,
    };
    if let Ok(bytes) = serde_json::to_vec(&page) {
        // Without the record the next request opens its own page, as before.
        let _ = write_private(&guard_home.join(RECORD_FILE), &bytes, guard_home);
    }
}

#[cfg(all(test, unix))]
#[path = "approval_page_reuse_tests.rs"]
mod tests;
