//! The browser page the native Codex bridge opens for a waiting request, one
//! at a time.
//!
//! Each waiting hook used to open a page at once, so a session nobody was
//! watching filled the browser with pages until the machine was too busy for
//! Guard to answer in time. Now a request waits its turn: its page opens when
//! the request the last page was opened for is answered, or after five
//! minutes. Every page still comes from its own signed link, because a link
//! lets the person decide that one request only.
//!
//! This only ever delays a page. Every request is still filed and waited for,
//! its link is printed at once, and whatever cannot be read, written or locked
//! opens the page as before.

use std::fs::File;
use std::path::Path;
use std::time::Duration;

use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::approval_browser_surface::withheld;
use crate::codex_hook_bridge::approval::notify;
use crate::desktop_review_link::approval_request_id;
use crate::local_store_read::{open_read_only, STORE_FILE_NAME};
use crate::managed_resident::private_file::{read_private_bytes, write_private};

/// How long an unanswered page keeps the next one waiting. It matches
/// `_BROWSER_OPEN_COOLDOWN_SECONDS`, the daemon's own limit, so a page that
/// was closed, or that no browser ever showed, does not hold the rest back.
const TURN_SECONDS: i64 = 300;
const RECORD_FILE: &str = "codex-approval-page.json";
const LOCK_FILE: &str = "codex-approval-page.lock";
/// The hook has a deadline of its own, so a busy store is not waited for.
const STORE_BUSY_TIMEOUT: Duration = Duration::from_millis(50);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenedPage {
    /// The unsigned link: the daemon's address and the request id.
    url: String,
    opened_at_unix: i64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Opened {
    /// The page opened, or something other than another page keeps it closed.
    Settled,
    /// Another request's page is still unanswered.
    Waiting,
}

/// The page of one waiting request.
pub(crate) struct ApprovalPage<'a, F> {
    url: Option<&'a str>,
    state_path: &'a Path,
    open: F,
    opened: Opened,
}

impl<'a> ApprovalPage<'a, fn(Option<&str>, &Path) -> Opened> {
    pub(crate) fn open(url: Option<&'a str>, state_path: &'a Path) -> Self {
        Self::open_with(url, state_path, open_pending)
    }
}

impl<'a, F: FnMut(Option<&str>, &Path) -> Opened> ApprovalPage<'a, F> {
    fn open_with(url: Option<&'a str>, state_path: &'a Path, mut open: F) -> Self {
        let opened = open(url, state_path);
        Self {
            url,
            state_path,
            open,
            opened,
        }
    }

    /// Opens a page that had to wait, once its turn comes. Every check that
    /// decides whether a page may open runs again at that moment.
    pub(crate) fn open_when_free(&mut self) {
        let (Opened::Waiting, Some(url)) = (self.opened, self.url) else {
            return;
        };
        let now = crate::approval_browser_surface::now_unix();
        if !another_page_waits(guard_home(self.state_path), url, now) {
            self.opened = (self.open)(self.url, self.state_path);
        }
    }
}

/// The daemon address a request link starts with.
fn origin(url: &str) -> Option<&str> {
    url.rsplit_once("/requests/").map(|(origin, _)| origin)
}

/// Whether the last page this bridge opened still waits for its answer, so
/// the page for `url` has to wait. A page of a daemon that has since moved to
/// another address can no longer be answered and holds nothing back.
fn another_page_waits(guard_home: &Path, url: &str, now_unix: i64) -> bool {
    let record = guard_home.join(RECORD_FILE);
    let Ok(Some(bytes)) = read_private_bytes(&record, guard_home, "approval_page") else {
        return false;
    };
    let Ok(page) = serde_json::from_slice::<OpenedPage>(&bytes) else {
        return false;
    };
    // A clock that went back says nothing about how old the page is.
    let age = now_unix.saturating_sub(page.opened_at_unix);
    if !(0..TURN_SECONDS).contains(&age) || origin(&page.url) != origin(url) {
        return false;
    }
    let Some(request_id) = approval_request_id(&page.url) else {
        return false;
    };
    let Ok(Some(connection)) = open_read_only(&guard_home.join(STORE_FILE_NAME)) else {
        return false;
    };
    connection
        .busy_timeout(STORE_BUSY_TIMEOUT)
        .and_then(|()| {
            connection.prepare(
                "select 1 from approval_requests where request_id = ?1 and status = 'pending'",
            )
        })
        .and_then(|mut statement| statement.exists(params![request_id]))
        .unwrap_or(false)
}

/// Held while one hook looks at the last page and opens the next, so hooks
/// that all see an answer at the same moment still open one page. `Err` when
/// another hook holds it; `Ok(None)` when there is no lock to be had.
fn take_turn(guard_home: &Path) -> Result<Option<File>, ()> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let Ok(file) = options.open(guard_home.join(LOCK_FILE)) else {
        return Ok(None);
    };
    match fs2::FileExt::try_lock_exclusive(&file) {
        Ok(()) => Ok(Some(file)),
        Err(error) if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() => Err(()),
        Err(_) => Ok(None),
    }
}

/// Opens the page for `url` when it is its turn. `browser_url` is the signed
/// link, which the person is given either way.
fn open_in_turn(
    guard_home: &Path,
    url: &str,
    browser_url: &str,
    now_unix: i64,
    opener: impl FnOnce(&str) -> bool,
    notify: impl FnOnce(&str),
) -> Opened {
    let turn = take_turn(guard_home);
    if turn.is_err() || another_page_waits(guard_home, url, now_unix) {
        notify(&format!(
            "HOL Guard is waiting for approval. Another approval page is still open in your \
             browser, and this one opens after it. To answer it now, open: {browser_url}"
        ));
        return Opened::Waiting;
    }
    notify(&format!(
        "HOL Guard is waiting for approval in your browser: {browser_url}"
    ));
    if opener(browser_url) {
        let page = OpenedPage {
            url: url.to_owned(),
            opened_at_unix: now_unix,
        };
        if let Ok(bytes) = serde_json::to_vec(&page) {
            // Without the record the next request opens its page at once.
            let _ = write_private(&guard_home.join(RECORD_FILE), &bytes, guard_home);
        }
    }
    Opened::Settled
}

fn now_micros() -> Option<i64> {
    let micros = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_micros();
    i64::try_from(micros).ok()
}

/// `Path(state_path).parent`.
fn guard_home(state_path: &Path) -> &Path {
    match state_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// `_open_pending_approval(approval_url, state_path=...)`. A link this port
/// cannot sign byte for byte is reported as unavailable, never opened. A user
/// whose HOL Guard Desktop opens request links gets the request there, in a
/// window that is already signed in, and the browser link when it does not.
///
/// `Opened::Waiting` means another request's page goes first.
fn open_pending(approval_url: Option<&str>, state_path: &Path) -> Opened {
    let source = crate::managed_policy_load::ManagedPolicySource::native();
    open_pending_with_source(
        approval_url,
        state_path,
        crate::browser_open::open_browser_url,
        &source,
    )
}

pub(crate) fn open_pending_with_source(
    approval_url: Option<&str>,
    state_path: &Path,
    opener: impl FnOnce(&str) -> bool,
    source: &crate::managed_policy_load::ManagedPolicySource,
) -> Opened {
    let Some(url) = approval_url else {
        return Opened::Settled;
    };
    let home = guard_home(state_path);
    // A marker can outlive the scheme registration; when no app takes the
    // Desktop link, the signed browser link below still opens.
    if let Some(desktop_url) = crate::desktop_review_link::desktop_review_url(home, url) {
        if crate::browser_open::open_app_url(&desktop_url) {
            notify(
                &mut std::io::stderr(),
                &format!("HOL Guard is waiting for approval in HOL Guard Desktop: {desktop_url}"),
            );
            return Opened::Settled;
        }
    }
    if !crate::guard_config_load::approval_browser_allowed_under(home, source).unwrap_or(true) {
        notify(
            &mut std::io::stderr(),
            "HOL Guard is waiting for approval; automatic browser opening is disabled. Open the request from Guard when ready.",
        );
        return Opened::Settled;
    }
    // Signed first: a held page prints the signed link, never the bare one.
    let browser_url = now_micros().and_then(|now| {
        crate::native_review_link::approval_browser_url(
            url,
            || crate::native_review_link::agent_link_token(home).filter(|token| !token.is_empty()),
            crate::native_review_link::APPROVAL_CENTER_SURFACE,
            now,
        )
    });
    if withheld(home, browser_url.as_deref(), &mut std::io::stderr()) {
        return Opened::Settled;
    }
    let Some(browser_url) = browser_url else {
        notify(
            &mut std::io::stderr(),
            crate::native_review_link::SIGNED_LINK_UNAVAILABLE,
        );
        return Opened::Settled;
    };
    open_in_turn(
        home,
        url,
        &browser_url,
        crate::approval_browser_surface::now_unix(),
        opener,
        |text| notify(&mut std::io::stderr(), text),
    )
}

#[cfg(all(test, unix))]
#[path = "codex_approval_page_tests.rs"]
mod tests;
