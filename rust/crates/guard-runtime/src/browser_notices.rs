//! The two browser notices that are not a waiting card: a session Guard paused, and a connection
//! that lost its protection.
//!
//! Nothing else about the browser raises a system notification. A held step, a step made safe and
//! the weekly note are only shown in the dashboard. The notice of a waiting card is in
//! `hook_direct_evidence_notice.rs`.
//!
//! The daemon shows both. What it could not show is kept and tried again.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, Transaction, TransactionBehavior};

use crate::browser_driver_connect::Environment;
use crate::browser_live;
use crate::browser_notice_state as state;
use crate::browser_route_status::{Route, State, Status};

// Keep the existing persisted key for outstanding pre-upgrade notices.
const PROTECTED: &str = "protected-routes";
// A recorded answer is historical, and must not re-arm a notice twice.
const SEEN_ANSWERS: &str = "notice-seen-answer-times";
const PAUSED: &str = "session-paused";
/// A pause older than this is no news.
const PAUSED_SECONDS: i64 = 600;

/// One notice: its identity for the system, and its words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Notice {
    pub(crate) id: &'static str,
    pub(crate) title: &'static str,
    pub(crate) message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LostRoute {
    key: String,
    last: Option<i64>,
}

/// The configured connections with a recorded answer, or a pending pre-upgrade notice, that now
/// have a hook gap. This historical tracking does not prove current protection. They stay on record
/// until [`told`], so a notice that could not be shown comes again.
///
/// A connection the person turned off or removed is not a loss. While Guard is stopped or cannot
/// read its records nothing is known, so nothing is said and nothing is forgotten.
pub(crate) fn lost(
    connection: &Connection,
    status: &Status,
) -> rusqlite::Result<Option<(Notice, Vec<LostRoute>)>> {
    if !status.running || status.unreadable.is_some() {
        return Ok(None);
    }
    // Keep the legacy pending keys and the answer high-water marks together.
    let write = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
    let before: BTreeSet<String> = state::read(&write, PROTECTED)?;
    let mut seen: BTreeMap<String, i64> = state::read(&write, SEEN_ANSWERS)?;
    let key = |route: &Route| format!("{}/{}", route.harness, route.driver);
    let mut changed = false;
    let mut after = BTreeSet::new();
    let mut gone = Vec::new();
    for route in &status.routes {
        let id = key(route);
        let was = before.contains(&id);
        let fresh = (route.state == State::Ready || was)
            && route.last.as_ref().is_some_and(|(at, _)| {
                if seen.get(&id).is_none_or(|prior| at > prior) {
                    seen.insert(id.clone(), *at);
                    changed = true;
                    true
                } else {
                    false
                }
            });
        match route.state {
            // A recorded answer can seed a notice once. Neither its time nor
            // its version verifies the current route or install.
            State::Ready if was || fresh => {
                after.insert(id);
            }
            State::NotProtected if was => {
                after.insert(id);
                gone.push(route);
            }
            State::Ready | State::NotProtected | State::Off => {}
        }
    }
    if after != before {
        state::write(&write, PROTECTED, &after)?;
    }
    if changed {
        state::write(&write, SEEN_ANSWERS, &seen)?;
    }
    write.commit()?;
    Ok(lost_words(&gone).map(|notice| {
        let gone = gone
            .into_iter()
            .map(|route| {
                let key = key(route);
                let last = seen.get(&key).copied();
                LostRoute { key, last }
            })
            .collect();
        (notice, gone)
    }))
}

/// The person knows about the lost connections `gone`. A newer answer
/// recorded while the notice was being shown must keep its own obligation.
fn told(connection: &Connection, gone: &[LostRoute]) -> rusqlite::Result<()> {
    let write = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
    let mut kept: BTreeSet<String> = state::read(&write, PROTECTED)?;
    let seen: BTreeMap<String, i64> = state::read(&write, SEEN_ANSWERS)?;
    for route in gone {
        if seen.get(&route.key).copied() == route.last {
            kept.remove(&route.key);
        }
    }
    state::write(&write, PROTECTED, &kept)?;
    write.commit()
}

fn lost_words(gone: &[&Route]) -> Option<Notice> {
    let message = match gone {
        [] => return None,
        [route] => format!(
            "Guard found a browser connection in {} that needs attention. Open Guard to fix it.",
            crate::browser_route_status::harness_name(&route.harness)
        ),
        more => format!(
            "Guard found {} browser connections that need attention. Open Guard to fix them.",
            more.len()
        ),
    };
    Some(Notice {
        id: "browser-route-lost",
        title: "Browser protection needs attention",
        message,
    })
}

/// The notice for a session Guard paused itself. A pause the person chose needs none.
fn paused() -> Notice {
    Notice {
        id: "browser-session-paused",
        title: "Browser session paused",
        message: "The agent kept asking for steps that need you. Open Guard to continue or stop."
            .to_owned(),
    }
}

/// The hourly look: a lost connection, and the end of a week.
pub(crate) fn tick(guard_home: &Path) {
    let Some(environment) = Environment::current() else {
        return;
    };
    let status = crate::browser_route_status::now(&environment, guard_home);
    let lost = {
        let Some(store) = browser_live::open(guard_home) else {
            return;
        };
        let connection = &store.connection;
        let _ = crate::browser_weekly_note::tick(connection, browser_live::now_unix());
        lost(connection, &status).ok().flatten()
    };
    // The store is closed while the system shows the notice.
    let Some((_, gone)) = lost.filter(|(notice, _)| delivered(guard_home, notice)) else {
        return;
    };
    if let Some(store) = browser_live::open(guard_home) {
        let _ = told(&store.connection, &gone);
    }
}

/// Notes that the person is to hear of a session Guard paused. The process that pauses one is
/// often a hook that ends at once, so the daemon shows it.
pub(crate) fn owe_paused(connection: &Connection, now_unix: i64) -> rusqlite::Result<()> {
    state::write(connection, PAUSED, &Some(now_unix))
}

/// When the session was paused that the person has not heard of, unless that is too long ago or no
/// session Guard paused still waits: the person has already continued or stopped it.
fn owed(connection: &Connection, now_unix: i64) -> rusqlite::Result<Option<i64>> {
    let at: Option<i64> = state::read(connection, PAUSED)?;
    let Some(at) = at.filter(|at| (0..PAUSED_SECONDS).contains(&(now_unix - at))) else {
        return Ok(None);
    };
    Ok(browser_live::control::guard_paused(connection)?.then_some(at))
}

/// The person has heard of the pause at `at`. A later one stays owed.
fn settle(connection: &Connection, at: i64) -> rusqlite::Result<()> {
    // One step, so a pause that a hook writes down meanwhile is not lost.
    let write = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
    if state::read::<Option<i64>>(&write, PAUSED)? == Some(at) {
        state::write(&write, PAUSED, &None::<i64>)?;
    }
    write.commit()
}

/// Shows the notice of a pause that is still owed, off the daemon's heartbeat.
pub(crate) fn deliver_owed(guard_home: &Path) {
    static SHOWING: Mutex<()> = Mutex::new(());
    let at = browser_live::open(guard_home)
        .and_then(|store| owed(&store.connection, browser_live::now_unix()).ok())
        .flatten();
    let Some(at) = at else {
        return;
    };
    let guard_home = guard_home.to_owned();
    let _ = std::thread::Builder::new()
        .name("hol-guard-browser-notice".to_owned())
        .spawn(move || {
            let Ok(_showing) = SHOWING.try_lock() else {
                return;
            };
            let still = browser_live::open(&guard_home)
                .and_then(|store| owed(&store.connection, browser_live::now_unix()).ok())
                .flatten();
            if still != Some(at) {
                return;
            }
            if delivered(&guard_home, &paused()) {
                if let Some(store) = browser_live::open(&guard_home) {
                    let _ = settle(&store.connection, at);
                }
            }
        });
}

/// Whether `notice` needs no other try: it was shown, or the person turned notifications off.
fn delivered(guard_home: &Path, notice: &Notice) -> bool {
    if crate::effect_review_notice::disabled_by_environment()
        || crate::guard_config_load::desktop_notifications(guard_home, None) == Ok(false)
    {
        return true;
    }
    crate::daemon_policy_authority::approval_center_daemon_url(guard_home)
        .filter(|url| !url.is_empty())
        .is_some_and(|center| {
            crate::desktop_notification::send_approval(
                notice.id,
                notice.title,
                &notice.message,
                &center,
            )
        })
}

#[cfg(test)]
#[path = "browser_notices_tests.rs"]
mod tests;
