//! The two browser notices that are not a waiting card: a session Guard paused, and a connection
//! that lost its protection.
//!
//! Nothing else about the browser raises a system notification. A held step, a step made safe and
//! the weekly note are only shown in the dashboard. The notice of a waiting card is in
//! `hook_direct_evidence_notice.rs`.

use std::collections::BTreeSet;
use std::path::Path;

use rusqlite::Connection;

use crate::browser_driver_connect::Environment;
use crate::browser_live;
use crate::browser_notice_state as state;
use crate::browser_route_status::{Route, State, Status};

const PROTECTED: &str = "protected-routes";

/// One notice: its identity for the system, and its words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Notice {
    pub(crate) id: &'static str,
    pub(crate) title: &'static str,
    pub(crate) message: String,
}

/// The connections that were protected and no longer are, each told once.
///
/// A connection the person turned off or removed is not a loss. While Guard is stopped or cannot
/// read its records nothing is known, so nothing is said and nothing is forgotten.
pub(crate) fn lost(connection: &Connection, status: &Status) -> rusqlite::Result<Option<Notice>> {
    if !status.running || status.unreadable.is_some() {
        return Ok(None);
    }
    let before: BTreeSet<String> = state::read(connection, PROTECTED)?;
    let key = |route: &Route| format!("{}/{}", route.harness, route.driver);
    let mut after = BTreeSet::new();
    let mut gone = Vec::new();
    for route in &status.routes {
        let was = before.contains(&key(route));
        match route.state {
            State::Protected => {
                after.insert(key(route));
            }
            State::Ready if was => {
                after.insert(key(route));
            }
            State::NotProtected if was => gone.push(route),
            State::Ready | State::NotProtected | State::Off => {}
        }
    }
    if after != before {
        state::write(connection, PROTECTED, &after)?;
    }
    Ok(lost_words(&gone))
}

fn lost_words(gone: &[&Route]) -> Option<Notice> {
    let message = match gone {
        [] => return None,
        [route] => format!(
            "Guard no longer checks the browser in {}. Open Guard to fix it.",
            crate::browser_route_status::harness_name(&route.harness)
        ),
        more => format!(
            "Guard no longer checks {} browser connections. Open Guard to fix them.",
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
pub(crate) fn paused() -> Notice {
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
    let notice = {
        let Some(store) = browser_live::open(guard_home) else {
            return;
        };
        let connection = &store.connection;
        let _ = crate::browser_weekly_note::tick(connection, browser_live::now_unix());
        lost(connection, &status).ok().flatten()
    };
    if let Some(notice) = notice {
        show(guard_home, notice);
    }
}

/// Shows `notice` off the caller's thread, unless the person turned notifications off.
pub(crate) fn show(guard_home: &Path, notice: Notice) {
    if crate::effect_review_notice::disabled_by_environment()
        || crate::guard_config_load::desktop_notifications(guard_home, None) == Ok(false)
    {
        return;
    }
    let Some(center) = crate::daemon_policy_authority::approval_center_daemon_url(guard_home)
        .filter(|url| !url.is_empty())
    else {
        return;
    };
    let _ = std::thread::Builder::new()
        .name("hol-guard-browser-notice".to_owned())
        .spawn(move || {
            crate::desktop_notification::send_approval(
                notice.id,
                notice.title,
                &notice.message,
                &center,
            )
        });
}

#[cfg(test)]
#[path = "browser_notices_tests.rs"]
mod tests;
