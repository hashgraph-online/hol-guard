//! The live browser strip and its controls (BPN-T070, BPN-T071).
//!
//! | Route                      | Method | Answer                                           |
//! | -------------------------- | ------ | ------------------------------------------------ |
//! | `/v1/browser/live`         | GET    | the agent sessions using a browser, newest first |
//! | `/v1/browser/live/control` | POST   | pauses, continues or stops one, or stops all;    |
//! |                            |        | ends the person's turn in one, or answers whether |
//! |                            |        | agents keep the sign-in from it                  |
//!
//! A stop is final for that agent session. It is written first, then the session's own grants are
//! removed, so no call can use one in between. Continuing lifts only the pause: the next call is
//! decided as any other, and a stopped session cannot be continued. Giving the browser back ends the
//! person's turn and nothing else. Neither that nor keeping a sign-in has a command, because an
//! agent could run one. Nothing here can produce an allow. The rows name sites, fixed verbs and times, never page text or typed text.

use std::collections::BTreeSet;

use rusqlite::{Transaction, TransactionBehavior};
use serde_json::{json, Map, Value};

use crate::browser_live::control::{self, Cause, Change, State};
use crate::browser_live::{self, offer, strip, turn};
use crate::browser_routes::{
    error, every_live_grant, ok, read_body, unavailable, BrowserContext, LiveGrant, RouteAnswer,
    Step, INVALID_REQUEST,
};

pub(crate) const LIVE: &str = "/v1/browser/live";
pub(crate) const CONTROL: &str = "/v1/browser/live/control";
pub(crate) const SESSION_NOT_FOUND: &str = "browser_session_not_found";
pub(crate) const SESSION_STOPPED: &str = "browser_session_already_stopped";
pub(crate) const NO_TURN: &str = "browser_turn_not_found";
pub(crate) const NO_OFFER: &str = "browser_sign_in_offer_not_found";
const MAX_SESSION_CHARS: usize = 128;

/// Whether this module answers `method path`.
pub(crate) fn owns(method: &str, path: &str) -> bool {
    matches!((method, path), ("GET", LIVE) | ("POST", CONTROL))
}

/// Sessions that were just stopped, and the grants to clear for them.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionStop {
    pub sessions: usize,
    pub grants: Vec<LiveGrant>,
}

/// Answer one authenticated request to a route [`owns`] names.
pub(crate) fn answer(context: &BrowserContext<'_>, path: &str, body: &[u8]) -> Step {
    let step = if path == LIVE {
        list(context).map(Step::Done)
    } else {
        change(context, body)
    };
    step.unwrap_or_else(Step::Done)
}

/// The answer once the edge has cleared the grants: `cleared` holds one entry per grant, `None`
/// when the store could not clear it. The sessions are stopped either way.
pub(crate) fn stopped(stop: &SessionStop, cleared: &[Option<i64>]) -> RouteAnswer {
    let left = cleared.iter().filter(|cleared| cleared.is_none()).count();
    ok(json!({
        "state": State::Stopped.name(),
        "sessions": stop.sessions,
        "grants_removed": cleared.iter().flatten().sum::<i64>(),
        "grants_left": left,
    }))
}

fn list(context: &BrowserContext<'_>) -> Result<RouteAnswer, RouteAnswer> {
    let grants: Vec<String> = every_live_grant(context)?
        .into_iter()
        .map(|grant| grant.artifact_id)
        .collect();
    let rows = strip::rows(context.connection, &grants, context.now_unix()).map_err(unavailable)?;
    Ok(ok(json!({ "sessions": rows })))
}

/// What a control request asks for.
enum Asked {
    One(String, Change<'static>),
    /// The person is done with one turn.
    GiveBack {
        session: String,
        turn: String,
    },
    /// Whether agents stay signed in where the person just signed in, as the answer to one offer.
    Keep {
        session: String,
        offer: String,
        keep: bool,
    },
    StopAll,
}

fn asked(body: &[u8]) -> Result<Asked, RouteAnswer> {
    let invalid = || error(400, INVALID_REQUEST);
    let fields: Map<String, Value> = read_body(body)?;
    let action = fields.get("action").and_then(Value::as_str);
    let names_one = matches!(action, Some("keep" | "no-keep" | "give-back"));
    if fields.len() != if names_one { 3 } else { 2 } {
        return Err(invalid());
    }
    if fields.get("all") == Some(&Value::Bool(true)) {
        return match action {
            Some("stop") => Ok(Asked::StopAll),
            _ => Err(invalid()),
        };
    }
    let name = |field: &str| {
        let name = fields.get(field).and_then(Value::as_str);
        name.filter(|name| {
            (1..=MAX_SESSION_CHARS).contains(&name.len())
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'-' | b'_'))
        })
        .ok_or_else(invalid)
    };
    let session = name("session")?;
    let change = match action {
        Some("pause") => Change::Pause {
            cause: Cause::User,
            site: None,
        },
        Some("continue") => Change::Continue,
        Some("stop") => Change::Stop,
        Some("give-back") => {
            return Ok(Asked::GiveBack {
                session: session.to_owned(),
                turn: name("turn")?.to_owned(),
            })
        }
        Some(answer @ ("keep" | "no-keep")) => {
            return Ok(Asked::Keep {
                session: session.to_owned(),
                offer: name("offer")?.to_owned(),
                keep: answer == "keep",
            })
        }
        _ => return Err(invalid()),
    };
    Ok(Asked::One(session.to_owned(), change))
}

fn change(context: &BrowserContext<'_>, body: &[u8]) -> Result<Step, RouteAnswer> {
    let asked = asked(body)?;
    let now = context.now_unix();
    let connection = context.connection;
    browser_live::prepare(connection).map_err(unavailable)?;
    // The write lock comes before the first read, so two changes at once are applied in turn.
    let transaction = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)
        .map_err(unavailable)?;
    let mut listed = strip::sessions(&transaction, now).map_err(unavailable)?;
    let every = matches!(asked, Asked::StopAll);
    let change = match asked {
        Asked::StopAll => {
            // Relays no call has named yet read this row.
            control::apply(&transaction, control::EVERY_SESSION, "*", Change::Stop, now)
                .map_err(unavailable)?;
            Change::Stop
        }
        Asked::One(session, change) => {
            listed.retain(|live| live.names.contains(&session));
            if listed.is_empty() {
                return Err(error(404, SESSION_NOT_FOUND));
            }
            change
        }
        Asked::GiveBack { session, turn: id } => {
            let live = listed.iter().find(|live| live.names.contains(&session));
            let live = live.ok_or_else(|| error(404, SESSION_NOT_FOUND))?;
            if !turn::give_back(&transaction, &live.names, &id, now).map_err(unavailable)? {
                return Err(error(409, NO_TURN));
            }
            transaction.commit().map_err(unavailable)?;
            return Ok(Step::Done(ok(json!({ "turn": Value::Null }))));
        }
        Asked::Keep {
            session,
            offer: id,
            keep,
        } => {
            let live = listed.iter().find(|live| live.names.contains(&session));
            let live = live.ok_or_else(|| error(404, SESSION_NOT_FOUND))?;
            if !offer::answer(&transaction, &live.names, &id, keep, now).map_err(unavailable)? {
                return Err(error(409, NO_OFFER));
            }
            transaction.commit().map_err(unavailable)?;
            return Ok(Step::Done(ok(json!({ "keeping": keep }))));
        }
    };
    let mut names = BTreeSet::new();
    let mut sessions = 0;
    for live in &listed {
        let held = control::read(&transaction, &live.names).map_err(unavailable)?;
        let already = held.is_some_and(|held| held.state == State::Stopped);
        if already && change != Change::Stop {
            return Err(error(409, SESSION_STOPPED));
        }
        sessions += usize::from(!already);
        names.extend(
            control::apply(&transaction, &live.key, &live.harness, change, now)
                .map_err(unavailable)?,
        );
    }
    if change == Change::Stop {
        strip::forget_sites(&transaction, &names).map_err(unavailable)?;
    }
    transaction.commit().map_err(unavailable)?;
    let state = match change {
        Change::Pause { .. } => State::Paused,
        Change::Continue => State::Running,
        Change::Stop => {
            let mut grants = every_live_grant(context)?;
            grants.retain(|grant| match every {
                // A grant can outlive its session's place in the list.
                true => strip::grants_a_session(&grant.artifact_id),
                false => strip::grants_session(&grant.artifact_id, &names),
            });
            return Ok(Step::Stopped(SessionStop { sessions, grants }));
        }
    };
    Ok(Step::Done(ok(json!({ "state": state.name() }))))
}

#[cfg(test)]
#[path = "browser_live_routes_tests.rs"]
mod tests;
