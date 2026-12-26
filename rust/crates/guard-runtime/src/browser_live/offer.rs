//! The question whether Guard keeps a sign-in, as the store holds it (PRD E2).
//!
//! After the person's turn Guard asks once, in the dashboard, whether agents stay signed in on
//! that site. The relay that serves the browser makes the offer, waits for the answer and keeps
//! the sign-in itself. A row holds the site and the answer, never anything of the sign-in.

use std::collections::BTreeSet;

use rusqlite::{params, Connection, OptionalExtension};

pub(super) const TABLE: &str = "browser_sign_in_offers";
pub(super) const CREATE: &str = "create table if not exists browser_sign_in_offers (\
     session_key text primary key, harness text not null, site text not null, \
     state text not null, expires_unix integer not null)";

/// Where an offer stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    /// The person has not answered.
    Offered,
    /// The person said yes, and the relay keeps the sign-in now.
    Keeping,
    /// The sign-in could not be kept.
    Failed,
}

impl State {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Offered => "offered",
            Self::Keeping => "keeping",
            Self::Failed => "failed",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        [Self::Offered, Self::Keeping, Self::Failed]
            .into_iter()
            .find(|state| state.name() == name)
    }
}

/// Offers the session `key` to keep the sign-in on `site`.
pub(crate) fn make(
    connection: &Connection,
    (key, harness): (&str, &str),
    site: &str,
    expires_unix: i64,
) -> rusqlite::Result<()> {
    connection.execute(
        "insert or replace into browser_sign_in_offers \
         (session_key, harness, site, state, expires_unix) values (?1, ?2, ?3, ?4, ?5)",
        params![key, harness, site, State::Offered.name(), expires_unix],
    )?;
    Ok(())
}

/// The site and state of the offer one of `names` has at `now_unix`.
pub(crate) fn standing(
    connection: &Connection,
    names: &BTreeSet<String>,
    now_unix: i64,
) -> rusqlite::Result<Option<(String, State)>> {
    if !super::has_table(connection, TABLE)? {
        return Ok(None);
    }
    let mut statement = connection.prepare(
        "select site, state from browser_sign_in_offers \
         where session_key = ?1 and expires_unix > ?2",
    )?;
    for name in names {
        let found: Option<(String, String)> = statement
            .query_row(params![name, now_unix], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?;
        if let Some((site, state)) = found {
            if let Some(state) = State::parse(&state) {
                return Ok(Some((site, state)));
            }
        }
    }
    Ok(None)
}

/// The person answers the offer of `names`. "No" also puts away an offer that failed. Whether
/// there was one to answer.
pub(crate) fn answer(
    connection: &Connection,
    names: &BTreeSet<String>,
    keep: bool,
    now_unix: i64,
) -> rusqlite::Result<bool> {
    let mut answered = 0;
    for name in names {
        answered += if keep {
            connection.execute(
                "update browser_sign_in_offers set state = ?1 \
                 where session_key = ?2 and state = ?3 and expires_unix > ?4",
                params![State::Keeping.name(), name, State::Offered.name(), now_unix],
            )?
        } else {
            connection.execute(
                "delete from browser_sign_in_offers \
                 where session_key = ?1 and state <> ?2 and expires_unix > ?3",
                params![name, State::Keeping.name(), now_unix],
            )?
        };
    }
    Ok(answered > 0)
}

/// Where the offer of `key` stands. `None` when the person declined it.
pub(crate) fn state(connection: &Connection, key: &str) -> rusqlite::Result<Option<State>> {
    let state: Option<String> = connection
        .query_row(
            "select state from browser_sign_in_offers where session_key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()?;
    Ok(state.as_deref().and_then(State::parse))
}

/// Notes that the sign-in the person wanted kept could not be.
pub(crate) fn failed(connection: &Connection, key: &str) -> rusqlite::Result<()> {
    connection.execute(
        "update browser_sign_in_offers set state = ?1 where session_key = ?2",
        params![State::Failed.name(), key],
    )?;
    Ok(())
}

/// Removes the offer of `key`.
pub(crate) fn over(connection: &Connection, key: &str) -> rusqlite::Result<()> {
    connection.execute(
        "delete from browser_sign_in_offers where session_key = ?1",
        params![key],
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "offer_tests.rs"]
mod tests;
