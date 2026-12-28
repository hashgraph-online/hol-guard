//! The question whether Guard keeps a sign-in, as the store holds it (PRD E2).
//!
//! After the person's turn Guard asks once, in the dashboard, whether agents stay signed in on
//! that site. The relay that serves the browser makes the offer, waits for the answer and keeps
//! the sign-in itself. A row holds the site and the answer, never anything of the sign-in.

use std::collections::BTreeSet;

use rusqlite::{params, Connection, OptionalExtension};

pub(super) const TABLE: &str = "browser_sign_in_offers";
pub(super) const CREATE: &str = "create table if not exists browser_sign_in_offers (\
     session_key text primary key, id text not null, harness text not null, site text not null, \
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

/// An offer as the dashboard shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Offer {
    /// The answer names it, so a yes to one site never keeps the sign-in of another.
    pub(crate) id: String,
    pub(crate) site: String,
    pub(crate) state: State,
}

/// Offers the session `key` to keep the sign-in on `site`. Every offer has a new `id`.
pub(crate) fn make(
    connection: &Connection,
    (key, harness): (&str, &str),
    (id, site): (&str, &str),
    expires_unix: i64,
) -> rusqlite::Result<()> {
    connection.execute(
        "insert or replace into browser_sign_in_offers \
         (session_key, id, harness, site, state, expires_unix) values (?1, ?2, ?3, ?4, ?5, ?6)",
        params![key, id, harness, site, State::Offered.name(), expires_unix],
    )?;
    Ok(())
}

/// The offer one of `names` has at `now_unix`.
pub(crate) fn standing(
    connection: &Connection,
    names: &BTreeSet<String>,
    now_unix: i64,
) -> rusqlite::Result<Option<Offer>> {
    if !super::has_table(connection, TABLE)? {
        return Ok(None);
    }
    let mut statement = connection.prepare(
        "select id, site, state from browser_sign_in_offers \
         where session_key = ?1 and expires_unix > ?2",
    )?;
    for name in names {
        let found: Option<(String, String, String)> = statement
            .query_row(params![name, now_unix], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .optional()?;
        if let Some((id, site, state)) = found {
            if let Some(state) = State::parse(&state) {
                return Ok(Some(Offer { id, site, state }));
            }
        }
    }
    Ok(None)
}

/// The person answers the offer `id` of `names`. "No" also puts away an offer that failed. Whether
/// there was one to answer.
pub(crate) fn answer(
    connection: &Connection,
    names: &BTreeSet<String>,
    id: &str,
    keep: bool,
    now_unix: i64,
) -> rusqlite::Result<bool> {
    let mut answered = 0;
    for name in names {
        answered += if keep {
            connection.execute(
                "update browser_sign_in_offers set state = ?1 \
                 where session_key = ?2 and state = ?3 and expires_unix > ?4 and id = ?5",
                params![
                    State::Keeping.name(),
                    name,
                    State::Offered.name(),
                    now_unix,
                    id
                ],
            )?
        } else {
            connection.execute(
                "delete from browser_sign_in_offers \
                 where session_key = ?1 and state <> ?2 and expires_unix > ?3 and id = ?4",
                params![name, State::Keeping.name(), now_unix, id],
            )?
        };
    }
    Ok(answered > 0)
}

/// Where the offer `id` stands. `None` when the person declined it or another took its place.
pub(crate) fn state(connection: &Connection, id: &str) -> rusqlite::Result<Option<State>> {
    let state: Option<String> = connection
        .query_row(
            "select state from browser_sign_in_offers where id = ?1",
            params![id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(state.as_deref().and_then(State::parse))
}

/// Notes that the sign-in the person wanted kept could not be.
pub(crate) fn failed(connection: &Connection, id: &str) -> rusqlite::Result<()> {
    connection.execute(
        "update browser_sign_in_offers set state = ?1 where id = ?2",
        params![State::Failed.name(), id],
    )?;
    Ok(())
}

/// Removes the offer `id`.
pub(crate) fn over(connection: &Connection, id: &str) -> rusqlite::Result<()> {
    connection.execute(
        "delete from browser_sign_in_offers where id = ?1",
        params![id],
    )?;
    Ok(())
}

/// Removes any offer of the session `key`.
pub(crate) fn withdraw(connection: &Connection, key: &str) -> rusqlite::Result<()> {
    connection.execute(
        "delete from browser_sign_in_offers where session_key = ?1",
        params![key],
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "offer_tests.rs"]
mod tests;
