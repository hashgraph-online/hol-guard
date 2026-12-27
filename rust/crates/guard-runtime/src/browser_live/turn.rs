//! The person's turn in Guard's store: who has the browser now, and since when.
//!
//! The relay that started the browser writes a row when a turn begins. The dashboard and the
//! command line only mark it as given back, and the relay, which looks at it every second, ends
//! the turn. A row names a site, a fixed reason and times: never page text, an address, a code or
//! a typed word. A relay that is gone leaves a row that runs out on its own.

use std::collections::BTreeSet;

use rusqlite::{params, Connection, OptionalExtension};

pub(super) const CREATE: &str = "create table if not exists browser_person_turns (
    session_key text primary key,
    harness text not null,
    site text,
    reason text not null,
    state text not null,
    started_unix integer not null,
    expires_unix integer not null,
    id text not null
)";
const TABLE: &str = "browser_person_turns";

pub(super) const CREATE_OFFERS: &str = "create table if not exists browser_turn_offers (
    session_key text primary key,
    offered_unix integer not null
)";
pub(super) const OFFERS: &str = "browser_turn_offers";
const PAIRS: &str = "guard_relay_session_pairs";
/// Longer than any relay is paired. Only cleans up.
const OFFER_SECONDS: i64 = 7 * 24 * 60 * 60;
const PERSON: &str = "person";
const GIVEN_BACK: &str = "given-back";

/// The relay `key` started its browser itself and lists Guard's tool that calls the person.
pub(crate) fn offer_tool(connection: &Connection, key: &str, now: i64) -> rusqlite::Result<()> {
    connection.execute(
        "delete from browser_turn_offers where offered_unix < ?1",
        params![now - OFFER_SECONDS],
    )?;
    connection.execute(
        "insert into browser_turn_offers (session_key, offered_unix) values (?1, ?2)
         on conflict (session_key) do update set offered_unix = excluded.offered_unix",
        params![key, now],
    )?;
    Ok(())
}

/// Whether a relay that lists the tool answered this harness session for `server`. The pair names
/// the relay's session as it is, the offer names it as every live row does.
pub(crate) fn offered(
    connection: &Connection,
    hook_session: &str,
    server: &str,
    now: i64,
) -> rusqlite::Result<bool> {
    if !super::has_table(connection, OFFERS)? || !super::has_table(connection, PAIRS)? {
        return Ok(false);
    }
    let mut paired = connection.prepare(
        "select distinct relay_session from guard_relay_session_pairs
         where session_ref_digest = ?1 and server_identity_hash = ?2 and expires_unix > ?3",
    )?;
    let mut offer =
        connection.prepare("select 1 from browser_turn_offers where session_key = ?1")?;
    let relays = paired.query_map(params![hook_session, server, now], |row| {
        row.get::<_, String>(0)
    })?;
    for relay in relays {
        let key = crate::browser_grant_scope::session_ref_digest(Some(&relay?));
        if key.is_some_and(|key| offer.exists(params![key]).unwrap_or(false)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Why the person is needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Reason {
    SecondFactor,
    Passkey,
    CompanyLogin,
    Captcha,
}

impl Reason {
    pub(crate) const EVERY: [Self; 4] = [
        Self::SecondFactor,
        Self::Passkey,
        Self::CompanyLogin,
        Self::Captcha,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::SecondFactor => "second-factor",
            Self::Passkey => "passkey",
            Self::CompanyLogin => "company-login",
            Self::Captcha => "captcha",
        }
    }

    pub(crate) fn parse(name: &str) -> Option<Self> {
        Self::EVERY.into_iter().find(|reason| reason.name() == name)
    }

    /// What the person does, for a notice.
    pub(crate) const fn task(self) -> &'static str {
        match self {
            Self::SecondFactor => "enter a sign-in code",
            Self::Passkey => "use a passkey",
            Self::CompanyLogin => "sign in with your company account",
            Self::Captcha => "solve a captcha",
        }
    }
}

/// A turn that stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Held {
    /// Tells this turn from the ones before and after it in the same session.
    pub(crate) id: String,
    pub(crate) site: Option<String>,
    pub(crate) reason: Reason,
    pub(crate) started_unix: i64,
    pub(crate) expires_unix: i64,
}

/// Notes that the browser of the session `key` is the person's.
pub(crate) fn begin(
    connection: &Connection,
    (key, harness): (&str, &str),
    held: &Held,
) -> rusqlite::Result<()> {
    connection.execute(
        "insert or replace into browser_person_turns \
         (session_key, harness, site, reason, state, started_unix, expires_unix, id) \
         values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            key,
            harness,
            held.site,
            held.reason.name(),
            PERSON,
            held.started_unix,
            held.expires_unix,
            held.id
        ],
    )?;
    Ok(())
}

/// The turn one of `names` stands in at `now_unix`.
pub(crate) fn standing(
    connection: &Connection,
    names: &BTreeSet<String>,
    now_unix: i64,
) -> rusqlite::Result<Option<Held>> {
    if !super::has_table(connection, TABLE)? {
        return Ok(None);
    }
    let mut statement = connection.prepare(
        "select site, reason, started_unix, expires_unix, id from browser_person_turns \
         where session_key = ?1 and state = ?2 and expires_unix > ?3",
    )?;
    for name in names {
        let held = statement
            .query_row(params![name, PERSON, now_unix], |row| {
                Ok((
                    row.get(0)?,
                    row.get::<_, String>(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .optional()?;
        if let Some((site, reason, started_unix, expires_unix, id)) = held {
            if let Some(reason) = Reason::parse(&reason) {
                return Ok(Some(Held {
                    id,
                    site,
                    reason,
                    started_unix,
                    expires_unix,
                }));
            }
        }
    }
    Ok(None)
}

/// A name no other turn has.
pub(crate) fn new_id() -> Option<String> {
    let mut id = [0_u8; 16];
    getrandom::fill(&mut id).ok()?;
    Some(hex::encode(id))
}

/// The person gives the browser of `names` back in the turn `id`. Whether that turn stood: a card
/// of an earlier turn never ends a later one.
pub(crate) fn give_back(
    connection: &Connection,
    names: &BTreeSet<String>,
    id: &str,
    now_unix: i64,
) -> rusqlite::Result<bool> {
    let mut given = 0;
    for name in names {
        given += connection.execute(
            "update browser_person_turns set state = ?1 \
             where session_key = ?2 and state = ?3 and expires_unix > ?4 and id = ?5",
            params![GIVEN_BACK, name, PERSON, now_unix, id],
        )?;
    }
    Ok(given > 0)
}

/// Removes the row of a turn that ended.
pub(crate) fn over(connection: &Connection, key: &str) -> rusqlite::Result<()> {
    connection.execute(
        "delete from browser_person_turns where session_key = ?1",
        params![key],
    )?;
    Ok(())
}

/// Whether the person gave the browser of `key` back, or its row is gone. A store that cannot be
/// read says neither, so the turn goes on until its time is up.
pub(crate) fn is_given_back(connection: &Connection, key: &str) -> rusqlite::Result<bool> {
    let state: Option<String> = connection
        .query_row(
            "select state from browser_person_turns where session_key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()?;
    Ok(state.as_deref() != Some(PERSON))
}

#[cfg(test)]
#[path = "turn_tests.rs"]
mod tests;
