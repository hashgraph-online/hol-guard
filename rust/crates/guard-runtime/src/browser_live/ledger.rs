//! The ask ledger (BPN-T068) and the ask cap (BPN-T069).
//!
//! Every browser ask a session raises leaves a row: the session, the site, the step, the route
//! and the time. When more than the cap of different asks fall in ten minutes, the session is
//! paused and the next ask is one pause card instead of another site card. Asking again for a
//! call that is already in the window is the same ask, so a retry neither adds a row nor pauses.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{params, Connection};

/// The time the cap counts asks over.
pub(crate) const WINDOW_SECONDS: i64 = 10 * 60;
/// How long a row is kept.
const KEEP_SECONDS: i64 = 30 * 24 * 60 * 60;

/// One browser ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ask<'a> {
    pub(crate) session_key: &'a str,
    pub(crate) harness: &'a str,
    pub(crate) route: &'a str,
    pub(crate) site: Option<&'a str>,
    pub(crate) verb: &'a str,
    pub(crate) call_digest: &'a str,
}

/// The different asks a session raised in the window, by call digest.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Window {
    asks: BTreeMap<String, Option<String>>,
}

impl Window {
    /// The asks every name in `names` raised in the last [`WINDOW_SECONDS`] and since the user last
    /// continued the session. The continue is a place in the ledger, not a time, so an ask in the
    /// same second still counts.
    pub(crate) fn of(
        connection: &Connection,
        names: &BTreeSet<String>,
        now_unix: i64,
    ) -> rusqlite::Result<Self> {
        let resumed = super::control::read(connection, names)?.map_or(0, |held| held.resumed_ask);
        let mut asks = BTreeMap::new();
        if !super::has_table(connection, "browser_ask_ledger")? {
            return Ok(Self::default());
        }
        let mut statement = connection.prepare(
            "select call_digest, site from browser_ask_ledger \
             where session_key = ?1 and asked_unix > ?2 and id > ?3",
        )?;
        for name in names {
            let since = now_unix - WINDOW_SECONDS;
            let rows = statement.query_map(params![name, since, resumed], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
            })?;
            for row in rows {
                let (digest, site) = row?;
                asks.insert(digest, site);
            }
        }
        Ok(Self { asks })
    }

    pub(crate) fn len(&self) -> usize {
        self.asks.len()
    }

    pub(crate) fn holds(&self, call_digest: &str) -> bool {
        self.asks.contains_key(call_digest)
    }

    /// The site that raised the most asks. A tie goes to the first by name.
    pub(crate) fn worst_site(&self) -> Option<String> {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for site in self.asks.values().flatten() {
            *counts.entry(site).or_default() += 1;
        }
        let most = counts.values().copied().max()?;
        counts
            .into_iter()
            .find(|(_, count)| *count == most)
            .map(|(site, _)| site.to_owned())
    }
}

/// The place of the last ask in the ledger. Ids only grow, so every later ask is after it.
pub(super) fn last_ask(connection: &Connection) -> rusqlite::Result<i64> {
    if !super::has_table(connection, "browser_ask_ledger")? {
        return Ok(0);
    }
    connection.query_row(
        "select coalesce(max(id), 0) from browser_ask_ledger",
        [],
        |row| row.get(0),
    )
}

/// Takes back the ask at `row`, whose card was never written.
pub(super) fn release(connection: &Connection, row: i64) -> rusqlite::Result<()> {
    connection.execute("delete from browser_ask_ledger where id = ?1", params![row])?;
    Ok(())
}

/// Gives the ask a new row, now that a card shows it. Another call with the same digest may still
/// hold the old row as its place, and giving that place back must not take a shown card's count.
pub(super) fn carded(
    connection: &Connection,
    ask: &Ask<'_>,
    now_unix: i64,
) -> rusqlite::Result<()> {
    for name in super::aliases(connection, ask.session_key, now_unix)? {
        let last: Option<i64> = connection.query_row(
            "select max(id) from browser_ask_ledger where session_key = ?1 and call_digest = ?2",
            params![name, ask.call_digest],
            |row| row.get(0),
        )?;
        let Some(last) = last else { continue };
        connection.execute(
            "insert into browser_ask_ledger \
             (session_key, harness, route, site, verb, call_digest, asked_unix) \
             select session_key, harness, route, site, verb, call_digest, asked_unix \
             from browser_ask_ledger where id = ?1",
            params![last],
        )?;
        release(connection, last)?;
    }
    Ok(())
}

/// Writes the ask, unless the same call already stands in the window, and drops old rows.
pub(crate) fn record_in(
    connection: &Connection,
    ask: &Ask<'_>,
    now_unix: i64,
) -> rusqlite::Result<bool> {
    connection.execute(
        "delete from browser_ask_ledger where asked_unix <= ?1",
        params![now_unix - KEEP_SECONDS],
    )?;
    let names = super::aliases(connection, ask.session_key, now_unix)?;
    if Window::of(connection, &names, now_unix)?.holds(ask.call_digest) {
        return Ok(false);
    }
    connection.execute(
        "insert into browser_ask_ledger \
         (session_key, harness, route, site, verb, call_digest, asked_unix) \
         values (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            ask.session_key,
            ask.harness,
            ask.route,
            ask.site,
            ask.verb,
            ask.call_digest,
            now_unix
        ],
    )?;
    Ok(true)
}
