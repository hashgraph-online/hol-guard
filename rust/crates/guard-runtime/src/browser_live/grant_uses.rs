//! When each saved browser grant last answered a call (BPN-T097).
//!
//! | Table                | Holds                                                     |
//! | -------------------- | --------------------------------------------------------- |
//! | `browser_grant_uses` | the agent, the grant's selector and when it was last used |
//!
//! The first row, with an empty agent and selector, says since when Guard has kept these times. A
//! grant saved before that is not called unused for the time Guard was not looking.
//!
//! A use changes no decision. It only lets the Browser area name the grants nobody uses.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection};

use crate::browser_routes::{table_exists, GRANT_SOURCE};

/// A grant that answered nothing for this many days is one the Browser area asks about.
pub(crate) const UNUSED_DAYS: i64 = 30;
const DAY: i64 = 24 * 60 * 60;
/// A grant used many times in a row is written once in this long.
const REWRITE_SECONDS: i64 = 60;

pub(super) const CREATE: &str = "create table if not exists browser_grant_uses (
    harness text not null,
    selector text not null,
    last_unix integer not null,
    primary key (harness, selector)
)";

/// The saved grants that answered one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Use {
    pub(super) guard_home: PathBuf,
    pub(super) harness: String,
    pub(crate) selectors: Vec<String>,
}

impl Use {
    /// No grant yet, for a call of `harness`.
    pub(crate) fn new(guard_home: &str, harness: &str) -> Self {
        Self {
            guard_home: PathBuf::from(guard_home),
            harness: harness.to_owned(),
            selectors: Vec::new(),
        }
    }

    /// Records the use on the recorder's thread.
    pub(crate) fn soon(&self) {
        used_soon(&self.guard_home, &self.harness, self.selectors.clone());
    }
}

/// Records, on the recorder's thread, that `selectors` answered a call of `harness`.
pub(crate) fn used_soon<S: Into<String>>(
    guard_home: &Path,
    harness: &str,
    selectors: impl IntoIterator<Item = S>,
) {
    let selectors: Vec<String> = selectors.into_iter().map(Into::into).collect();
    if selectors.is_empty() || guard_home.as_os_str().is_empty() {
        return;
    }
    super::call::used_soon(Use {
        guard_home: guard_home.to_owned(),
        harness: harness.to_owned(),
        selectors,
    });
}

/// Whether the row that says since when uses are kept is there.
pub(super) fn started(connection: &Connection) -> rusqlite::Result<bool> {
    connection.query_row(
        "select exists (select 1 from browser_grant_uses where harness = '' and selector = '')",
        [],
        |row| row.get(0),
    )
}

/// Notes since when uses are kept, once.
pub(super) fn start(connection: &Connection, now_unix: i64) -> rusqlite::Result<()> {
    connection.execute(
        "insert or ignore into browser_grant_uses (harness, selector, last_unix) \
         values ('', '', ?1)",
        params![now_unix],
    )?;
    Ok(())
}

impl Use {
    pub(super) fn write(&self, connection: &Connection, now_unix: i64) -> rusqlite::Result<()> {
        for selector in &self.selectors {
            connection.execute(
                "insert into browser_grant_uses (harness, selector, last_unix) \
                 values (?1, ?2, ?3) on conflict (harness, selector) do update \
                 set last_unix = excluded.last_unix where last_unix <= excluded.last_unix - ?4",
                params![self.harness, selector, now_unix, REWRITE_SECONDS],
            )?;
        }
        drop_removed(connection)
    }
}

/// Drops the time of every grant, and notes when, so a use still waiting to be written is not kept.
/// The caller has forgotten the history in the same write.
pub(crate) fn forget(connection: &Connection, now_ms: i64) -> rusqlite::Result<()> {
    connection.execute("delete from browser_grant_uses where selector <> ''", [])?;
    connection.execute(
        "update browser_memory_reset set device_ms = max(coalesce(device_ms, 0), ?1)",
        params![now_ms],
    )?;
    Ok(())
}

/// Drops the time of each grant that is no longer saved.
fn drop_removed(connection: &Connection) -> rusqlite::Result<()> {
    if !table_exists(connection)? {
        return Ok(());
    }
    connection.execute(
        "delete from browser_grant_uses where selector <> '' and not exists \
         (select 1 from policy_decisions where artifact_id = selector \
         and policy_decisions.harness = browser_grant_uses.harness and source = ?1)",
        params![GRANT_SOURCE],
    )?;
    Ok(())
}

/// The times kept so far.
#[derive(Debug, Default)]
pub(crate) struct Uses {
    since: Option<i64>,
    last: BTreeMap<(String, String), i64>,
}

impl Uses {
    pub(crate) fn read(connection: &Connection) -> rusqlite::Result<Self> {
        let mut uses = Self::default();
        if !super::has_table(connection, "browser_grant_uses")? {
            return Ok(uses);
        }
        let mut statement =
            connection.prepare("select harness, selector, last_unix from browser_grant_uses")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let key: (String, String) = (row.get(0)?, row.get(1)?);
            let at = row.get(2)?;
            if key.1.is_empty() {
                uses.since = Some(at);
            } else {
                uses.last.insert(key, at);
            }
        }
        Ok(uses)
    }

    /// When the grant saved at `saved_unix` last answered a call. An older time belongs to a grant
    /// for the same thing that was removed since.
    pub(crate) fn last(
        &self,
        harness: &str,
        selector: &str,
        saved_unix: Option<i64>,
    ) -> Option<i64> {
        self.last
            .get(&(harness.to_owned(), selector.to_owned()))
            .copied()
            .filter(|last| saved_unix.is_none_or(|saved| *last >= saved))
    }

    /// The whole days a grant saved at `saved_unix` has answered nothing. Zero while Guard has
    /// kept no times at all.
    pub(crate) fn unused_days(
        &self,
        harness: &str,
        selector: &str,
        saved_unix: Option<i64>,
        now_unix: i64,
    ) -> i64 {
        let Some(since) = self.since else {
            return 0;
        };
        let last = self.last(harness, selector, saved_unix).unwrap_or(since);
        let from = last.max(since).max(saved_unix.unwrap_or(since));
        (now_unix - from).max(0) / DAY
    }
}

#[cfg(test)]
#[path = "../browser_live_grant_uses_tests.rs"]
mod tests;
