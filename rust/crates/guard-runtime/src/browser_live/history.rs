//! What each agent session did in a browser, kept after it ends (BPN-T096).
//!
//! | Table                     | Holds                                                               |
//! | ------------------------- | ------------------------------------------------------------------- |
//! | `browser_session_history` | one row per session: agent, browser kind, times and blocked steps    |
//! | `browser_session_steps`   | how often the session took a step on a site, and when it last did    |
//! | `browser_memory_reset`    | when, and how often, the user forgot the history or the device      |
//!
//! A step is a fixed word and a site is an origin. No page text, typed text, path, file name or
//! tool argument is stored. A row goes [`KEPT_SECONDS`] after the session's last browser call, or
//! at once when the user forgets the history. The recorder, the daemon's hourly sweep and the
//! history page all drop expired rows, so they go on a device where no agent browses any more.
//!
//! One harness session can be recorded under two names, its hook's and its relay's, and the pair
//! that joins them expires long before the history does. So the join is written into the rows.
//! Both names may have seen the same step, so a joined session counts it as often as the name that
//! saw it more often. A call the hook blocks never reaches the relay, so blocked calls add up.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

/// How long the history of a session is kept after its last browser call.
pub(crate) const KEPT_SECONDS: i64 = 30 * 24 * 60 * 60;
/// The most sessions one answer lists.
pub(crate) const MAX_LISTED: usize = 100;
/// The most sessions kept. The page an agent opens decides none of it, but an agent can start any
/// number of sessions.
pub(crate) const MAX_SESSIONS: i64 = 2_000;
/// The most different steps one session keeps. A step past it is not listed; one already listed is
/// still counted.
pub(crate) const MAX_STEPS: i64 = 500;

pub(super) const CREATE: &str = "create table if not exists browser_session_history (
    session_key text primary key,
    joined text not null,
    harness text not null,
    route text not null,
    browser text not null,
    first_unix integer not null,
    last_unix integer not null,
    blocked integer not null default 0
);
create table if not exists browser_session_steps (
    session_key text not null,
    step text not null,
    site text not null,
    times integer not null,
    last_unix integer not null,
    primary key (session_key, step, site)
);
create table if not exists browser_memory_reset (
    id integer primary key check (id = 1),
    at_ms integer not null,
    generation integer not null,
    device_ms integer
);";

/// The last time the user forgot the history, in milliseconds. A call recorded before it is not
/// written back.
pub(crate) fn forgotten_ms(connection: &Connection) -> rusqlite::Result<Option<i64>> {
    if !super::has_table(connection, "browser_memory_reset")? {
        return Ok(None);
    }
    connection
        .query_row("select at_ms from browser_memory_reset", [], |row| {
            row.get(0)
        })
        .optional()
}

/// The last time the user forgot this device, in milliseconds. A grant used before it is not noted
/// again. Forgetting only the history leaves it as it is.
pub(super) fn device_forgotten_ms(connection: &Connection) -> rusqlite::Result<Option<i64>> {
    if !super::has_table(connection, "browser_memory_reset")? {
        return Ok(None);
    }
    let forgotten = connection
        .query_row("select device_ms from browser_memory_reset", [], |row| {
            row.get(0)
        })
        .optional()?;
    Ok(forgotten.flatten())
}

/// How many times the user forgot the history. Two forgets in one millisecond still differ.
pub(crate) fn forgets(connection: &Connection) -> rusqlite::Result<Option<i64>> {
    if !super::has_table(connection, "browser_memory_reset")? {
        return Ok(None);
    }
    connection
        .query_row("select generation from browser_memory_reset", [], |row| {
            row.get(0)
        })
        .optional()
}

/// The session a call belongs to.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Session<'a> {
    pub(crate) key: &'a str,
    pub(crate) harness: &'a str,
    pub(crate) route: &'a str,
    pub(crate) browser: &'a str,
}

/// What became of a call.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Outcome<'a> {
    /// Guard let the step through.
    Took {
        step: &'a str,
        site: Option<&'a str>,
    },
    Blocked,
}

/// Adds one call to the history of its session.
pub(crate) fn add(
    connection: &Connection,
    session: Session<'_>,
    outcome: Outcome<'_>,
    now_unix: i64,
) -> rusqlite::Result<()> {
    drop_expired(connection, now_unix)?;
    drop_oldest(connection, session.key)?;
    let blocked = matches!(outcome, Outcome::Blocked);
    connection.execute(
        "insert into browser_session_history \
         (session_key, joined, harness, route, browser, first_unix, last_unix, blocked) \
         values (?1, ?1, ?2, ?3, ?4, ?5, ?5, ?6) \
         on conflict (session_key) do update set last_unix = excluded.last_unix, \
         blocked = blocked + excluded.blocked, \
         browser = case when excluded.browser = 'unknown' then browser else excluded.browser end",
        params![
            session.key,
            session.harness,
            session.route,
            session.browser,
            now_unix,
            i64::from(blocked)
        ],
    )?;
    if let Outcome::Took { step, site } = outcome {
        connection.execute(
            "insert into browser_session_steps (session_key, step, site, times, last_unix) \
             select ?1, ?2, ?3, 1, ?4 where exists (select 1 from browser_session_steps \
             where session_key = ?1 and step = ?2 and site = ?3) or \
             (select count(*) from browser_session_steps where session_key = ?1) < ?5 \
             on conflict (session_key, step, site) do update set times = times + 1, \
             last_unix = excluded.last_unix",
            params![
                session.key,
                step,
                site.unwrap_or_default(),
                now_unix,
                MAX_STEPS
            ],
        )?;
    }
    join(connection, session.key, now_unix)
}

/// Writes one shared name into the rows of every name the session is known by now.
fn join(connection: &Connection, key: &str, now_unix: i64) -> rusqlite::Result<()> {
    let names = super::aliases(connection, key, now_unix)?;
    if names.len() < 2 {
        return Ok(());
    }
    // A row joined earlier keeps its group, so a third name joins the first two.
    let mut groups = BTreeSet::new();
    for name in &names {
        let mut held = connection
            .prepare_cached("select joined from browser_session_history where session_key = ?1")?;
        for group in held.query_map(params![name], |row| row.get::<_, String>(0))? {
            groups.insert(group?);
        }
    }
    let Some(shared) = groups.first() else {
        return Ok(());
    };
    for group in groups.iter().skip(1) {
        connection.execute(
            "update browser_session_history set joined = ?1 where joined = ?2",
            params![shared, group],
        )?;
    }
    Ok(())
}

/// Makes room for the session `key`: past [`MAX_SESSIONS`], the sessions used longest ago go.
fn drop_oldest(connection: &Connection, key: &str) -> rusqlite::Result<()> {
    let others: i64 = connection.query_row(
        "select count(*) from browser_session_history where session_key <> ?1",
        params![key],
        |row| row.get(0),
    )?;
    if others < MAX_SESSIONS {
        return Ok(());
    }
    for table in ["browser_session_steps", "browser_session_history"] {
        connection.execute(
            &format!(
                "delete from {table} where session_key in \
                 (select session_key from browser_session_history where session_key <> ?1 \
                 order by last_unix desc, session_key limit -1 offset ?2)"
            ),
            params![key, MAX_SESSIONS - 1],
        )?;
    }
    Ok(())
}

/// Removes the rows of every session that ended [`KEPT_SECONDS`] ago or earlier.
pub(crate) fn drop_expired(connection: &Connection, now_unix: i64) -> rusqlite::Result<()> {
    if !super::has_table(connection, "browser_session_steps")? {
        return Ok(());
    }
    let expired = now_unix - KEPT_SECONDS;
    connection.execute(
        "delete from browser_session_steps where session_key in \
         (select session_key from browser_session_history where last_unix <= ?1)",
        params![expired],
    )?;
    connection.execute(
        "delete from browser_session_history where last_unix <= ?1",
        params![expired],
    )?;
    Ok(())
}

/// Removes the history of every session, and the sites and steps the live strip lists. Returns
/// how many sessions were removed. A live session stays listed, so it can still be stopped. The
/// caller has put the tables in place and holds the write.
pub(crate) fn forget(connection: &Connection, now_ms: i64) -> rusqlite::Result<usize> {
    connection.execute(
        "insert into browser_memory_reset (id, at_ms, generation) values (1, ?1, 1) \
         on conflict (id) do update \
         set at_ms = max(at_ms, excluded.at_ms), generation = generation + 1",
        params![now_ms],
    )?;
    let sessions = count(connection)?;
    for table in [
        "browser_session_steps",
        "browser_session_history",
        "browser_live_actions",
        "browser_live_sites",
    ] {
        if super::has_table(connection, table)? {
            connection.execute(&format!("delete from {table}"), [])?;
        }
    }
    Ok(sessions)
}

/// How many sessions the history holds, past the listed ones too.
pub(crate) fn count(connection: &Connection) -> rusqlite::Result<usize> {
    if !super::has_table(connection, "browser_session_history")? {
        return Ok(0);
    }
    let sessions: i64 = connection.query_row(
        "select count(distinct joined) from browser_session_history",
        [],
        |row| row.get(0),
    )?;
    Ok(usize::try_from(sessions).unwrap_or_default())
}

/// The steps one name saw, and how often it was blocked.
#[derive(Debug, Default)]
struct Seen {
    blocked: i64,
    steps: BTreeMap<(String, String), i64>,
}

impl Seen {
    /// Adds what another relay of the same session saw. No two relays see one call.
    fn add(&mut self, other: Self) {
        self.blocked += other.blocked;
        for (step, times) in other.steps {
            *self.steps.entry(step).or_default() += times;
        }
    }

    /// Joins what the hook and the relays saw. A step the hook let through is the one the relay saw
    /// next, but a call either of them blocked is one the other did not.
    fn or_more(mut self, other: Self) -> Self {
        self.blocked += other.blocked;
        for (step, times) in other.steps {
            let held = self.steps.entry(step).or_default();
            *held = times.max(*held);
        }
        self
    }
}

struct Entry {
    key: String,
    harness: String,
    browser: String,
    first_unix: i64,
    last_unix: i64,
    hook: Seen,
    relays: Seen,
}

/// The newest sessions still kept, with the names of one harness session joined, and how many older
/// ones the list leaves out.
pub(crate) fn sessions(
    connection: &Connection,
    now_unix: i64,
) -> rusqlite::Result<(Vec<Value>, usize)> {
    if !super::has_table(connection, "browser_session_history")? {
        return Ok((Vec::new(), 0));
    }
    let mut statement = connection.prepare(
        "select session_key, joined, harness, route, browser, first_unix, last_unix, blocked \
         from browser_session_history where last_unix > ?1 \
         order by route = 'mcp' desc, last_unix desc, session_key",
    )?;
    let mut rows = statement.query(params![now_unix - KEPT_SECONDS])?;
    let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let key: String = row.get(0)?;
        let seen = Seen {
            blocked: row.get(7)?,
            steps: steps(connection, &key)?,
        };
        let (browser, first, last) = (row.get::<_, String>(4)?, row.get(5)?, row.get(6)?);
        let harness: String = row.get(2)?;
        let entry = entries.entry(row.get(1)?).or_insert_with(|| Entry {
            key,
            harness,
            browser: browser.clone(),
            first_unix: first,
            last_unix: last,
            hook: Seen::default(),
            relays: Seen::default(),
        });
        entry.first_unix = entry.first_unix.min(first);
        entry.last_unix = entry.last_unix.max(last);
        if entry.browser == "unknown" {
            entry.browser = browser;
        }
        match row.get::<_, String>(3)?.as_str() {
            "hook" => entry.hook.add(seen),
            _ => entry.relays.add(seen),
        }
    }
    let mut listed: Vec<Entry> = entries.into_values().collect();
    listed.sort_by_key(|entry| std::cmp::Reverse(entry.last_unix));
    let older = listed.len().saturating_sub(MAX_LISTED);
    listed.truncate(MAX_LISTED);
    Ok((listed.into_iter().map(Entry::row).collect(), older))
}

fn steps(connection: &Connection, key: &str) -> rusqlite::Result<BTreeMap<(String, String), i64>> {
    let mut statement = connection.prepare_cached(
        "select step, site, times from browser_session_steps where session_key = ?1",
    )?;
    let rows = statement.query_map(params![key], |row| {
        Ok(((row.get(0)?, row.get(1)?), row.get(2)?))
    })?;
    rows.collect()
}

impl Entry {
    fn row(self) -> Value {
        let seen = self.relays.or_more(self.hook);
        let provider = self.browser.strip_prefix(super::strip::PROVIDER_PREFIX);
        json!({
            "session": self.key,
            "harness": self.harness,
            "browser": if provider.is_some() { "provider" } else { self.browser.as_str() },
            "provider": provider,
            "first_unix": self.first_unix,
            "last_unix": self.last_unix,
            "summary": line(&seen),
            "blocked": seen.blocked,
            "steps": seen
                .steps
                .iter()
                .map(|((step, site), times)| json!({
                    "step": step,
                    "site": (!site.is_empty()).then_some(site),
                    "times": times,
                }))
                .collect::<Vec<_>>(),
        })
    }
}

/// The session in one line: "Visited 4 sites, typed on 2, 1 download, 0 blocked."
fn line(seen: &Seen) -> String {
    let sites = |step: Option<&str>| {
        seen.steps
            .keys()
            .filter(|(held, site)| !site.is_empty() && step.is_none_or(|step| step == held))
            .map(|(_, site)| site)
            .collect::<BTreeSet<_>>()
            .len() as i64
    };
    let times = |step: &str| {
        seen.steps
            .iter()
            .filter(|((held, _), _)| held == step)
            .map(|(_, times)| times)
            .sum::<i64>()
    };
    let mut parts = vec![format!("Visited {}", counted(sites(None), "site"))];
    if times("type") > 0 {
        // Typing on a page whose site Guard could not name still counts as typing.
        parts.push(format!("typed on {}", sites(Some("type")).max(1)));
    }
    // One call can move several files, and Guard counts calls.
    for step in ["download", "upload"] {
        if times(step) > 0 {
            parts.push(counted(times(step), step));
        }
    }
    parts.push(format!("{} blocked", seen.blocked));
    format!("{}.", parts.join(", "))
}

fn counted(count: i64, noun: &str) -> String {
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} {noun}{plural}")
}

#[cfg(test)]
#[path = "../browser_live_history_tests.rs"]
mod tests;
