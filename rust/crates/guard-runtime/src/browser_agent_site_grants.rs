//! BPN-T059: a site grant belongs to the agent and the site, not to the route that asked for it.
//!
//! Guard files a site grant under the identity of the browser driver the call went through
//! (`browser_site_grant.rs`). The same agent can reach one browser by several routes: the MCP
//! relay, its own hook, or a second entry for the same driver. Each route has its own driver
//! identity, so the user was asked again for a site they had already allowed this agent to use.
//!
//! This module finds the grants the approval gate saved for the same harness with the same site
//! part of the selector, filed under another driver. The caller then runs each one through the
//! normal saved-decision lookup, which checks its signature and its expiry.
//!
//! Why that is safe:
//!
//! - The selectors searched for are the ones the call may already use. The grant tier, the hard
//!   exclusions and the profile checks ran before any selector was built.
//! - The site part names the site, and where it applies the session, category and verb; only a
//!   durable `site-verb` part names the profile mode. All of it must be equal.
//! - The site part of a `session-site` grant names no profile. A call that drives the user's own
//!   browser takes from another driver only a durable grant, which names that profile: a grant
//!   given in a separate profile never answers a call in the signed-in one. The gate on the user's
//!   own browser (`browser_own_gate.rs`) opens for one driver and never crosses.
//! - The grant must be for this harness. Another agent's grant is never found.
//! - A grant filed under a driver identity that a schema change retired is never found.
//! - Site blocks and provider answers are checked as they are for any other grant.
//! - Starting a driver is a separate decision. A grant on a site never approves a new server.

use std::collections::HashSet;
use std::path::Path;

use rusqlite::{params, Connection};
use serde_json::{json, Value};

use crate::browser_driver_ledger::driver_identity_hash;
use crate::browser_grant_shape::SITE_GRANT_PREFIX;
use crate::browser_own_gate::{is_gate, needs_gate};
use crate::local_store_read::{open_read_only_cached, STORE_FILE_NAME};

pub(crate) const NEED_KIND: &str = "browser_agent_site_grants";

/// The most grants one call tries, newest first.
const MAX_GRANTS: usize = 4;
/// The most saved rows one search reads.
const MAX_SCANNED_ROWS: i64 = 8192;
/// The most schema changes of one driver whose retired identities are worked out.
const MAX_EPOCHS: i64 = 256;

/// How the site part of a `session-site` selector starts.
const SESSION_PART: &str = "session:";

/// The site part of a site selector, after the driver identity.
fn site_part(selector: &str) -> Option<(&str, &str)> {
    selector.strip_prefix(SITE_GRANT_PREFIX)?.split_once(':')
}

/// The need a relay decision asks for `selectors`, or `None` when the call has none.
pub(crate) fn need(harness: &str, selectors: &[String]) -> Option<Value> {
    (!selectors.is_empty())
        .then(|| json!({"kind": NEED_KIND, "harness": harness, "selectors": selectors}))
}

pub(crate) fn is_need(need: &Value) -> bool {
    need.get("kind").and_then(Value::as_str) == Some(NEED_KIND)
}

/// The resident's answer to [`need`], or `None` for any other need. An open `connection` is the
/// decision's own snapshot; without one the store under `guard_home` is read. A store that cannot
/// be read holds no grants, so the call keeps its review.
pub(crate) fn answer(
    connection: Option<&Connection>,
    guard_home: Option<&Path>,
    need: &Value,
) -> Option<Value> {
    if !is_need(need) {
        return None;
    }
    let harness = need.get("harness").and_then(Value::as_str)?;
    let selectors: Vec<String> = need
        .get("selectors")
        .and_then(Value::as_array)?
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    let found = match (connection, guard_home) {
        (Some(connection), _) => elsewhere(connection, harness, &selectors),
        (None, Some(home)) => elsewhere_in(home, harness, &selectors),
        (None, None) => Vec::new(),
    };
    Some(json!({ "selectors": found }))
}

/// [`elsewhere`] in the store under `guard_home`.
pub(crate) fn elsewhere_in(guard_home: &Path, harness: &str, selectors: &[String]) -> Vec<String> {
    if selectors.is_empty() {
        return Vec::new();
    }
    match open_read_only_cached(&guard_home.join(STORE_FILE_NAME)) {
        Ok(Some(connection)) => elsewhere(&connection, harness, selectors),
        _ => Vec::new(),
    }
}

/// The selectors of grants saved for `harness` that name the same site part as one of
/// `selectors` under another driver identity, newest first.
pub(crate) fn elsewhere(
    connection: &Connection,
    harness: &str,
    selectors: &[String],
) -> Vec<String> {
    // In the user's own browser only a part that names that profile crosses drivers. A gate opens
    // for the driver it was given to, and a session part names no profile.
    let own_browser = selectors.iter().any(|selector| is_gate(selector));
    let parts: HashSet<&str> = selectors
        .iter()
        .filter(|selector| !own_browser || needs_gate(selector))
        .filter_map(|selector| site_part(selector).map(|(_, part)| part))
        .collect();
    // A call offered only grants for this session runs in a shared or remote-debugging profile
    // (`browser_grant_eligibility.rs`). The site part names no profile, so a grant given to
    // another driver, which may run a separate profile, never answers it.
    if parts.iter().all(|part| part.starts_with(SESSION_PART)) {
        return Vec::new();
    }
    let own: HashSet<&str> = selectors.iter().map(String::as_str).collect();
    // A ledger that cannot be read may hide a schema change, so no grant is used.
    let Ok(Some(retired)) = retired_drivers(connection) else {
        return Vec::new();
    };
    let mut found: Vec<String> = Vec::new();
    // The bound counts usable candidates only: another site's grant, or an expired or retired one,
    // never pushes out an older grant that would answer the call.
    let scanned = each_saved_site_grant(connection, harness, |selector| {
        let usable = site_part(&selector)
            .is_some_and(|(driver, part)| parts.contains(part) && !retired.contains(driver));
        if usable && !own.contains(selector.as_str()) && !found.contains(&selector) {
            found.push(selector);
        }
        found.len() < MAX_GRANTS
    });
    if scanned.is_err() {
        return Vec::new();
    }
    found
}

/// Whether the approval gate saved a live allow under any of `selectors`. A store that cannot be
/// read holds none.
pub(crate) fn any_saved(guard_home: &Path, harness: &str, selectors: &[String]) -> bool {
    if selectors.is_empty() {
        return false;
    }
    let Ok(Some(connection)) = open_read_only_cached(&guard_home.join(STORE_FILE_NAME)) else {
        return false;
    };
    // Each selector is looked up by name, so newer grants for other sites never hide it.
    let Ok(mut statement) = connection.prepare_cached(
        "select exists(select 1 from policy_decisions \
         where action = 'allow' and harness = ?1 and scope = 'artifact' \
         and source = 'approval-gate' and artifact_id = ?2 \
         and (expires_at is null or julianday(expires_at) > julianday('now')))",
    ) else {
        return false;
    };
    selectors.iter().any(|selector| {
        statement
            .query_row(params![harness, selector], |row| row.get(0))
            .unwrap_or(false)
    })
}

/// Hand each live site selector the approval gate saved an allow under for `harness` to `keep`,
/// newest first, until it returns false or `MAX_SCANNED_ROWS` rows were read.
fn each_saved_site_grant(
    connection: &Connection,
    harness: &str,
    mut keep: impl FnMut(String) -> bool,
) -> rusqlite::Result<()> {
    let mut statement = connection.prepare_cached(
        "select artifact_id from policy_decisions \
         where action = 'allow' and harness = ?1 and scope = 'artifact' \
         and source = 'approval-gate' and substr(artifact_id, 1, length(?2)) = ?2 \
         and artifact_id >= ?2 \
         and (expires_at is null or julianday(expires_at) > julianday('now')) \
         order by updated_at desc, decision_id desc limit ?3",
    )?;
    let mut rows = statement.query(params![harness, SITE_GRANT_PREFIX, MAX_SCANNED_ROWS])?;
    while let Some(row) = rows.next()? {
        if !keep(row.get(0)?) {
            break;
        }
    }
    Ok(())
}

/// Every driver identity a schema change retired, or `None` when a driver changed too often to
/// work them out. A store with no ledger has retired none.
fn retired_drivers(connection: &Connection) -> rusqlite::Result<Option<HashSet<String>>> {
    let ledger: bool = connection.query_row(
        "select exists(select 1 from sqlite_master where type = 'table' \
         and name = 'guard_browser_driver_ledgers')",
        [],
        |row| row.get(0),
    )?;
    let mut retired = HashSet::new();
    if !ledger {
        return Ok(Some(retired));
    }
    let mut statement = connection.prepare_cached(
        "select driver_key, schema_epoch from guard_browser_driver_ledgers where schema_epoch > 0",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })?;
    for row in rows {
        let (key, epoch) = row?;
        if epoch > MAX_EPOCHS {
            return Ok(None);
        }
        retired.extend((0..epoch).map(|past| driver_identity_hash(&key, past)));
    }
    Ok(Some(retired))
}

#[cfg(test)]
#[path = "browser_agent_site_grants_tests.rs"]
mod tests;
