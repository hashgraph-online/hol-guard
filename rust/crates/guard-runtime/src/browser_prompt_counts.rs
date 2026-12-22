//! The Browser area's per-site prompt counts (BP-T171, PRD "Local prompt accounting").
//!
//! `browser_prompt_stats` counts each browser review per site digest, driver digest and intent.
//! The site list sums those counts per site and names a site only where it already names it: a
//! live browser session's origin. A digest no session names stays out of the answer, so the route
//! never needs an address the store does not already show.
//!
//! When the user allowed every review on a site, at least [`SUGGEST_AFTER`] times, with none left
//! unanswered, and no live site grant covers it, the row carries `suggest_site_grant`. The
//! suggestion only names the grant the next card offers. It never files one: a grant is still made
//! only from an answered card, through its proof flow. The counts never change a decision.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension};
use serde_json::{json, Value};

/// Allowed reviews on one site, with none denied or unanswered, before the area suggests the
/// site grant.
pub(crate) const SUGGEST_AFTER: i64 = 3;

/// One site's summed counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SiteCount {
    pub(crate) raised: i64,
    pub(crate) allowed: i64,
    pub(crate) denied: i64,
    pub(crate) expired: i64,
}

fn stats_table_exists(connection: &Connection) -> rusqlite::Result<bool> {
    connection
        .query_row(
            "select 1 from sqlite_master where type = 'table' and name = 'browser_prompt_stats'",
            [],
            |_| Ok(()),
        )
        .optional()
        .map(|found| found.is_some())
}

/// The counts summed per site digest. A store that never counted a review has none.
pub(crate) fn site_counts(
    connection: &Connection,
) -> rusqlite::Result<BTreeMap<String, SiteCount>> {
    if !stats_table_exists(connection)? {
        return Ok(BTreeMap::new());
    }
    crate::browser_prompt_stats::ensure_expired_column(connection)?;
    let mut statement = connection.prepare(
        "select site_digest, sum(raised), sum(allowed), sum(denied), sum(expired) \
         from browser_prompt_stats \
         group by site_digest",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            SiteCount {
                raised: row.get::<_, Option<i64>>(1)?.unwrap_or(0),
                allowed: row.get::<_, Option<i64>>(2)?.unwrap_or(0),
                denied: row.get::<_, Option<i64>>(3)?.unwrap_or(0),
                expired: row.get::<_, Option<i64>>(4)?.unwrap_or(0),
            },
        ))
    })?;
    rows.collect()
}

/// The count rows for the sites `names` resolves, most asked first and at most `cap`. `granted`
/// holds the origin digests a live site grant already covers.
pub(crate) fn prompt_count_items(
    counts: &BTreeMap<String, SiteCount>,
    names: &BTreeMap<String, String>,
    granted: &BTreeSet<String>,
    cap: usize,
) -> Vec<Value> {
    let mut named: Vec<(&String, &String, SiteCount)> = counts
        .iter()
        .filter(|(_, count)| count.raised > 0)
        .filter_map(|(digest, count)| names.get(digest).map(|site| (digest, site, *count)))
        .collect();
    named.sort_by(|a, b| b.2.raised.cmp(&a.2.raised).then_with(|| a.1.cmp(b.1)));
    named
        .into_iter()
        .take(cap)
        .map(|(digest, site, count)| {
            json!({
                "site": site,
                "raised": count.raised,
                "allowed": count.allowed,
                "denied": count.denied,
                "expired": count.expired,
                "suggest_site_grant": count.allowed >= SUGGEST_AFTER
                    && count.denied == 0
                    && count.allowed == count.raised
                    && !granted.contains(digest),
            })
        })
        .collect()
}

#[cfg(test)]
#[path = "browser_prompt_counts_tests.rs"]
mod tests;
