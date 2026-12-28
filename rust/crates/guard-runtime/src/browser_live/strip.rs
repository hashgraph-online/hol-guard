//! What the browser strip shows for each live session (BPN-T071).
//!
//! | Field        | From                                                                      |
//! | ------------ | ------------------------------------------------------------------------- |
//! | `browser`    | the profile the driver launched, or `provider` for a hosted browser        |
//! | `read_sites` | sites a let-through navigation opened, and session grants for reading      |
//! | `act_sites`  | session grants for acting, without the sites the user blocked since       |
//! | `actions`    | the last [`MAX_ACTIONS`] steps Guard let through: verb, site and time      |
//! | `asks`       | pending approvals filed for the session: verb, site and time               |
//!
//! The rows hold origins and fixed words only, so the strip cannot show page content or typed
//! text.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{params, Connection};
use serde_json::{json, Value};

use super::control::{self, State};
use super::{offer, turn};
use crate::browser_routes::is_live;
use crate::browser_site_deny::{deny_selectors, SELECTOR_PREFIX};

/// The actions kept and shown per session.
pub(crate) const MAX_ACTIONS: usize = 20;
const MAX_SITES: usize = 64;
const MAX_SHOWN: usize = 20;
const MAX_ASKS: usize = 20;
/// How long after its last browser call a session is still shown.
const SHOWN_SECONDS: i64 = 60 * 60;
const SESSION_GRANT: &str = "session:";
/// Marks a stored browser as one a provider runs; the provider's name follows.
pub(super) const PROVIDER_PREFIX: &str = "provider:";
const PAUSED: &str = "select session_key from browser_session_control where state = 'paused'";

/// One step Guard let through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Action<'a> {
    pub(crate) verb: &'a str,
    pub(crate) site: Option<&'a str>,
    /// Whether the step opened `site`, which adds it to the read list.
    pub(crate) opens: bool,
}

/// Lists the session `key`, or marks it seen now.
pub(crate) fn seen(
    connection: &Connection,
    key: &str,
    harness: &str,
    route: &str,
    browser: &str,
    now_unix: i64,
) -> rusqlite::Result<()> {
    let expired = now_unix - super::SESSION_SECONDS;
    // A paused session stays listed however long it waits, so the user can still continue it.
    let old = format!("last_unix <= ?1 and session_key not in ({PAUSED})");
    for table in ["browser_live_actions", "browser_live_sites"] {
        connection.execute(
            &format!(
                "delete from {table} where session_key in \
                 (select session_key from browser_live_sessions where {old})"
            ),
            params![expired],
        )?;
    }
    connection.execute(
        &format!("delete from browser_live_sessions where {old}"),
        params![expired],
    )?;
    connection.execute(
        "insert into browser_live_sessions \
         (session_key, harness, route, browser, first_unix, last_unix) \
         values (?1, ?2, ?3, ?4, ?5, ?5) \
         on conflict (session_key) do update set last_unix = excluded.last_unix, \
         browser = case when excluded.browser = 'unknown' then browser else excluded.browser end",
        params![key, harness, route, browser, now_unix],
    )?;
    Ok(())
}

/// Whether the store lists the session `key`.
pub(crate) fn is_listed(connection: &Connection, key: &str) -> rusqlite::Result<bool> {
    if !super::has_table(connection, "browser_live_sessions")? {
        return Ok(false);
    }
    connection.query_row(
        "select exists (select 1 from browser_live_sessions where session_key = ?1)",
        params![key],
        |row| row.get(0),
    )
}

/// Takes the session `key` off the strip because its relay has gone. A pause or a stop stays, so
/// the harness session it served is still held by it.
pub(crate) fn ended(connection: &Connection, key: &str) -> rusqlite::Result<()> {
    for table in [
        "browser_live_actions",
        "browser_live_sites",
        "browser_live_sessions",
        "browser_person_turns",
        offer::TABLE,
    ] {
        if super::has_table(connection, table)? {
            connection.execute(
                &format!("delete from {table} where session_key = ?1"),
                params![key],
            )?;
        }
    }
    Ok(())
}

/// Adds a step to the session `key`, keeping the last [`MAX_ACTIONS`].
pub(crate) fn acted(
    connection: &Connection,
    key: &str,
    action: &Action<'_>,
    now_unix: i64,
) -> rusqlite::Result<()> {
    connection.execute(
        "insert into browser_live_actions (session_key, verb, site, at_unix) \
         values (?1, ?2, ?3, ?4)",
        params![key, action.verb, action.site, now_unix],
    )?;
    connection.execute(
        "delete from browser_live_actions where session_key = ?1 and id not in \
         (select id from browser_live_actions where session_key = ?1 order by id desc limit ?2)",
        params![key, MAX_ACTIONS as i64],
    )?;
    if let (true, Some(site)) = (action.opens, action.site) {
        connection.execute(
            "insert or replace into browser_live_sites (session_key, site, opened_unix) \
             values (?1, ?2, ?3)",
            params![key, site, now_unix],
        )?;
    }
    Ok(())
}

/// Empties the read list of every name in `names`.
pub(crate) fn forget_sites(
    connection: &Connection,
    names: &BTreeSet<String>,
) -> rusqlite::Result<()> {
    if super::has_table(connection, "browser_live_sites")? {
        for name in names {
            connection.execute(
                "delete from browser_live_sites where session_key = ?1",
                params![name],
            )?;
        }
    }
    Ok(())
}

/// A listed session and every name it is known by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Live {
    pub(crate) key: String,
    pub(crate) names: BTreeSet<String>,
    pub(crate) harness: String,
    route: String,
    browser: String,
    first_unix: i64,
    last_unix: i64,
}

/// The sessions seen in the last [`super::SESSION_SECONDS`] or still paused, newest first, with the names of one
/// harness session joined into one entry. The relay's own entry leads, because it saw the call
/// that ran.
pub(crate) fn sessions(connection: &Connection, now_unix: i64) -> rusqlite::Result<Vec<Live>> {
    if !super::has_table(connection, "browser_live_sessions")? {
        return Ok(Vec::new());
    }
    let mut statement = connection.prepare(&format!(
        "select session_key, harness, route, browser, first_unix, last_unix \
         from browser_live_sessions where last_unix > ?1 or session_key in ({PAUSED}) \
         order by route = 'mcp' desc, last_unix desc, session_key"
    ))?;
    let rows = statement.query_map(params![now_unix - super::SESSION_SECONDS], |row| {
        Ok(Live {
            key: row.get(0)?,
            names: BTreeSet::new(),
            harness: row.get(1)?,
            route: row.get(2)?,
            browser: row.get(3)?,
            first_unix: row.get(4)?,
            last_unix: row.get(5)?,
        })
    })?;
    let mut listed: Vec<Live> = Vec::new();
    for row in rows {
        let mut row = row?;
        if let Some(held) = listed.iter_mut().find(|held| held.names.contains(&row.key)) {
            held.first_unix = held.first_unix.min(row.first_unix);
            held.last_unix = held.last_unix.max(row.last_unix);
            if held.browser == "unknown" {
                held.browser = row.browser;
            }
            continue;
        }
        row.names = super::aliases(connection, &row.key, now_unix)?;
        listed.push(row);
    }
    listed.sort_by_key(|live| std::cmp::Reverse(live.last_unix));
    Ok(listed)
}

/// The strip's rows. `grants` are the selectors of the live browser grants.
pub(crate) fn rows(
    connection: &Connection,
    grants: &[String],
    now_unix: i64,
) -> rusqlite::Result<Vec<Value>> {
    let mut shown = Vec::new();
    for live in sessions(connection, now_unix)? {
        let held = control::read(connection, &live.names)?;
        let state = held.as_ref().map_or(State::Running, |held| held.state);
        let turn = turn::standing(connection, &live.names, now_unix)?;
        let offer = offer::standing(connection, &live.names, now_unix)?;
        let waits = state == State::Paused || turn.is_some() || offer.is_some();
        if live.last_unix <= now_unix - SHOWN_SECONDS && !waits {
            continue;
        }
        let actions = actions(connection, &live)?;
        let opened = opened(connection, &live.names)?;
        let asks = asks(connection, &live.names)?;
        let (read_sites, mut act_sites) = if state == State::Stopped {
            (BTreeSet::new(), BTreeSet::new())
        } else {
            lists(&live.names, grants, opened, &actions, &asks)
        };
        let blocks = blocks(connection, &live.harness, now_unix)?;
        act_sites.retain(|site| {
            !deny_selectors(Some(site))
                .iter()
                .any(|selector| blocks.contains(selector))
        });
        let provider = live.browser.strip_prefix(PROVIDER_PREFIX);
        shown.push(json!({
            "session": live.key,
            "harness": live.harness,
            "browser": if provider.is_some() { "provider" } else { live.browser.as_str() },
            "provider": provider,
            "state": state.name(),
            "cause": held.as_ref().filter(|_| state == State::Paused).map(|held| held.cause.name()),
            "site": held.as_ref().and_then(|held| held.site.as_deref()),
            "changed_unix": held.as_ref().map(|held| held.changed_unix),
            "turn": turn.map(|turn| json!({
                "id": turn.id,
                "reason": turn.reason.name(),
                "site": turn.site,
                "expires_unix": turn.expires_unix,
            })),
            "offer": offer.map(|offer| json!({
                "id": offer.id,
                "site": offer.site,
                "state": offer.state.name(),
            })),
            "first_unix": live.first_unix,
            "last_unix": live.last_unix,
            "read_sites": read_sites,
            "act_sites": act_sites,
            "actions": actions.iter().map(Step::row).collect::<Vec<_>>(),
            "asks": asks.iter().map(Step::row).collect::<Vec<_>>(),
            "counts": super::routes::Counts::of_session(connection, &live.names)?.row(),
        }));
        if shown.len() == MAX_SHOWN {
            break;
        }
    }
    Ok(shown)
}

/// A step or an ask as the strip lists it.
struct Step {
    verb: String,
    site: Option<String>,
    at: Value,
}

impl Step {
    fn row(&self) -> Value {
        json!({ "verb": self.verb, "site": self.site, "at": self.at })
    }
}

/// The last steps, newest first, from the entry that leads the session: the hook and the relay
/// both see one relayed call, and it is one step.
fn actions(connection: &Connection, live: &Live) -> rusqlite::Result<Vec<Step>> {
    let mut statement = connection.prepare(
        "select a.id, a.verb, a.site, a.at_unix from browser_live_actions a \
         join browser_live_sessions s on s.session_key = a.session_key \
         where a.session_key = ?1 and s.route = ?2",
    )?;
    let mut steps: Vec<(i64, Step)> = Vec::new();
    for name in &live.names {
        let rows = statement.query_map(params![name, live.route], |row| {
            Ok((
                row.get(0)?,
                Step {
                    verb: row.get(1)?,
                    site: row.get(2)?,
                    at: Value::from(row.get::<_, i64>(3)?),
                },
            ))
        })?;
        for row in rows {
            steps.push(row?);
        }
    }
    steps.sort_by_key(|(id, _)| std::cmp::Reverse(*id));
    steps.truncate(MAX_ACTIONS);
    Ok(steps.into_iter().map(|(_, step)| step).collect())
}

fn opened(connection: &Connection, names: &BTreeSet<String>) -> rusqlite::Result<BTreeSet<String>> {
    let mut statement = connection.prepare(
        "select site from browser_live_sites where session_key = ?1 \
         order by opened_unix desc limit ?2",
    )?;
    let mut sites = BTreeSet::new();
    for name in names {
        for site in statement.query_map(params![name, MAX_SITES as i64], |row| row.get(0))? {
            sites.insert(site?);
        }
    }
    Ok(sites)
}

/// The approvals still waiting for an answer that were filed for this session.
fn asks(connection: &Connection, names: &BTreeSet<String>) -> rusqlite::Result<Vec<Step>> {
    if !super::has_table(connection, "approval_requests")? {
        return Ok(Vec::new());
    }
    let mut statement = connection.prepare(
        "select browser_intent_json, created_at from approval_requests \
         where status = 'pending' and browser_intent_json is not null \
         order by created_at desc",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
    })?;
    let mut asks = Vec::new();
    for row in rows {
        if asks.len() == MAX_ASKS {
            break;
        }
        let (intent, created_at) = row?;
        let Ok(intent) = serde_json::from_str::<Value>(&intent) else {
            continue;
        };
        let ours = intent
            .get("session_ref_digest")
            .and_then(Value::as_str)
            .is_some_and(|session| names.contains(session));
        if ours {
            asks.push(Step {
                verb: super::call::verb(&intent).to_owned(),
                site: super::call::site(&intent),
                at: json!(created_at),
            });
        }
    }
    Ok(asks)
}

/// The site blocks that hold for `harness`. A block outranks a grant, so a site it covers is not
/// one the session can act on.
fn blocks(
    connection: &Connection,
    harness: &str,
    now_unix: i64,
) -> rusqlite::Result<BTreeSet<String>> {
    if !super::has_table(connection, "policy_decisions")? {
        return Ok(BTreeSet::new());
    }
    let mut statement = connection.prepare(
        "select artifact_id, expires_at from policy_decisions \
         where action = 'block' and scope = 'artifact' and harness in ('*', ?1) \
         and substr(artifact_id, 1, length(?2)) = ?2",
    )?;
    let rows = statement.query_map(params![harness, SELECTOR_PREFIX], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
    })?;
    let now_micros = i128::from(now_unix) * 1_000_000;
    let mut blocks = BTreeSet::new();
    for row in rows {
        let (selector, expires_at) = row?;
        if is_live(expires_at.as_deref(), now_micros) {
            blocks.insert(selector);
        }
    }
    Ok(blocks)
}

/// The read list and the act list. A session grant names its site by digest, so it is listed
/// under the name of a site this session opened, acted on or asked for.
fn lists(
    names: &BTreeSet<String>,
    grants: &[String],
    opened: BTreeSet<String>,
    actions: &[Step],
    asks: &[Step],
) -> (BTreeSet<String>, BTreeSet<String>) {
    let known: BTreeMap<String, &str> = opened
        .iter()
        .map(String::as_str)
        .chain(
            actions
                .iter()
                .chain(asks)
                .filter_map(|step| step.site.as_deref()),
        )
        .map(|site| (guard_policy_snapshot::digest_bytes(site.as_bytes()), site))
        .collect();
    let granted = |access: &str| -> BTreeSet<String> {
        known
            .iter()
            .filter(|(digest, _)| {
                names.iter().any(|name| {
                    let suffix = format!(":{SESSION_GRANT}{name}:{access}:{digest}");
                    grants.iter().any(|grant| grant.ends_with(&suffix))
                })
            })
            .map(|(_, site)| (*site).to_owned())
            .collect()
    };
    let (read, act) = (granted("read"), granted("site"));
    (opened.into_iter().chain(read).collect(), act)
}

/// Whether the grant `selector` was given for a session, whichever it is.
pub(crate) fn grants_a_session(selector: &str) -> bool {
    selector.contains(&format!(":{SESSION_GRANT}"))
}

/// Whether the grant `selector` was given for one of the sessions `names`, on a site or for the
/// user's own browser. A name is a digest of fixed length, so it never matches a longer one.
pub(crate) fn grants_session(selector: &str, names: &BTreeSet<String>) -> bool {
    names
        .iter()
        .any(|name| selector.contains(&format!(":{SESSION_GRANT}{name}")))
}
