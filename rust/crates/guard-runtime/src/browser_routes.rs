//! The browser protection routes (PRD 6.9, BP-T073): live sessions and live
//! grants, and revoking one grant.
//!
//! | Route                                  | Method | Answer                              |
//! | -------------------------------------- | ------ | ----------------------------------- |
//! | `/v1/browser/sessions`                 | GET    | live sessions and their posture     |
//! | `/v1/browser/grants`                   | GET    | live browser grants, time remaining |
//! | `/v1/browser/drivers`                  | GET    | installed driver profiles           |
//! | `/v1/browser/grants/revoke/preview`    | POST   | the grant and a one-use challenge   |
//! | `/v1/browser/grants/revoke`            | POST   | revokes it when the proof matches   |
//! | `/v1/browser/sites...`                 |        | see `browser_sites_routes.rs`       |
//! | `/v1/browser/sites/block...`           |        | see `browser_site_block_routes.rs`  |
//! | `/v1/browser/asks...`                  |        | see `browser_ask_expiry.rs`         |
//! | `/v1/browser/holds...`                 |        | see `browser_holds_routes.rs`       |
//! | `/v1/browser/live...`                  |        | see `browser_live_routes.rs`        |
//! | `/v1/browser/{history,forget-device}`  |        | see `browser_memory_routes.rs`      |
//! | `/v1/browser/signed-in...`             |        | see `browser_signed_in_routes.rs`   |
//! | `/v1/browser/drivers/unlisted`         | GET    | see `browser_unlisted_tools.rs`     |
//!
//! The daemon edge authenticates the caller (`daemon_edge_browser.rs`) and
//! hands the request here with the store open. A challenge is bound to the
//! grant row and its selector, expires after
//! [`PROOF_TTL_MS`](crate::provider_integration_proof::PROOF_TTL_MS) and is spent by
//! the first revoke that presents it, refused or not. The revoke itself is
//! the edge's: it clears the row through the resident store, which re-signs
//! the remaining policy rows, so this module only names the row to clear.
//!
//! A grant row names its site by digest. The list names the site in plain
//! text only when a live session is on an origin with that digest; otherwise
//! `site` is null and the row still shows its target, expiry and harness.
//! Nothing here can produce an allow: the routes read, or remove a grant.

use std::collections::BTreeMap;

use guard_provider_integrations::parse::parse_strict_bounded;
use rusqlite::{Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::browser_drivers_route as drivers;
use crate::browser_grant_shape::{grant_shape, MCP_GRANT_PREFIX, SITE_GRANT_PREFIX};
use crate::browser_live::grant_uses::{Uses, UNUSED_DAYS};
use crate::browser_live_routes as live;
pub use crate::browser_live_routes::SessionStop;
use crate::browser_memory_routes as memory;
pub use crate::browser_memory_routes::DeviceForget;
use crate::browser_session_store::{live_browser_sessions, profile_mode_text, BrowserSession};
use crate::browser_site_block_routes as block;
pub use crate::browser_site_block_routes::SiteBlock;
use crate::browser_sites_routes as sites;
pub use crate::browser_sites_routes::SiteForget;
use crate::browser_unlisted_tools as unlisted;
use crate::guard_store_json::epoch_micros;
pub use crate::provider_integration_proof::{ProofAction, ProofLedger};
pub use crate::provider_integration_routes::RouteAnswer;
use crate::{browser_ask_expiry as asks, browser_holds_routes as holds};

const SESSIONS: &str = "/v1/browser/sessions";
const GRANTS: &str = "/v1/browser/grants";
const REVOKE_PREVIEW: &str = "/v1/browser/grants/revoke/preview";
const REVOKE: &str = "/v1/browser/grants/revoke";
/// The source every grant the approval card files carries.
pub const GRANT_SOURCE: &str = "approval-gate";
/// Largest request body these routes read.
pub const MAX_ROUTE_BODY_BYTES: usize = 4 * 1024;
/// Most sessions and grants one list answers with.
pub const MAX_LISTED: usize = 256;

pub const PROOF_INVALID: &str = "browser_proof_invalid";
pub const GRANT_NOT_FOUND: &str = "browser_grant_not_found";
pub const STORE_UNAVAILABLE: &str = "browser_store_unavailable";
pub const INVALID_REQUEST: &str = "invalid_request";

/// Whether this module answers `method path`.
pub fn owns(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        ("GET", SESSIONS | GRANTS | drivers::DRIVERS) | ("POST", REVOKE_PREVIEW | REVOKE)
    ) || sites::owns(method, path)
        || block::owns(method, path)
        || asks::owns(method, path)
        || holds::owns(method, path)
        || live::owns(method, path)
        || unlisted::owns(method, path)
        || memory::owns(method, path)
}

/// What a route reads besides the request.
pub struct BrowserContext<'a> {
    pub connection: &'a Connection,
    pub now_ms: u64,
}

impl BrowserContext<'_> {
    pub(crate) fn now_unix(&self) -> i64 {
        i64::try_from(self.now_ms / 1_000).unwrap_or(i64::MAX)
    }
}

/// What the edge does with a request.
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// Answer with this.
    Done(RouteAnswer),
    /// The proof was spent and the grant is still live: clear this row, then
    /// answer with [`revoked`].
    Revoke(LiveGrant),
    /// The proof was spent: clear these remembered rows of one site, then
    /// answer with [`sites::forgotten`].
    Forget(SiteForget),
    /// The proof was spent: file this site block, then answer with
    /// [`block::blocked`].
    Block(SiteBlock),
    /// These sessions were stopped: clear their grants, then answer with
    /// [`live::stopped`].
    Stopped(SessionStop),
    /// The proof was spent and the history is gone: clear these grants, forget
    /// the providers, then answer with [`memory::device_forgotten`].
    ForgetDevice(DeviceForget),
    /// A session ended: clear its grants, then answer with their count.
    SessionEnded(Vec<LiveGrant>),
}

/// One live grant row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveGrant {
    pub decision_id: i64,
    pub harness: String,
    pub artifact_id: String,
    pub expires_at: Option<String>,
    pub saved_at: Option<String>,
}

pub(crate) fn error(status: u16, code: &str) -> RouteAnswer {
    RouteAnswer {
        status,
        body: json!({ "error": code }),
    }
}

pub(crate) fn ok(body: Value) -> RouteAnswer {
    RouteAnswer { status: 200, body }
}

/// Answer one authenticated request. `None` when the path is not one of
/// these routes.
pub fn answer(
    ledger: &mut ProofLedger,
    context: &BrowserContext<'_>,
    method: &str,
    path: &str,
    body: &[u8],
) -> Option<Step> {
    if sites::owns(method, path) {
        return Some(sites::answer(ledger, context, path, body));
    }
    if block::owns(method, path) {
        return Some(block::answer(ledger, context, path, body));
    }
    if holds::owns(method, path) {
        return Some(Step::Done(holds::answer(context, path, body)));
    }
    if asks::owns(method, path) {
        return Some(Step::Done(asks::answer(context, path, body)));
    }
    if live::owns(method, path) {
        return Some(live::answer(context, path, body));
    }
    if unlisted::owns(method, path) {
        return Some(Step::Done(unlisted::answer(context)));
    }
    if memory::owns(method, path) {
        return Some(memory::answer(ledger, context, path, body));
    }
    if !owns(method, path) {
        return None;
    }
    let done = |answer: Result<RouteAnswer, RouteAnswer>| {
        Step::Done(answer.unwrap_or_else(|refused| refused))
    };
    Some(match path {
        SESSIONS => done(sessions(context)),
        GRANTS => done(grants(context)),
        drivers::DRIVERS => Step::Done(drivers::drivers()),
        REVOKE_PREVIEW => done(revoke_preview(ledger, context, body)),
        _ => match revoke(ledger, context, body) {
            Ok(grant) => Step::Revoke(grant),
            Err(refused) => Step::Done(refused),
        },
    })
}

/// The answer once the edge has cleared `grant`: `cleared` is how many rows
/// went, `None` when the store could not clear it.
pub fn revoked(grant: &LiveGrant, cleared: Option<i64>) -> RouteAnswer {
    match cleared {
        Some(cleared) => ok(json!({
            "decision_id": grant.decision_id,
            "revoked": cleared > 0,
        })),
        None => error(503, STORE_UNAVAILABLE),
    }
}

/// The filters the resident store's `clear_policy_decisions` is called with:
/// the one row, and only while it is still this grant.
pub fn clear_filters(grant: &LiveGrant) -> Map<String, Value> {
    let Value::Object(filters) = json!({
        "decision_ids": [grant.decision_id],
        "harness": grant.harness,
        "artifact_id": grant.artifact_id,
        "source": GRANT_SOURCE,
    }) else {
        return Map::new();
    };
    filters
}

pub(crate) fn unavailable<E>(_: E) -> RouteAnswer {
    error(503, STORE_UNAVAILABLE)
}

fn sessions(context: &BrowserContext<'_>) -> Result<RouteAnswer, RouteAnswer> {
    let sessions = live_browser_sessions(context.connection, context.now_unix(), MAX_LISTED)
        .map_err(unavailable)?;
    let items: Vec<Value> = sessions.iter().map(session_item).collect();
    Ok(ok(json!({ "sessions": items })))
}

fn session_item(session: &BrowserSession) -> Value {
    let mode = profile_mode_text(session.profile_mode);
    json!({
        "session_digest": session.session_digest,
        "harness": session.harness,
        "driver_identity_hash": session.driver_identity_hash,
        "profile_mode": mode,
        "shared_profile": matches!(mode, "shared" | "remote-debugging"),
        "current_origin": session.current_origin,
        "debugging_ports": session.debugging_ports,
        "first_seen_unix": session.first_seen_unix,
        "last_seen_unix": session.last_seen_unix,
    })
}

fn grants(context: &BrowserContext<'_>) -> Result<RouteAnswer, RouteAnswer> {
    let sites = known_sites(context)?;
    let live = live_grants(context)?;
    // Uses are kept from here on, even when no agent has browsed since the update.
    let _ = crate::browser_live::prepare(context.connection);
    let uses = Uses::read(context.connection).map_err(unavailable)?;
    let now_unix = context.now_unix();
    let items: Vec<Value> = live
        .iter()
        .map(|grant| grant_item(grant, &sites, &uses, now_unix))
        .collect();
    Ok(ok(json!({ "grants": items })))
}

/// The plain origin of each digest a live session is on.
fn known_sites(context: &BrowserContext<'_>) -> Result<BTreeMap<String, String>, RouteAnswer> {
    let sessions = live_browser_sessions(context.connection, context.now_unix(), MAX_LISTED)
        .map_err(unavailable)?;
    Ok(sessions
        .into_iter()
        .filter_map(|session| session.current_origin)
        .map(|origin| {
            (
                guard_policy_snapshot::digest_bytes(origin.as_bytes()),
                origin,
            )
        })
        .collect())
}

pub(crate) fn table_exists(connection: &Connection) -> rusqlite::Result<bool> {
    connection
        .query_row(
            "select 1 from sqlite_master where type = 'table' and name = 'policy_decisions'",
            [],
            |_| Ok(()),
        )
        .optional()
        .map(|found| found.is_some())
}

/// The browser grants the approval card filed that have not run out, the
/// newest [`MAX_LISTED`] of them.
pub fn live_grants(context: &BrowserContext<'_>) -> Result<Vec<LiveGrant>, RouteAnswer> {
    select_live(context, None, MAX_LISTED)
}

/// Every live grant, past the listed rows too: a stop leaves none behind.
pub(crate) fn every_live_grant(
    context: &BrowserContext<'_>,
) -> Result<Vec<LiveGrant>, RouteAnswer> {
    select_live(context, None, usize::MAX)
}

/// The live grants, or the one row `decision_id` names, newest first and at
/// most `cap`. A lookup by id is never capped by the list: a grant past the
/// listed rows can still be previewed and revoked.
fn select_live(
    context: &BrowserContext<'_>,
    decision_id: Option<i64>,
    cap: usize,
) -> Result<Vec<LiveGrant>, RouteAnswer> {
    if !table_exists(context.connection).map_err(unavailable)? {
        return Ok(Vec::new());
    }
    let mut statement = context
        .connection
        .prepare(
            "select decision_id, harness, artifact_id, expires_at, updated_at \
             from policy_decisions \
             where action = 'allow' and source = ?1 and scope = 'artifact' \
             and (substr(artifact_id, 1, ?2) = ?3 or substr(artifact_id, 1, ?4) = ?5) \
             and (?6 is null or decision_id = ?6) \
             order by decision_id desc",
        )
        .map_err(unavailable)?;
    let rows = statement
        .query_map(
            rusqlite::params![
                GRANT_SOURCE,
                SITE_GRANT_PREFIX.len() as i64,
                SITE_GRANT_PREFIX,
                MCP_GRANT_PREFIX.len() as i64,
                MCP_GRANT_PREFIX,
                decision_id,
            ],
            |row| {
                Ok(LiveGrant {
                    decision_id: row.get(0)?,
                    harness: row.get(1)?,
                    artifact_id: row.get(2)?,
                    expires_at: row.get(3)?,
                    saved_at: row.get(4)?,
                })
            },
        )
        .map_err(unavailable)?;
    let now_micros = i128::from(context.now_ms) * 1_000;
    let mut live = Vec::new();
    for row in rows {
        let grant = row.map_err(unavailable)?;
        if is_live(grant.expires_at.as_deref(), now_micros) {
            live.push(grant);
            if live.len() == cap {
                break;
            }
        }
    }
    Ok(live)
}

/// A grant without an expiry lasts until removed; one whose expiry cannot be
/// read is shown, so the user can still revoke it.
pub(crate) fn is_live(expires_at: Option<&str>, now_micros: i128) -> bool {
    match expires_at.map(epoch_micros) {
        None | Some(None) => true,
        Some(Some(expiry)) => expiry > now_micros,
    }
}

fn grant_item(
    grant: &LiveGrant,
    sites: &BTreeMap<String, String>,
    uses: &Uses,
    now_unix: i64,
) -> Value {
    let shape = grant_shape(&grant.artifact_id);
    let remaining = grant
        .expires_at
        .as_deref()
        .and_then(epoch_micros)
        .map(|expiry| {
            let seconds = expiry / 1_000_000 - i128::from(now_unix);
            i64::try_from(seconds.max(0)).unwrap_or(i64::MAX)
        });
    let saved_unix = grant
        .saved_at
        .as_deref()
        .and_then(epoch_micros)
        .and_then(|micros| i64::try_from(micros / 1_000_000).ok());
    let unused_days = uses.unused_days(&grant.harness, &grant.artifact_id, saved_unix, now_unix);
    json!({
        "decision_id": grant.decision_id,
        "harness": grant.harness,
        "last_used_unix": uses.last(&grant.harness, &grant.artifact_id, saved_unix),
        "unused_days": unused_days,
        "unused": unused_days >= UNUSED_DAYS,
        "target": shape.target,
        "site": shape.origin_digest.and_then(|digest| sites.get(digest)),
        "category": shape.category,
        "driver_identity_hash": shape.driver_identity_hash,
        "server_identity_hash": shape.server_identity_hash,
        "expires_at": grant.expires_at,
        "remaining_seconds": remaining,
    })
}

pub(crate) fn read_body(body: &[u8]) -> Result<Map<String, Value>, RouteAnswer> {
    if body.len() > MAX_ROUTE_BODY_BYTES {
        return Err(error(400, INVALID_REQUEST));
    }
    match parse_strict_bounded(body, MAX_ROUTE_BODY_BYTES) {
        Some(Value::Object(fields)) => Ok(fields),
        _ => Err(error(400, INVALID_REQUEST)),
    }
}

fn decision_id(fields: &Map<String, Value>) -> Result<i64, RouteAnswer> {
    fields
        .get("decision_id")
        .and_then(Value::as_i64)
        .filter(|id| *id > 0)
        .ok_or_else(|| error(400, INVALID_REQUEST))
}

fn find_live(context: &BrowserContext<'_>, decision_id: i64) -> Result<LiveGrant, RouteAnswer> {
    select_live(context, Some(decision_id), 1)?
        .into_iter()
        .next()
        .ok_or_else(|| error(404, GRANT_NOT_FOUND))
}

fn subject(grant: &LiveGrant) -> String {
    format!("browser-grant-row:{}", grant.decision_id)
}

fn digest(grant: &LiveGrant) -> [u8; 32] {
    let label = format!(
        "{}\0{}\0{}",
        grant.decision_id, grant.harness, grant.artifact_id
    );
    Sha256::digest(label.as_bytes()).into()
}

fn revoke_preview(
    ledger: &mut ProofLedger,
    context: &BrowserContext<'_>,
    body: &[u8],
) -> Result<RouteAnswer, RouteAnswer> {
    let id = decision_id(&read_body(body)?)?;
    let grant = find_live(context, id)?;
    let (challenge, expires_at_ms) = ledger
        .issue(
            &subject(&grant),
            ProofAction::BrowserGrantRevoke,
            digest(&grant),
            context.now_ms,
        )
        .ok_or_else(|| error(503, STORE_UNAVAILABLE))?;
    let sites = known_sites(context)?;
    let uses = Uses::read(context.connection).map_err(unavailable)?;
    Ok(ok(json!({
        "grant": grant_item(&grant, &sites, &uses, context.now_unix()),
        "challenge": challenge,
        "expires_at_ms": expires_at_ms,
    })))
}

/// Spends the presented proof first, so a refused revoke spends it too.
fn revoke(
    ledger: &mut ProofLedger,
    context: &BrowserContext<'_>,
    body: &[u8],
) -> Result<LiveGrant, RouteAnswer> {
    let fields = read_body(body)?;
    let proof = fields.get("proof").and_then(Value::as_str);
    let id = decision_id(&fields);
    let found = id.as_ref().ok().map(|id| find_live(context, *id));
    let Some(proof) = proof else {
        return Err(error(400, INVALID_REQUEST));
    };
    let grant = match found {
        Some(Ok(grant)) => grant,
        Some(Err(refused)) => {
            ledger.discard(proof);
            return Err(refused);
        }
        None => {
            ledger.discard(proof);
            return Err(id.err().unwrap_or_else(|| error(400, INVALID_REQUEST)));
        }
    };
    if !ledger.spend(
        proof,
        &subject(&grant),
        ProofAction::BrowserGrantRevoke,
        digest(&grant),
        context.now_ms,
    ) {
        return Err(error(403, PROOF_INVALID));
    }
    Ok(grant)
}

#[cfg(test)]
#[path = "browser_routes_tests.rs"]
mod tests;
