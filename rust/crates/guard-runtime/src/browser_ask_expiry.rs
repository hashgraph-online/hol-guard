//! Honest expiry of a browser ask (BPN-T031, PRD B11).
//!
//! A browser review nobody answered expires when storage maintenance retires
//! its stale pending row. That expiry is counted in `browser_prompt_stats`
//! (`expired`), the Browser area lists the unanswered request, and "Ask
//! again" puts it back in the approval queue, once per request.
//!
//! | Route                       | Method | Answer                                     |
//! | --------------------------- | ------ | ------------------------------------------ |
//! | `/v1/browser/asks/expired`  | GET    | expired browser asks nobody answered       |
//! | `/v1/browser/asks/again`    | POST   | returns one of them to the approval queue  |
//!
//! A request replaced by a fresher card for the same action is not listed:
//! the fresh card is the one to answer. Asking again changes only the row's
//! status, so the card that comes back is the one the agent's call raised,
//! with the same intent, and answering it is the normal approval flow.
//! Nothing here can produce an allow.

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};

use crate::browser_routes::{error, ok, read_body, BrowserContext, RouteAnswer, INVALID_REQUEST};

pub(crate) const EXPIRED_ASKS: &str = "/v1/browser/asks/expired";
pub(crate) const ASK_AGAIN: &str = "/v1/browser/asks/again";
pub(crate) const ASK_NOT_FOUND: &str = "browser_ask_not_found";
pub(crate) const ALREADY_ASKED_AGAIN: &str = "browser_ask_already_asked_again";
const MAX_REQUEST_ID_CHARS: usize = 128;
/// Most expired asks one list answers with.
pub(crate) const MAX_EXPIRED_LISTED: usize = 50;

const CREATE_ASKED_AGAIN: &str = "create table if not exists browser_ask_again (
        request_id text primary key,
        asked_again_at text not null
    )";

/// An expired browser ask nobody answered. A request superseded by a fresher
/// card (`superseded_by_fresh_review:`, 27 bytes) has that card to answer. So
/// does one the same agent raised again for the same action after it expired:
/// that newer card, in any state, replaces it.
const UNANSWERED: &str = "a.status = 'expired' and a.resolution_action is null \
     and a.browser_intent_json is not null \
     and (a.reason is null or substr(a.reason, 1, 27) != 'superseded_by_fresh_review:') \
     and not exists (select 1 from approval_requests n \
       where n.queue_group_id = a.queue_group_id and n.harness is a.harness \
       and n.request_id != a.request_id and n.created_at > a.created_at)";

/// Whether this module answers `method path`.
pub(crate) fn owns(method: &str, path: &str) -> bool {
    matches!((method, path), ("GET", EXPIRED_ASKS) | ("POST", ASK_AGAIN))
}

/// Answer one authenticated request to a route [`owns`] names.
pub(crate) fn answer(context: &BrowserContext<'_>, path: &str, body: &[u8]) -> RouteAnswer {
    let answer = if path == EXPIRED_ASKS {
        list(context)
    } else {
        again(context, body)
    };
    answer.unwrap_or_else(|refused| refused)
}

/// One expired browser ask nobody answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExpiredAsk {
    pub(crate) request_id: String,
    pub(crate) harness: String,
    pub(crate) intent: String,
    pub(crate) site: Option<String>,
    pub(crate) expired_at: Option<String>,
    pub(crate) asked_again: bool,
}

fn ensure_table(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch(CREATE_ASKED_AGAIN)
}

pub(crate) fn approvals_exist(connection: &Connection) -> rusqlite::Result<bool> {
    connection
        .query_row(
            "select 1 from sqlite_master where type = 'table' and name = 'approval_requests'",
            [],
            |_| Ok(()),
        )
        .optional()
        .map(|found| found.is_some())
}

pub(crate) fn intent_fields(text: Option<&str>) -> (String, Option<String>) {
    let intent = text
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
        .and_then(|value| value.as_object().cloned())
        .unwrap_or_default();
    let field = |name: &str| intent.get(name).and_then(Value::as_str).map(str::to_owned);
    let code = field("intent")
        .filter(|code| code.len() <= 64)
        .unwrap_or_else(|| "unclassified".to_owned());
    let site = field("target_origin").filter(|origin| {
        origin.len() <= 512
            && (origin.starts_with("https://") || origin.starts_with("http://"))
            && origin.bytes().all(|byte| byte.is_ascii_graphic())
    });
    (code, site)
}

/// The newest expired browser asks nobody answered, at most `cap`.
pub(crate) fn expired_asks(
    connection: &Connection,
    cap: usize,
) -> rusqlite::Result<Vec<ExpiredAsk>> {
    if !approvals_exist(connection)? {
        return Ok(Vec::new());
    }
    ensure_table(connection)?;
    let cap = i64::try_from(cap).unwrap_or(i64::MAX);
    let mut statement = connection.prepare(&format!(
        "select a.request_id, a.harness, a.browser_intent_json, a.resolved_at, \
         g.request_id is not null from approval_requests a \
         left join browser_ask_again g on g.request_id = a.request_id \
         where {UNANSWERED} order by a.resolved_at desc, a.request_id limit ?1"
    ))?;
    let rows = statement.query_map(params![cap], |row| {
        let intent: Option<String> = row.get(2)?;
        let (intent, site) = intent_fields(intent.as_deref());
        Ok(ExpiredAsk {
            request_id: row.get(0)?,
            harness: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
            intent,
            site,
            expired_at: row.get(3)?,
            asked_again: row.get(4)?,
        })
    })?;
    rows.collect()
}

/// Forget asked-again marks whose approval row storage cleanup deleted, so the
/// marks never outgrow the approval table's own limits.
pub(crate) fn forget_deleted_asks(connection: &Connection) -> rusqlite::Result<usize> {
    forget_deleted(connection, "browser_ask_again")
}

/// Deletes the rows of `table` whose approval row is gone. `table` is a name written in Guard.
pub(crate) fn forget_deleted(
    connection: &Connection,
    table: &'static str,
) -> rusqlite::Result<usize> {
    let kept = connection
        .query_row(
            "select 1 from sqlite_master where type = 'table' and name = ?1",
            [table],
            |_| Ok(()),
        )
        .optional()?;
    if kept.is_none() || !approvals_exist(connection)? {
        return Ok(0);
    }
    let delete = format!(
        "delete from {table} where request_id not in (select request_id from approval_requests)"
    );
    connection.execute(&delete, [])
}

/// The rows of one expiry pass that expired for the first time. A request
/// already asked again is the same card expiring a second time; it was
/// counted when it first expired.
pub(crate) fn first_expiries(
    connection: &Connection,
    rows: &[Map<String, Value>],
) -> Vec<Map<String, Value>> {
    let asked_again = |request_id: &str| {
        connection
            .query_row(
                "select 1 from browser_ask_again where request_id = ?1",
                params![request_id],
                |_| Ok(()),
            )
            .optional()
            .ok()
            .flatten()
            .is_some()
    };
    rows.iter()
        .filter(|row| {
            let id = row.get("request_id").and_then(Value::as_str).unwrap_or("");
            !asked_again(id)
        })
        .cloned()
        .collect()
}

/// Why asking again was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AgainRefused {
    NotFound,
    AlreadyAskedAgain,
}

/// Put one expired browser ask back in the approval queue. A request is
/// asked again once: a second expiry stays listed without the choice.
pub(crate) fn ask_again(
    connection: &Connection,
    request_id: &str,
    now: &str,
) -> rusqlite::Result<Result<(), AgainRefused>> {
    if !approvals_exist(connection)? {
        return Ok(Err(AgainRefused::NotFound));
    }
    ensure_table(connection)?;
    let transaction = connection.unchecked_transaction()?;
    let found = transaction
        .query_row(
            &format!(
                "select g.request_id is not null from approval_requests a \
                 left join browser_ask_again g on g.request_id = a.request_id \
                 where a.request_id = ?1 and {UNANSWERED}"
            ),
            params![request_id],
            |row| row.get::<_, bool>(0),
        )
        .optional()?;
    match found {
        None => return Ok(Err(AgainRefused::NotFound)),
        Some(true) => return Ok(Err(AgainRefused::AlreadyAskedAgain)),
        Some(false) => {}
    }
    transaction.execute(
        "update approval_requests set status = 'pending', resolved_at = null, \
         last_seen_at = ?2 where request_id = ?1 and status = 'expired'",
        params![request_id, now],
    )?;
    transaction.execute(
        "insert into browser_ask_again (request_id, asked_again_at) values (?1, ?2)",
        params![request_id, now],
    )?;
    transaction.commit()?;
    Ok(Ok(()))
}

fn item(ask: &ExpiredAsk) -> Value {
    json!({
        "request_id": ask.request_id,
        "harness": ask.harness,
        "intent": ask.intent,
        "site": ask.site,
        "expired_at": ask.expired_at,
        "can_ask_again": !ask.asked_again,
    })
}

fn list(context: &BrowserContext<'_>) -> Result<RouteAnswer, RouteAnswer> {
    let asks = expired_asks(context.connection, MAX_EXPIRED_LISTED)
        .map_err(crate::browser_routes::unavailable)?;
    let items: Vec<Value> = asks.iter().map(item).collect();
    Ok(ok(json!({ "asks": items })))
}

pub(crate) fn request_id(fields: &Map<String, Value>) -> Result<String, RouteAnswer> {
    fields
        .get("request_id")
        .and_then(Value::as_str)
        .filter(|id| {
            (1..=MAX_REQUEST_ID_CHARS).contains(&id.len())
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
        .map(str::to_owned)
        .ok_or_else(|| error(400, INVALID_REQUEST))
}

pub(crate) fn now_text(now_ms: u64) -> Option<String> {
    let micros = i64::try_from(now_ms).ok()?.checked_mul(1_000)?;
    crate::policy_bundle_time::micros_to_utc_isoformat(micros, "+00:00")
}

fn again(context: &BrowserContext<'_>, body: &[u8]) -> Result<RouteAnswer, RouteAnswer> {
    let fields = read_body(body)?;
    if fields.keys().any(|key| key != "request_id") {
        return Err(error(400, INVALID_REQUEST));
    }
    let id = request_id(&fields)?;
    let now = now_text(context.now_ms).ok_or_else(|| error(400, INVALID_REQUEST))?;
    match ask_again(context.connection, &id, &now).map_err(crate::browser_routes::unavailable)? {
        Ok(()) => Ok(ok(json!({ "request_id": id, "asked_again": true }))),
        Err(AgainRefused::NotFound) => Err(error(404, ASK_NOT_FOUND)),
        Err(AgainRefused::AlreadyAskedAgain) => Err(error(409, ALREADY_ASKED_AGAIN)),
    }
}

#[cfg(test)]
#[path = "browser_ask_expiry_tests.rs"]
mod tests;
