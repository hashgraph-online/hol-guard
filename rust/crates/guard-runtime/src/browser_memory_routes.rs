//! What Guard remembers of browser use on this device, and forgetting it (BPN-T096, BPN-T097).
//!
//! | Route                               | Method | Answer                                     |
//! | ----------------------------------- | ------ | ------------------------------------------ |
//! | `/v1/browser/history`               | GET    | the sessions of the last 30 days, in words |
//! | `/v1/browser/history/forget`        | POST   | removes that history                       |
//! | `/v1/browser/forget-device/preview` | POST   | what goes, and a one-use challenge         |
//! | `/v1/browser/forget-device`         | POST   | removes all of it when the proof matches   |
//! | `/v1/browser/session/ended`         | POST   | see `browser_session_end.rs`               |
//!
//! Forgetting the history changes no decision, so it needs no proof. "Forget this device" removes
//! every live browser grant, the history and every connected provider with its key. Site blocks
//! stay: removing one would let an agent back onto a site the user closed. Saved browser passwords
//! stay too, because the user typed them in and nothing else holds them. The command and the
//! Browser area say both before asking.

use rusqlite::{Transaction, TransactionBehavior};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::browser_live::{self, grant_uses, history, routes};
use crate::browser_routes::{
    error, every_live_grant, ok, read_body, unavailable, BrowserContext, LiveGrant, ProofAction,
    ProofLedger, RouteAnswer, Step, INVALID_REQUEST, PROOF_INVALID, STORE_UNAVAILABLE,
};
use crate::browser_session_end as session_end;
use crate::provider_integration_purge::ProviderPurge;

pub(crate) const HISTORY: &str = "/v1/browser/history";
pub(crate) const HISTORY_FORGET: &str = "/v1/browser/history/forget";
pub(crate) const DEVICE_PREVIEW: &str = "/v1/browser/forget-device/preview";
pub(crate) const DEVICE_FORGET: &str = "/v1/browser/forget-device";
const SUBJECT: &str = "browser-forget-device";
const DAY: i64 = 24 * 60 * 60;

/// Whether this module answers `method path`.
pub(crate) fn owns(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        ("GET", HISTORY)
            | (
                "POST",
                HISTORY_FORGET | DEVICE_PREVIEW | DEVICE_FORGET | session_end::ENDED
            )
    )
}

/// The history is gone; the grants, and then the providers, are the edge's to remove.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceForget {
    pub sessions: usize,
    pub grants: Vec<LiveGrant>,
}

/// Answer one authenticated request to a route [`owns`] names.
pub(crate) fn answer(
    ledger: &mut ProofLedger,
    context: &BrowserContext<'_>,
    path: &str,
    body: &[u8],
) -> Step {
    let step = match path {
        HISTORY => list(context).map(Step::Done),
        HISTORY_FORGET => no_fields(body)
            .and_then(|()| forget_history(context))
            .map(|sessions| Step::Done(ok(json!({ "sessions_forgotten": sessions })))),
        DEVICE_PREVIEW => no_fields(body)
            .and_then(|()| preview(ledger, context))
            .map(Step::Done),
        session_end::ENDED => session_end::grants(context, body).map(Step::SessionEnded),
        _ => forget_device(ledger, context, body).map(Step::ForgetDevice),
    };
    step.unwrap_or_else(Step::Done)
}

/// The answer once the edge has removed the rest. `cleared` holds one entry per grant, `None` when
/// the store could not clear it; `left` is how many grants are live after that, one saved meanwhile
/// included, or `None` when they could not be read; `purge` is `None` when a provider or its key
/// could not be removed. A partial forget never reads as a whole one.
pub(crate) fn device_forgotten(
    forget: &DeviceForget,
    cleared: &[Option<i64>],
    left: Option<usize>,
    purge: Option<&ProviderPurge>,
) -> RouteAnswer {
    let whole = left == Some(0) && cleared.iter().all(Option::is_some);
    ok(json!({
        "forgotten": whole && purge.is_some(),
        "sessions_forgotten": forget.sessions,
        "grants_removed": cleared.iter().flatten().sum::<i64>(),
        "grants_left": left,
        "providers_forgotten": purge.map(|purge| purge.providers_forgotten),
    }))
}

fn no_fields(body: &[u8]) -> Result<(), RouteAnswer> {
    match read_body(body)?.is_empty() {
        true => Ok(()),
        false => Err(error(400, INVALID_REQUEST)),
    }
}

fn list(context: &BrowserContext<'_>) -> Result<RouteAnswer, RouteAnswer> {
    // Expired rows are left out of the answer either way, so a busy store does not refuse it.
    let _ = history::drop_expired(context.connection, context.now_unix());
    let (sessions, older) =
        history::sessions(context.connection, context.now_unix()).map_err(unavailable)?;
    Ok(ok(json!({
        "sessions": sessions,
        "older_sessions": older,
        "kept_days": history::KEPT_SECONDS / DAY,
    })))
}

fn forget_history(context: &BrowserContext<'_>) -> Result<usize, RouteAnswer> {
    forget(context, false).map_err(unavailable)
}

/// Removes the history and, with `uses`, when each grant was last used, in one write: a refused
/// forget removes nothing.
fn forget(context: &BrowserContext<'_>, uses: bool) -> rusqlite::Result<usize> {
    browser_live::prepare(context.connection)?;
    let transaction =
        Transaction::new_unchecked(context.connection, TransactionBehavior::Immediate)?;
    let now_ms = i64::try_from(context.now_ms).unwrap_or(i64::MAX);
    let sessions = history::forget(&transaction, now_ms)?;
    routes::forget(&transaction, uses)?;
    if uses {
        grant_uses::forget(&transaction, now_ms)?;
        crate::browser_weekly_note::forget(&transaction, now_ms / 1_000)?;
    }
    transaction.commit()?;
    Ok(sessions)
}

/// Binds a proof to the grants that were shown: one saved since asks for a new preview.
fn grants_digest(grants: &[LiveGrant]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for grant in grants {
        let line = format!(
            "{}\0{}\0{}\n",
            grant.decision_id, grant.harness, grant.artifact_id
        );
        hasher.update(line.as_bytes());
    }
    hasher.finalize().into()
}

fn preview(
    ledger: &mut ProofLedger,
    context: &BrowserContext<'_>,
) -> Result<RouteAnswer, RouteAnswer> {
    let grants = every_live_grant(context)?;
    let sessions = history::count(context.connection).map_err(unavailable)?;
    let (challenge, expires_at_ms) = ledger
        .issue(
            SUBJECT,
            ProofAction::BrowserForgetDevice,
            grants_digest(&grants),
            context.now_ms,
        )
        .ok_or_else(|| error(503, STORE_UNAVAILABLE))?;
    Ok(ok(json!({
        "grants": grants.len(),
        "sessions": sessions,
        "challenge": challenge,
        "expires_at_ms": expires_at_ms,
    })))
}

/// Spends the presented proof first, so a refused forget spends it too.
fn forget_device(
    ledger: &mut ProofLedger,
    context: &BrowserContext<'_>,
    body: &[u8],
) -> Result<DeviceForget, RouteAnswer> {
    let fields = read_body(body)?;
    let Some(proof) = fields.get("proof").and_then(Value::as_str) else {
        return Err(error(400, INVALID_REQUEST));
    };
    let grants = match every_live_grant(context) {
        Ok(grants) if fields.len() == 1 => grants,
        refused => {
            ledger.discard(proof);
            return Err(refused.err().unwrap_or_else(|| error(400, INVALID_REQUEST)));
        }
    };
    if !ledger.spend(
        proof,
        SUBJECT,
        ProofAction::BrowserForgetDevice,
        grants_digest(&grants),
        context.now_ms,
    ) {
        return Err(error(403, PROOF_INVALID));
    }
    let sessions = forget(context, true).map_err(unavailable)?;
    Ok(DeviceForget { sessions, grants })
}

#[cfg(test)]
#[path = "browser_memory_routes_tests.rs"]
mod tests;
