//! The browser site block route (PRD 6.9, BP-T073): "Block on this site" from
//! Guard settings rather than from an approval card.
//!
//! | Route                              | Method | Answer                                  |
//! | ---------------------------------- | ------ | --------------------------------------- |
//! | `/v1/browser/sites/block/preview`  | POST   | the block a site gets and a challenge   |
//! | `/v1/browser/sites/block`          | POST   | files it when the proof matches         |
//!
//! A block names one `site`: an `http` or `https` origin, filed as its
//! `deny-site` block, or a registrable site group such as `example.test`,
//! filed as its `deny-site-group` block. A group the live lookup never
//! derives (a subdomain such as `docs.example.test`) is refused, since a
//! block on it would match nothing. The selector is the one the approval
//! card files (BP-T064), so the site deny step reads it unchanged. The block
//! is filed for every harness (`*`), with the card's source, and lasts until
//! the site is forgotten.
//!
//! The preview's challenge is bound to the site and its selector, and the
//! block spends it first. A site already blocked for every harness until
//! removed answers `already_blocked` with no challenge, so a second block is
//! a harmless no-op. A block only tightens: nothing here can produce an allow.

use rusqlite::OptionalExtension;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::browser_routes::{
    error, ok, read_body, table_exists, unavailable, BrowserContext, ProofAction, ProofLedger,
    RouteAnswer, Step, GRANT_SOURCE, INVALID_REQUEST, PROOF_INVALID, STORE_UNAVAILABLE,
};
use crate::browser_site_deny::{deny_scope, group_deny_selector, origin_deny_selector};
use crate::context_digest::python_strip;

const BLOCK_PREVIEW: &str = "/v1/browser/sites/block/preview";
const BLOCK: &str = "/v1/browser/sites/block";
const MAX_SITE_CHARS: usize = 512;
/// The harness a block from Guard settings is filed for: every one.
pub const EVERY_HARNESS: &str = "*";
/// The reason a block from Guard settings is filed with.
pub const BLOCK_REASON: &str = "Blocked on this site from Guard settings.";
/// A site group the live lookup never derives, so a block on it matches nothing.
pub const GROUP_NOT_REGISTRABLE: &str = "browser_site_group_not_registrable";

/// Whether this module answers `method path`.
pub fn owns(method: &str, path: &str) -> bool {
    method == "POST" && matches!(path, BLOCK_PREVIEW | BLOCK)
}

/// The block a spent proof files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteBlock {
    pub site: String,
    pub target: &'static str,
    pub artifact_id: String,
}

/// Answer one authenticated request to a route [`owns`] names.
pub(crate) fn answer(
    ledger: &mut ProofLedger,
    context: &BrowserContext<'_>,
    path: &str,
    body: &[u8],
) -> Step {
    match path {
        BLOCK_PREVIEW => {
            Step::Done(block_preview(ledger, context, body).unwrap_or_else(|refused| refused))
        }
        _ => block(ledger, context, body),
    }
}

/// The row the resident store's `upsert_policy` files for a spent block.
pub fn block_row(block: &SiteBlock) -> Map<String, Value> {
    let Value::Object(row) = json!({
        "harness": EVERY_HARNESS,
        "scope": "artifact",
        "artifact_id": block.artifact_id,
        "artifact_hash": null,
        "workspace": null,
        "publisher": null,
        "action": "block",
        "reason": BLOCK_REASON,
        "owner": null,
        "source": GRANT_SOURCE,
        "expires_at": null,
    }) else {
        return Map::new();
    };
    row
}

/// The answer once the edge has filed the row: `filed` is its decision id,
/// `None` when the store could not file it.
pub fn blocked(block: &SiteBlock, filed: Option<i64>) -> RouteAnswer {
    match filed {
        Some(decision_id) => ok(json!({
            "site": block.site,
            "target": block.target,
            "decision_id": decision_id,
            "already_blocked": false,
        })),
        None => error(503, STORE_UNAVAILABLE),
    }
}

fn block_scope(fields: &Map<String, Value>) -> Result<SiteBlock, RouteAnswer> {
    let invalid = || error(400, INVALID_REQUEST);
    let written = fields
        .get("site")
        .and_then(Value::as_str)
        .map(python_strip)
        .filter(|site| {
            !site.is_empty()
                && site.len() <= MAX_SITE_CHARS
                && site.bytes().all(|byte| byte.is_ascii_graphic())
        })
        .ok_or_else(invalid)?;
    if written.contains("://") {
        let scope = deny_scope(Some(written)).ok_or_else(invalid)?;
        return Ok(SiteBlock {
            target: "deny-site",
            artifact_id: origin_deny_selector(&scope.origin),
            site: scope.origin,
        });
    }
    let group = written.trim_end_matches('.').to_ascii_lowercase();
    if group.is_empty() || group.contains(['/', ':', '@', '\\', '?', '#']) {
        return Err(invalid());
    }
    // The group the live lookup derives for an origin on this host; a block
    // filed under any other spelling would never match a call.
    let scope = deny_scope(Some(&format!("https://{group}"))).ok_or_else(invalid)?;
    if scope.group != group {
        return Err(error(400, GROUP_NOT_REGISTRABLE));
    }
    Ok(SiteBlock {
        target: "deny-site-group",
        artifact_id: group_deny_selector(&group),
        site: group,
    })
}

/// The durable block already filed for every harness, when there is one.
fn already_blocked(
    context: &BrowserContext<'_>,
    block: &SiteBlock,
) -> Result<Option<i64>, RouteAnswer> {
    if !table_exists(context.connection).map_err(unavailable)? {
        return Ok(None);
    }
    context
        .connection
        .query_row(
            "select decision_id from policy_decisions where harness = ?1 and \
             scope = 'artifact' and artifact_id = ?2 and action = 'block' and source = ?3 \
             and expires_at is null order by decision_id desc limit 1",
            rusqlite::params![EVERY_HARNESS, block.artifact_id, GRANT_SOURCE],
            |row| row.get(0),
        )
        .optional()
        .map_err(unavailable)
}

fn subject(block: &SiteBlock) -> String {
    format!("browser-site-block:{}", block.site)
}

fn selector_digest(block: &SiteBlock) -> [u8; 32] {
    Sha256::digest(block.artifact_id.as_bytes()).into()
}

fn already(block: &SiteBlock, decision_id: i64, previewing: bool) -> RouteAnswer {
    let mut answer = json!({
        "site": block.site,
        "target": block.target,
        "decision_id": decision_id,
        "already_blocked": true,
    });
    if previewing {
        answer["challenge"] = Value::Null;
        answer["expires_at_ms"] = Value::Null;
    }
    ok(answer)
}

fn block_preview(
    ledger: &mut ProofLedger,
    context: &BrowserContext<'_>,
    body: &[u8],
) -> Result<RouteAnswer, RouteAnswer> {
    let block = block_scope(&read_body(body)?)?;
    if let Some(decision_id) = already_blocked(context, &block)? {
        return Ok(already(&block, decision_id, true));
    }
    let (challenge, expires_at_ms) = ledger
        .issue(
            &subject(&block),
            ProofAction::BrowserSiteBlock,
            selector_digest(&block),
            context.now_ms,
        )
        .ok_or_else(|| error(503, STORE_UNAVAILABLE))?;
    Ok(ok(json!({
        "site": block.site,
        "target": block.target,
        "already_blocked": false,
        "challenge": challenge,
        "expires_at_ms": expires_at_ms,
    })))
}

/// Spends the presented proof first, so a refused block spends it too.
fn block(ledger: &mut ProofLedger, context: &BrowserContext<'_>, body: &[u8]) -> Step {
    let fields = match read_body(body) {
        Ok(fields) => fields,
        Err(refused) => return Step::Done(refused),
    };
    let proof = fields.get("proof").and_then(Value::as_str);
    let mut refuse = |refused: RouteAnswer| {
        if let Some(proof) = proof {
            ledger.discard(proof);
        }
        Step::Done(refused)
    };
    let block = match block_scope(&fields) {
        Ok(block) => block,
        Err(refused) => return refuse(refused),
    };
    match already_blocked(context, &block) {
        Ok(None) => {}
        Ok(Some(decision_id)) => return refuse(already(&block, decision_id, false)),
        Err(refused) => return refuse(refused),
    }
    let Some(proof) = proof else {
        return Step::Done(error(400, INVALID_REQUEST));
    };
    if !ledger.spend(
        proof,
        &subject(&block),
        ProofAction::BrowserSiteBlock,
        selector_digest(&block),
        context.now_ms,
    ) {
        return Step::Done(error(403, PROOF_INVALID));
    }
    Step::Block(block)
}

#[cfg(test)]
#[path = "browser_site_block_routes_tests.rs"]
mod tests;
