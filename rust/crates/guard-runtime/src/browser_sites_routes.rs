//! The browser site routes (PRD 6.9, BP-T073): what Guard remembers for a
//! site, and forgetting it.
//!
//! | Route                               | Method | Answer                                   |
//! | ----------------------------------- | ------ | ---------------------------------------- |
//! | `/v1/browser/sites`                 | GET    | saved site blocks and durable verb allows |
//! |                                     |        | and per-site prompt counts (BP-T171)      |
//! | `/v1/browser/sites/forget/preview`  | POST   | the rows a forget removes and a challenge |
//! | `/v1/browser/sites/forget`          | POST   | removes them when the proof matches       |
//!
//! A forget names one `site`: an `http` or `https` origin, or a bare site
//! group such as `example.test`. An origin forgets its site block
//! (`deny-site`) and every live site grant on it, durable or timed
//! (`site-verb`, `site-category`, `site`, `session-site`, `session-site-read`,
//! `session-site-delegate`), across every
//! harness and driver. A site group forgets its group block
//! (`deny-site-group`) and its `site-group` grants. Only rows the approval
//! card filed are touched.
//!
//! The preview's challenge is bound to the site and to the exact rows it
//! listed. A forget spends it first; a row filed or gone since the preview
//! changes the set and the forget is refused, so the user previews again.
//! When nothing is remembered both routes answer `nothing_remembered`
//! without a challenge, so a second forget is a harmless no-op. As with a
//! grant revoke, the edge clears the rows through the resident store, which
//! re-signs the policy rows left. Nothing here can produce an allow.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::browser_grant_shape::{grant_shape, GrantShape, SITE_DENY_PREFIX, SITE_GRANT_PREFIX};
use crate::browser_prompt_counts::{prompt_count_items, site_counts};
use crate::browser_routes::{
    error, is_live, ok, read_body, table_exists, unavailable, BrowserContext, ProofAction,
    ProofLedger, RouteAnswer, Step, GRANT_SOURCE, INVALID_REQUEST, MAX_LISTED, PROOF_INVALID,
    STORE_UNAVAILABLE,
};
use crate::browser_session_store::live_browser_sessions;
use crate::browser_site_deny::deny_scope;
use crate::context_digest::python_strip;

const SITES: &str = "/v1/browser/sites";
const FORGET_PREVIEW: &str = "/v1/browser/sites/forget/preview";
const FORGET: &str = "/v1/browser/sites/forget";
const MAX_SITE_CHARS: usize = 512;
/// Most rows one forget removes; a forget past it leaves the rest for the next.
pub const MAX_FORGOTTEN: usize = 1024;
/// The targets the site list shows: what lasts until the user removes it.
const LISTED_TARGETS: [&str; 3] = ["deny-site", "deny-site-group", "site-verb"];
const ORIGIN_TARGETS: [&str; 7] = [
    "deny-site",
    "site-verb",
    "site-category",
    "site",
    "session-site",
    "session-site-read",
    "session-site-delegate",
];
const GROUP_TARGETS: [&str; 2] = ["deny-site-group", "site-group"];

/// Whether this module answers `method path`.
pub fn owns(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        ("GET", SITES) | ("POST", FORGET_PREVIEW | FORGET)
    )
}

/// One remembered row of a site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RememberedRow {
    pub decision_id: i64,
    pub harness: String,
    pub artifact_id: String,
    pub action: String,
    pub expires_at: Option<String>,
}

/// The rows a spent forget proof removes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteForget {
    pub site: String,
    pub rows: Vec<RememberedRow>,
}

/// Answer one authenticated request to a route [`owns`] names.
pub(crate) fn answer(
    ledger: &mut ProofLedger,
    context: &BrowserContext<'_>,
    path: &str,
    body: &[u8],
) -> Step {
    let done = |answer: Result<RouteAnswer, RouteAnswer>| {
        Step::Done(answer.unwrap_or_else(|refused| refused))
    };
    match path {
        SITES => done(sites(context)),
        FORGET_PREVIEW => done(forget_preview(ledger, context, body)),
        _ => forget(ledger, context, body),
    }
}

/// The filters the resident store's `clear_policy_decisions` is called with:
/// exactly the previewed rows, and only while the approval card's.
pub fn forget_filters(forget: &SiteForget) -> Map<String, Value> {
    let Value::Object(filters) = json!({
        "decision_ids": ids(&forget.rows),
        "scope": "artifact",
        "source": GRANT_SOURCE,
    }) else {
        return Map::new();
    };
    filters
}

/// The answer once the edge has cleared the rows: `cleared` is how many
/// went, `None` when the store could not clear them.
pub fn forgotten(forget: &SiteForget, cleared: Option<i64>) -> RouteAnswer {
    match cleared {
        Some(cleared) => ok(json!({
            "site": forget.site,
            "forgotten": cleared,
            "decision_ids": ids(&forget.rows),
            "nothing_remembered": false,
        })),
        None => error(503, STORE_UNAVAILABLE),
    }
}

fn ids(rows: &[RememberedRow]) -> Vec<i64> {
    rows.iter().map(|row| row.decision_id).collect()
}

fn sites(context: &BrowserContext<'_>) -> Result<RouteAnswer, RouteAnswer> {
    let rows = remembered(
        context,
        |shape| LISTED_TARGETS.contains(&shape.target),
        MAX_LISTED,
    )?;
    let names = site_names(context)?;
    let items: Vec<Value> = rows.iter().map(|row| row_item(row, &names)).collect();
    // Every live grant on a named site, uncapped: newer grants on other
    // sites must not hide one and bring its suggestion back.
    let granted: BTreeSet<String> = remembered(
        context,
        |shape| {
            // A grant for reading, or for a delegated task, covers no click or typing, so it never
            // answers the suggestion.
            !shape.target.starts_with("deny-")
                && !["session-site-read", "session-site-delegate"].contains(&shape.target)
                && ORIGIN_TARGETS.contains(&shape.target)
                && shape
                    .origin_digest
                    .is_some_and(|digest| names.contains_key(digest))
        },
        usize::MAX,
    )?
    .iter()
    .filter_map(|row| {
        grant_shape(&row.artifact_id)
            .origin_digest
            .map(str::to_owned)
    })
    .collect();
    let counts = site_counts(context.connection).map_err(unavailable)?;
    let prompt_counts = prompt_count_items(&counts, &names, &granted, MAX_LISTED);
    Ok(ok(
        json!({ "sites": items, "prompt_counts": prompt_counts }),
    ))
}

/// The plain text of each origin and site group digest a live session's
/// origin names, as written and in the canonical spelling a block uses.
fn site_names(context: &BrowserContext<'_>) -> Result<BTreeMap<String, String>, RouteAnswer> {
    let sessions = live_browser_sessions(context.connection, context.now_unix(), MAX_LISTED)
        .map_err(unavailable)?;
    let mut names = BTreeMap::new();
    for origin in sessions.into_iter().filter_map(|s| s.current_origin) {
        if let Some(scope) = deny_scope(Some(&origin)) {
            names
                .entry(digest_text(&scope.origin))
                .or_insert(scope.origin);
            names
                .entry(digest_text(&scope.group))
                .or_insert(scope.group);
        }
        names.entry(digest_text(&origin)).or_insert(origin);
    }
    Ok(names)
}

fn digest_text(text: &str) -> String {
    guard_policy_snapshot::digest_bytes(text.as_bytes())
}

fn row_item(row: &RememberedRow, names: &BTreeMap<String, String>) -> Value {
    let shape = grant_shape(&row.artifact_id);
    let name = |digest: Option<&str>| digest.and_then(|digest| names.get(digest));
    json!({
        "decision_id": row.decision_id,
        "harness": row.harness,
        "target": shape.target,
        "decision": row.action,
        "site": name(shape.origin_digest),
        "site_group": name(shape.group_digest),
        "category": shape.category,
        "verb": shape.verb,
        "profile_mode": shape.profile_mode,
        "driver_identity_hash": shape.driver_identity_hash,
        "expires_at": row.expires_at,
    })
}

/// The live site rows the approval card filed whose shape `keep` accepts,
/// newest first and at most `cap`. A block row counts only as a block and a
/// grant row only as an allow, as the live lookups read them.
fn remembered(
    context: &BrowserContext<'_>,
    keep: impl Fn(&GrantShape<'_>) -> bool,
    cap: usize,
) -> Result<Vec<RememberedRow>, RouteAnswer> {
    if !table_exists(context.connection).map_err(unavailable)? {
        return Ok(Vec::new());
    }
    let mut statement = context
        .connection
        .prepare(
            "select decision_id, harness, artifact_id, action, expires_at from policy_decisions \
             where source = ?1 and scope = 'artifact' and action in ('allow', 'block') \
             and (substr(artifact_id, 1, ?2) = ?3 or substr(artifact_id, 1, ?4) = ?5) \
             order by decision_id desc",
        )
        .map_err(unavailable)?;
    let rows = statement
        .query_map(
            rusqlite::params![
                GRANT_SOURCE,
                SITE_GRANT_PREFIX.len() as i64,
                SITE_GRANT_PREFIX,
                SITE_DENY_PREFIX.len() as i64,
                SITE_DENY_PREFIX,
            ],
            |row| {
                Ok(RememberedRow {
                    decision_id: row.get(0)?,
                    harness: row.get(1)?,
                    artifact_id: row.get(2)?,
                    action: row.get(3)?,
                    expires_at: row.get(4)?,
                })
            },
        )
        .map_err(unavailable)?;
    let now_micros = i128::from(context.now_ms) * 1_000;
    let mut kept = Vec::new();
    for row in rows {
        let row = row.map_err(unavailable)?;
        let shape = grant_shape(&row.artifact_id);
        let wanted = if shape.target.starts_with("deny-") {
            "block"
        } else {
            "allow"
        };
        if row.action == wanted && keep(&shape) && is_live(row.expires_at.as_deref(), now_micros) {
            kept.push(row);
            if kept.len() == cap {
                break;
            }
        }
    }
    Ok(kept)
}

/// The site a forget names.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ForgetScope {
    /// A canonical origin, matched by its canonical digest or the digest of
    /// the origin as written.
    Origin {
        site: String,
        digests: BTreeSet<String>,
    },
    Group {
        site: String,
        digest: String,
    },
}

impl ForgetScope {
    fn site(&self) -> &str {
        match self {
            Self::Origin { site, .. } | Self::Group { site, .. } => site,
        }
    }

    fn covers(&self, shape: &GrantShape<'_>) -> bool {
        match self {
            Self::Origin { digests, .. } => {
                ORIGIN_TARGETS.contains(&shape.target)
                    && shape
                        .origin_digest
                        .is_some_and(|digest| digests.contains(digest))
            }
            Self::Group { digest, .. } => {
                GROUP_TARGETS.contains(&shape.target) && shape.group_digest == Some(digest.as_str())
            }
        }
    }
}

fn forget_scope(fields: &Map<String, Value>) -> Result<ForgetScope, RouteAnswer> {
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
        let digests = [digest_text(&scope.origin), digest_text(written)]
            .into_iter()
            .collect();
        return Ok(ForgetScope::Origin {
            site: scope.origin,
            digests,
        });
    }
    let group = written.trim_end_matches('.').to_ascii_lowercase();
    if group.is_empty() || group.contains(['/', ':', '@', '\\', '?', '#']) {
        return Err(invalid());
    }
    Ok(ForgetScope::Group {
        digest: digest_text(&group),
        site: group,
    })
}

fn subject(scope: &ForgetScope) -> String {
    format!("browser-site:{}", scope.site())
}

fn rows_digest(rows: &[RememberedRow]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for row in rows {
        let line = format!(
            "{}\0{}\0{}\0{}\n",
            row.decision_id, row.harness, row.artifact_id, row.action
        );
        hasher.update(line.as_bytes());
    }
    hasher.finalize().into()
}

fn nothing_remembered(scope: &ForgetScope, forgetting: bool) -> RouteAnswer {
    if forgetting {
        return ok(json!({
            "site": scope.site(),
            "forgotten": 0,
            "decision_ids": [],
            "nothing_remembered": true,
        }));
    }
    ok(json!({
        "site": scope.site(),
        "rows": [],
        "nothing_remembered": true,
        "challenge": null,
        "expires_at_ms": null,
    }))
}

fn forget_preview(
    ledger: &mut ProofLedger,
    context: &BrowserContext<'_>,
    body: &[u8],
) -> Result<RouteAnswer, RouteAnswer> {
    let scope = forget_scope(&read_body(body)?)?;
    let rows = remembered(context, |shape| scope.covers(shape), MAX_FORGOTTEN)?;
    if rows.is_empty() {
        return Ok(nothing_remembered(&scope, false));
    }
    let (challenge, expires_at_ms) = ledger
        .issue(
            &subject(&scope),
            ProofAction::BrowserSiteForget,
            rows_digest(&rows),
            context.now_ms,
        )
        .ok_or_else(|| error(503, STORE_UNAVAILABLE))?;
    let names = site_names(context)?;
    let items: Vec<Value> = rows.iter().map(|row| row_item(row, &names)).collect();
    Ok(ok(json!({
        "site": scope.site(),
        "rows": items,
        "nothing_remembered": false,
        "challenge": challenge,
        "expires_at_ms": expires_at_ms,
    })))
}

/// Spends the presented proof first, so a refused forget spends it too.
fn forget(ledger: &mut ProofLedger, context: &BrowserContext<'_>, body: &[u8]) -> Step {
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
    let scope = match forget_scope(&fields) {
        Ok(scope) => scope,
        Err(refused) => return refuse(refused),
    };
    let rows = match remembered(context, |shape| scope.covers(shape), MAX_FORGOTTEN) {
        Ok(rows) => rows,
        Err(refused) => return refuse(refused),
    };
    if rows.is_empty() {
        return refuse(nothing_remembered(&scope, true));
    }
    let Some(proof) = proof else {
        return Step::Done(error(400, INVALID_REQUEST));
    };
    if !ledger.spend(
        proof,
        &subject(&scope),
        ProofAction::BrowserSiteForget,
        rows_digest(&rows),
        context.now_ms,
    ) {
        return Step::Done(error(403, PROOF_INVALID));
    }
    Step::Forget(SiteForget {
        site: scope.site().to_owned(),
        rows,
    })
}

#[cfg(test)]
#[path = "browser_sites_routes_tests.rs"]
mod tests;
