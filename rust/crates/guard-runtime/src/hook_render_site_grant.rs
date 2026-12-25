//! BP-T065 on the daemon's hook path. A hook the direct lane leaves to the daemon reaches the
//! saved-approval step here, so a site grant answers the browser review there as it does on the
//! direct lane (`hook_direct_site_grant.rs`) and on the relay.
//!
//! The host passes the hook payload and the edge's review with the exact-action check. The
//! resident derives the site selectors itself, so the host cannot name a selector, and only an
//! allow the approval gate saved for exactly that selector covers the call. A lookup that fails
//! keeps the review: a grant only ever quiets a review.

use std::path::Path;

use guard_command::hook_responses::Object;
use guard_contracts::PolicyDecisionLookupRequestV1;
use rusqlite::{params, OptionalExtension};
use serde_json::Value;

use crate::browser_live::grant_uses::used_soon;
use crate::hook_direct::saved_decision::review_request::browser::HookLaunch;
use crate::hook_direct::saved_decision::site_grant::{
    blocks, covers, granted, granted_by_list, relay, site_selectors, SiteSelectors,
};
use crate::local_store_read::open_read_only_cached;

/// The site selectors the hook in `inputs` may be answered under, most specific first.
/// `home_dir` is the harness home the direct lane was bound to, the same home the direct path
/// reads the launch from.
pub(super) fn selectors(
    harness: &str,
    inputs: &Object,
    guard_home: &str,
    home_dir: Option<&str>,
) -> SiteSelectors {
    let (Some(payload), Some(review)) = (
        inputs.get("payload").and_then(Value::as_object),
        inputs.get("review").and_then(Value::as_object),
    ) else {
        return SiteSelectors::default();
    };
    // The edge reports the session's workspace. The launch is read from the harness home the
    // lane was bound to, not this process's own `HOME`, which may differ; with no bound lane the
    // lookup falls back to this process's home.
    let launch = HookLaunch {
        workspace: inputs.get("workspace").and_then(Value::as_str),
        home_dir,
    };
    let mut selectors = site_selectors(harness, payload, guard_home, launch, review);
    // A grant the same agent was given for this site on another route counts too (BPN-T059).
    let elsewhere = crate::browser_agent_site_grants::elsewhere_in(
        Path::new(guard_home),
        harness,
        &selectors.grant,
    );
    selectors.grant.extend(elsewhere);
    selectors
}

/// The harness home whose launch the selectors read: the home the lane was bound to, else the
/// home the hook reported to the daemon, which the review it answers was read under. A daemon
/// whose own home differs from the hook's binds no lane, and reading this process's home then
/// misses the launch, so the call would carry the shared-profile risk its review never had.
pub(super) fn launch_home(bound: Option<String>, inputs: &Object) -> Option<String> {
    bound.or_else(|| {
        inputs
            .get("home_dir")
            .and_then(Value::as_str)
            .filter(|home| !home.is_empty())
            .map(str::to_owned)
    })
}

/// Whether a grant is saved under any of `selectors`, or the relay decides the call. An
/// unreadable store reads as none, so the review stands.
pub(super) fn saved(store: &Path, harness: &str, selectors: &SiteSelectors) -> bool {
    if selectors.relay || selectors.listed {
        return true;
    }
    let Ok(Some(connection)) = open_read_only_cached(store) else {
        return false;
    };
    selectors.grant.iter().any(|selector| {
        connection
            .query_row(
                "select 1 from policy_decisions where harness in (?1, '*') and scope = 'artifact' \
                 and artifact_id = ?2 limit 1",
                params![harness, selector],
                |_| Ok(()),
            )
            .optional()
            .is_ok_and(|row| row.is_some())
    })
}

/// `verdict` allowed when a site grant covers one of `selectors`, or `None`. A block saved for
/// the call's site, or a deny lookup that fails, leaves the review standing. The deny selectors
/// are read again once a grant covers the call, so a block saved while the grant was read still
/// outranks it.
pub(super) fn answer(
    lookup: &mut PolicyDecisionLookupRequestV1,
    verdict: &Object,
    selectors: &SiteSelectors,
    evaluate: impl Fn(&PolicyDecisionLookupRequestV1) -> Result<Value, String>,
) -> Option<(Object, &'static str)> {
    if selectors.relay {
        selectors.remember_grant();
        return Some((relay::deferred(verdict), "accepted"));
    }
    if !unblocked(lookup, &selectors.deny, &evaluate) {
        return None;
    }
    if selectors.listed {
        selectors.remember_grant();
        return Some((granted_by_list(verdict), "accepted"));
    }
    let mut gate = crate::browser_own_gate::Gate::default();
    let mut used = Vec::new();
    for selector in &selectors.grant {
        if !gate.reads(selector) {
            continue;
        }
        lookup.artifact_id = Some(selector.clone());
        lookup.artifact_hash = None;
        let Ok(found) = evaluate(lookup) else {
            continue;
        };
        if !covers(&found, selector) {
            continue;
        }
        used.push(selector);
        if gate.answered_by(selector) {
            if !unblocked(lookup, &selectors.deny, &evaluate) {
                return None;
            }
            selectors.remember_grant();
            used_soon(Path::new(&lookup.guard_home), &lookup.harness, used);
            return Some((granted(verdict), "accepted"));
        }
    }
    None
}

/// Whether no block is saved under any of `denies`. A lookup that fails reads as a block.
fn unblocked(
    lookup: &mut PolicyDecisionLookupRequestV1,
    denies: &[String],
    evaluate: &impl Fn(&PolicyDecisionLookupRequestV1) -> Result<Value, String>,
) -> bool {
    denies.iter().all(|selector| {
        lookup.artifact_id = Some(selector.clone());
        lookup.artifact_hash = None;
        matches!(evaluate(lookup), Ok(found) if !blocks(&found, selector))
    })
}

#[cfg(test)]
#[path = "hook_render_site_grant_tests.rs"]
mod tests;
