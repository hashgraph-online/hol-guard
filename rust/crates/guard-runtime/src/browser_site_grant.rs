//! Site grants for browser drivers (BP-T060, PRD 5.5).
//!
//! A site grant covers the routine actions of one driver identity on one site,
//! whichever of that driver's profiled tools performs them. It is filed under
//! `browser-grant:v2:<driver_identity_hash>:...`, so it ends when the driver
//! identity hash changes (see `browser_driver_ledger.rs`), and it names the
//! site by digest:
//!
//! | target          | selector suffix                                   |
//! | --------------- | ------------------------------------------------- |
//! | `site-verb`     | `site:<origin_digest>:category:<category>:verb:<verb>:profile:<profile_mode>` |
//! | `site-category` | `site:<origin_digest>:category:<category>`        |
//! | `site`          | `site:<origin_digest>`                            |
//! | `site-group`    | `group:<site_group_digest>`                       |
//! | `session-site`  | `session:<session_ref_digest>:site:<origin_digest>` |
//! | `session-site` given on a reading card | `session:<session_ref_digest>:read:<origin_digest>` |
//!
//! A `session-site` grant given on a card that opens or reads a page covers opening and reading
//! that site only (BPN-T059). The first click or text entry asks again, and the grant given there
//! covers both. A grant saved before the split is an acting one until it expires.
//!
//! The scope is read from the filed browser intent: `driver_identity_hash`,
//! `target_origin`, and when present `site_group`, `session_ref_digest`,
//! `verb` and `profile_mode`.
//!
//! `site-verb` is the durable "Always allow <verb> on <site>" of BP-T063. It
//! is saved with no expiry, so it is offered only for a verb in
//! [`DURABLE_VERBS`] in a known profile (in the user's own browser only behind
//! the gate of `browser_own_gate.rs`), and binds the
//! verb and the profile mode as well as the driver, site and category. It
//! binds no argument hash: the same verb on the same site with new inputs is
//! covered, which is what the choice says.
//! The hook fills `driver_identity_hash` only for a tool the driver profile
//! maps, so an unprofiled tool carries none and no site target is offered for
//! it or covers it. An intent without these fields offers only the older
//! `exact`, `category` and `server` targets.

use guard_command::browser_provider_switches::{browser_protection_mode, BrowserProtectionMode};
use serde_json::{Map, Value};

use crate::browser_delegated_task::{
    DELEGATION_CATEGORY, PAGE_TOOL_CATEGORY, TRANSFER_CATEGORY, UPLOAD_VERB,
};
use crate::browser_session_schema::is_digest;
use crate::context_digest::python_strip;

const SELECTOR_PREFIX: &str = "browser-grant:v2";
/// The site targets, most specific first.
pub(crate) const SITE_TARGETS: [&str; 5] = [
    "session-site",
    "site-verb",
    "site-category",
    "site",
    "site-group",
];
/// The durable target and the one duration it takes.
pub(crate) const DURABLE_TARGET: &str = "site-verb";
pub(crate) const DURABLE_DURATION: &str = "always";
/// The verbs a durable allow may name: routine reads and inputs. Uploads of ordinary workspace
/// files get one too, in a browser of the agent's own ([`names_ordinary_upload`]). So does one
/// tool a page offers, by name (`browser_page_tool_mark.rs`). Downloads, script evaluation, cookie and storage access, interception, permissions and attaching never do.
pub(crate) const DURABLE_VERBS: [&str; 9] = [
    "navigate",
    "read",
    "click",
    "type",
    "key",
    "select",
    "scroll",
    "screenshot",
    "tab_control",
];
/// The profile modes a durable allow may name. In the user's own browser, the last two, it counts
/// only while the gate is open (`browser_own_gate.rs`).
const DURABLE_PROFILES: [&str; 4] = ["isolated", "dedicated", "shared", "remote-debugging"];
/// `session` is offered for `session-site` only. Until session-end expiry
/// lands, the grant is also bounded by the longest timed duration.
pub(crate) const SESSION_DURATION: &str = "session";
pub(crate) const SESSION_BOUND_SECONDS: i64 = 5 * 60 * 60;
const MAX_ORIGIN_CHARS: usize = 512;

/// Where a browser intent acts, as a site grant names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SiteScope {
    pub driver_identity_hash: String,
    pub origin_digest: String,
    pub site_group_digest: Option<String>,
    pub session_ref_digest: Option<String>,
    /// The verb and profile mode, present only when both may carry a durable
    /// allow.
    pub durable: Option<(String, String)>,
}

fn text<'a>(intent: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    let value = python_strip(intent.get(key)?.as_str()?);
    (!value.is_empty()).then_some(value)
}

fn named_digest(value: &str) -> Option<String> {
    (value.len() <= MAX_ORIGIN_CHARS && value.bytes().all(|byte| byte.is_ascii_graphic()))
        .then(|| guard_policy_snapshot::digest_bytes(value.as_bytes()))
}

/// The site scope of a filed intent, or none when it lacks a driver identity
/// hash or a target origin.
pub(crate) fn site_scope(intent: &Value) -> Option<SiteScope> {
    site_scope_in(browser_protection_mode(), intent)
}

/// [`site_scope`] under `mode`. The legacy rollback path has no site grants: no card offers one,
/// none is recorded and no stored one covers a call, so only `exact`, `category` and `server` apply.
pub(crate) fn site_scope_in(mode: BrowserProtectionMode, intent: &Value) -> Option<SiteScope> {
    if mode == BrowserProtectionMode::Legacy {
        return None;
    }
    let intent = intent.as_object()?;
    let driver_identity_hash = text(intent, "driver_identity_hash").filter(|d| is_digest(d))?;
    let origin_digest = named_digest(text(intent, "target_origin")?)?;
    Some(SiteScope {
        driver_identity_hash: driver_identity_hash.to_owned(),
        origin_digest,
        site_group_digest: text(intent, "site_group").and_then(named_digest),
        session_ref_digest: text(intent, "session_ref_digest")
            .filter(|d| is_digest(d))
            .map(str::to_owned),
        durable: durable_parts(intent),
    })
}

/// The verb and profile mode of a filed intent when both may name a durable
/// allow, as the filed intent spells them.
fn durable_parts(intent: &Map<String, Value>) -> Option<(String, String)> {
    let profile = text(intent, "profile_mode").filter(|mode| DURABLE_PROFILES.contains(mode))?;
    if let Some(verb) = crate::browser_page_tool_mark::durable_verb(intent) {
        return own_browser(profile).then(|| (verb, profile.to_owned()));
    }
    let verb = text(intent, "verb").filter(|verb| {
        DURABLE_VERBS.contains(verb) || names_ordinary_upload(intent, verb, profile)
    })?;
    Some((verb.to_owned(), profile.to_owned()))
}

/// Whether `profile` is a browser of the agent's own, without the person's sign-ins.
fn own_browser(profile: &str) -> bool {
    matches!(profile, "isolated" | "dedicated")
}

/// Whether grants of `category` name one durable thing on a site and nothing wider.
fn durable_only(category: &str) -> bool {
    matches!(category, TRANSFER_CATEGORY | PAGE_TOOL_CATEGORY)
}

/// Whether `intent` uploads files Guard read and found ordinary, in a browser of the agent's own.
fn names_ordinary_upload(intent: &Map<String, Value>, verb: &str, profile: &str) -> bool {
    verb == UPLOAD_VERB
        && own_browser(profile)
        && crate::browser_site_upload::files_are_ordinary(intent)
}

/// The site targets a scope can be granted under.
pub(crate) fn site_targets(scope: &SiteScope) -> Vec<&'static str> {
    SITE_TARGETS
        .into_iter()
        .filter(|target| match *target {
            "session-site" => scope.session_ref_digest.is_some(),
            "site-group" => scope.site_group_digest.is_some(),
            DURABLE_TARGET => scope.durable.is_some(),
            _ => true,
        })
        .collect()
}

pub(crate) fn is_site_target(target: &str) -> bool {
    SITE_TARGETS.contains(&target)
}

/// Whether `category` only opens, reads, captures or scrolls pages.
pub(crate) fn reads_only(category: &str) -> bool {
    matches!(category, "browser_navigation" | "browser_inspection")
}

/// The selectors a call of `category` may be covered by under `target`, its own first. A reading
/// call is also covered by a `session-site` grant to act on the site.
pub(crate) fn covering_selectors(scope: &SiteScope, target: &str, category: &str) -> Vec<String> {
    let mut selectors: Vec<String> = site_selector(scope, target, category).into_iter().collect();
    if target == "session-site" && reads_only(category) {
        selectors.extend(site_selector(scope, target, "browser_interaction"));
    }
    selectors
}

/// The selector a site grant of `target` is filed under. A delegated task has only the
/// `session-site` one, under a word of its own, so it and a grant for the page's own steps never
/// answer for each other (BPN-T041a).
pub(crate) fn site_selector(scope: &SiteScope, target: &str, category: &str) -> Option<String> {
    let SiteScope {
        driver_identity_hash: driver,
        origin_digest: origin,
        ..
    } = scope;
    if category == DELEGATION_CATEGORY && target != "session-site"
        || durable_only(category) && target != DURABLE_TARGET
    {
        return None;
    }
    let suffix = match target {
        DURABLE_TARGET => {
            let (verb, profile) = scope.durable.as_ref()?;
            format!("site:{origin}:category:{category}:verb:{verb}:profile:{profile}")
        }
        "site-category" => format!("site:{origin}:category:{category}"),
        "site" => format!("site:{origin}"),
        "site-group" => format!("group:{}", scope.site_group_digest.as_ref()?),
        "session-site" => {
            let access = match category {
                DELEGATION_CATEGORY => "delegate",
                _ if reads_only(category) => "read",
                _ => "site",
            };
            let session = scope.session_ref_digest.as_ref()?;
            format!("session:{session}:{access}:{origin}")
        }
        _ => return None,
    };
    Some(format!("{SELECTOR_PREFIX}:{driver}:{suffix}"))
}

/// Whether a site grant of `target`, filed for `grant`, covers a routine call
/// with scope `candidate`: the same driver identity always, then the same
/// origin, site group or session and origin, and for `site-category` the same
/// category. A `session-site` grant given on a reading card covers reading only, and one given for
/// a delegated task covers delegated tasks only.
pub(crate) fn site_covers(
    target: &str,
    grant: (&SiteScope, &str),
    candidate: (&SiteScope, &str),
) -> bool {
    let ((grant, grant_category), (candidate, candidate_category)) = (grant, candidate);
    if grant.driver_identity_hash != candidate.driver_identity_hash {
        return false;
    }
    let delegated = grant_category == DELEGATION_CATEGORY;
    if delegated != (candidate_category == DELEGATION_CATEGORY)
        || (delegated && target != "session-site")
    {
        return false;
    }
    let narrow = durable_only(grant_category) || durable_only(candidate_category);
    if narrow && (grant_category != candidate_category || target != DURABLE_TARGET) {
        return false;
    }
    let same_origin = grant.origin_digest == candidate.origin_digest;
    match target {
        DURABLE_TARGET => {
            same_origin
                && grant_category == candidate_category
                && grant.durable.is_some()
                && grant.durable == candidate.durable
        }
        "site-category" => same_origin && grant_category == candidate_category,
        "site" => same_origin,
        "site-group" => {
            grant.site_group_digest.is_some()
                && grant.site_group_digest == candidate.site_group_digest
        }
        "session-site" => {
            same_origin
                && (!reads_only(grant_category) || reads_only(candidate_category))
                && grant.session_ref_digest.is_some()
                && grant.session_ref_digest == candidate.session_ref_digest
        }
        _ => false,
    }
}

#[cfg(test)]
#[path = "browser_site_grant_tests.rs"]
mod tests;
