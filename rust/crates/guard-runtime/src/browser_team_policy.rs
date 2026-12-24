//! How the team policy keys steer one browser call (BPN-T099).
//!
//! The relay and the agent's hook read the same rules, so a call gets the same answer on both
//! routes. A refusal here is the team's or the person's own standing order, so no saved approval
//! or grant lifts it. A quiet answer covers only a routine step on a clean page of a listed HTTPS
//! site, in a browser that is not the user's own.

use guard_command::browser_provider_switches::{browser_protection_mode, BrowserProtectionMode};
use guard_command::browser_secret_kind::types_into_password_field;
use guard_contracts::BrowserIntentV1;
use serde_json::{Map, Value};

use crate::browser_fill::Refusal;
use crate::browser_grant_eligibility::{grant_tier, surface_clean, GrantTier};
use crate::browser_own_gate::in_own_browser;
use crate::browser_read_sites::READING_VERBS;
use crate::guard_config_load::BrowserTeamPolicy;
use crate::mcp_tool_policy_grants::category_for;

pub(crate) const BLOCKED_SITE: Refusal = (
    "browser_team_site_blocked",
    "This site is on the blocked list in Guard's browser settings.",
);
pub(crate) const OWN_BROWSER: Refusal = (
    "browser_team_own_browser_off",
    "Guard's browser settings do not let agents use your own browser. Use a browser started for the agent instead.",
);
pub(crate) const NO_RELAY: Refusal = (
    "browser_team_relay_required",
    "Guard's browser settings allow your own browser only while Guard's relay covers it. Run `hol-guard browser connect` to set that up.",
);
pub(crate) const NOT_PINNED: Refusal = (
    "browser_team_driver_not_pinned",
    "Guard's browser settings allow only browser drivers pinned to one exact version. Run `hol-guard browser connect` to pin this one.",
);
pub(crate) const TYPED_PASSWORD: Refusal = (
    "browser_team_password_not_saved",
    "Guard's browser settings allow only saved passwords. The user can save this one with `hol-guard browser secret add`. Nothing was typed.",
);
pub(crate) const ALWAYS_ASK: &str =
    "Guard's browser settings ask for every high-stakes step in a browser.";
pub(crate) const LISTED: &str = "This site is on an allowed list in Guard's browser settings.";

/// What a route knows about how the browser was started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Launch {
    /// Guard's protocol relay covers the browser this call drives.
    pub(crate) relayed: bool,
    /// The launch names one exact version of the driver's package.
    pub(crate) pinned: bool,
}

fn text<'a>(fields: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    fields.get(key)?.as_str()
}

/// Whether the filed facts name a high-stakes step, or a secret.
fn high_stakes(fields: &Map<String, Value>) -> bool {
    ["step_kind", "secret_kind"]
        .iter()
        .any(|key| fields.get(*key).is_some_and(|value| !value.is_null()))
}

/// Whether `sites` names `address`'s host or a parent of it.
fn listed(sites: &[String], address: &str) -> bool {
    let Ok(url) = url::Url::parse(address) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.trim_end_matches('.');
    sites.iter().any(|site| {
        host.strip_suffix(site.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    })
}

/// Whether the policy blocks the site the scoped intent `fields` name.
pub(crate) fn blocks_site(policy: &BrowserTeamPolicy, fields: &Map<String, Value>) -> bool {
    ["target_url", "target_origin"]
        .iter()
        .filter_map(|key| text(fields, key))
        .any(|address| listed(&policy.blocked_sites, address))
}

/// The refusal whose line a block carries, for a route that kept only the line.
pub(crate) fn refusal_of(line: &str) -> Option<Refusal> {
    [
        BLOCKED_SITE,
        OWN_BROWSER,
        NO_RELAY,
        NOT_PINNED,
        TYPED_PASSWORD,
    ]
    .into_iter()
    .find(|refusal| refusal.1 == line)
}

/// The refusal the policy gives the call the scoped intent `fields` describe. `types_password`
/// says the call types a password that is not a saved one.
pub(crate) fn refusal(
    policy: &BrowserTeamPolicy,
    fields: &Map<String, Value>,
    types_password: bool,
    launch: impl Fn() -> Launch,
) -> Option<Refusal> {
    if blocks_site(policy, fields) {
        return Some(BLOCKED_SITE);
    }
    let own = in_own_browser(fields);
    if own && !policy.own_browser_allowed {
        return Some(OWN_BROWSER);
    }
    if own && policy.relay_required && !launch().relayed {
        return Some(NO_RELAY);
    }
    if policy.pinned_only && !launch().pinned {
        return Some(NOT_PINNED);
    }
    (policy.site_bound_passwords && types_password).then_some(TYPED_PASSWORD)
}

/// Whether the policy asks for this call even where a broad choice allows it.
pub(crate) fn always_asks(policy: &BrowserTeamPolicy, fields: &Map<String, Value>) -> bool {
    policy.high_stakes_ask && high_stakes(fields)
}

/// Whether a listed site answers this call's review.
pub(crate) fn quiet(
    policy: &BrowserTeamPolicy,
    fields: &Map<String, Value>,
    risks: &[String],
) -> bool {
    if policy.read_sites.is_empty() && policy.act_sites.is_empty()
        || browser_protection_mode() == BrowserProtectionMode::Legacy
    {
        return false;
    }
    // A shared browser is never the routine tier, so a launch Guard cannot read stays a review.
    let routine = text(fields, "intent")
        .and_then(category_for)
        .and_then(|category| grant_tier(category, risks))
        .is_some_and(|tier| matches!(tier, GrantTier::Routine));
    if !routine || in_own_browser(fields) || !surface_clean(fields) || high_stakes(fields) {
        return false;
    }
    let Some(origin) =
        text(fields, "target_origin").filter(|origin| origin.starts_with("https://"))
    else {
        return false;
    };
    let reads = text(fields, "verb").is_some_and(|verb| READING_VERBS.contains(&verb));
    listed(&policy.act_sites, origin) || (reads && listed(&policy.read_sites, origin))
}

/// The keys one typing call uses to name its field and hold its text.
const FIELD_KEYS: [&str; 8] = [
    "element", "selector", "label", "name", "type", "text", "value", "values",
];

/// Whether all the text `field` types is the names of saved passwords. Only the keys Guard swaps
/// count: a placeholder in the field's name or selector is plain text, and so is text that only
/// mentions one, so neither excuses a password typed beside it.
fn types_only_saved(field: &Map<String, Value>) -> bool {
    let mut typed = crate::browser_fill::TYPED_KEYS
        .iter()
        .filter_map(|key| field.get(*key))
        .filter(|value| !value.is_null())
        .peekable();
    typed.peek().is_some() && typed.all(is_saved)
}

fn is_saved(value: &Value) -> bool {
    match value {
        Value::String(text) => crate::browser_secrets::named_by(text).is_some(),
        Value::Array(items) => !items.is_empty() && items.iter().all(is_saved),
        _ => false,
    }
}

/// Whether `arguments` type a password the agent holds, rather than one Guard saved. Each field
/// that holds a saved one is set aside, so it does not excuse a password typed beside it. A form
/// may ask for a password beside payment details or a one-time code.
pub(crate) fn types_password(fields: &Map<String, Value>, arguments: &Map<String, Value>) -> bool {
    let Some(kind) = text(fields, "secret_kind") else {
        return false;
    };
    let intent = fields
        .get("intent")
        .and_then(|intent| serde_json::from_value::<BrowserIntentV1>(intent.clone()).ok());
    let Some(intent) = intent else {
        return kind == "password";
    };
    let mut rest = arguments.clone();
    let whole = types_only_saved(&rest);
    if whole {
        rest.retain(|key, _| !FIELD_KEYS.contains(&key.as_str()));
    }
    let mut saved = whole;
    for value in rest.values_mut() {
        if let Value::Array(items) = value {
            let typed = items.len();
            items.retain(|item| !item.as_object().is_some_and(types_only_saved));
            saved |= items.len() < typed;
        }
    }
    let operation = text(fields, "operation").unwrap_or_default();
    (!saved && kind == "password")
        || types_into_password_field(intent, operation, |key| rest.get(key))
}

#[cfg(test)]
#[path = "browser_team_policy_tests.rs"]
mod tests;
