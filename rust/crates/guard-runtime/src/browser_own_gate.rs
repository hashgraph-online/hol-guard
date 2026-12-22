//! BPN-T078 and BPN-T080: the gate on the user's own browser.
//!
//! A driver that attaches to a browser the user already runs, through its remote-debugging
//! consent, a debugging address or an extension bridge, works in their signed-in sessions. Its
//! filed intent has the `shared` or `remote-debugging` profile mode. Two grants open the gate:
//!
//! | Target                | Selector                                      | Ends                     |
//! |-----------------------|-----------------------------------------------|--------------------------|
//! | `own-browser-session` | `browser-grant:v2:<driver>:own:session:<ref>` | with the session, or 8 h |
//! | `own-browser`         | `browser-grant:v2:<driver>:own:always`        | when the user removes it |
//!
//! An open gate answers only a call that lists the open pages. Every site still needs its own
//! grant: `session-site` for this session, or the durable `site-verb`. A durable one names the
//! profile mode, and it counts in the user's own browser only while the gate is open, so a later
//! session asks once before it goes back to the listed sites.
//!
//! Neither grant reaches a high-stakes step, a typed secret, script or a sensitive page: those
//! have no grant tier (`browser_grant_eligibility.rs`), so no selector is built for them.

use std::path::Path;

use serde_json::{json, Map, Value};

use crate::browser_grant_eligibility::GrantTier;
use crate::browser_grant_shape::SITE_GRANT_PREFIX;
use crate::browser_session_schema::is_digest;
use crate::context_digest::python_strip;

pub(crate) const GATE_SESSION_TARGET: &str = "own-browser-session";
pub(crate) const GATE_ALWAYS_TARGET: &str = "own-browser";
/// The gate targets, narrowest first.
pub(crate) const GATE_TARGETS: [&str; 2] = [GATE_SESSION_TARGET, GATE_ALWAYS_TARGET];
/// Guard cannot see a browser it did not start close, so the session gate also has a time limit.
pub(crate) const GATE_SESSION_SECONDS: i64 = 8 * 60 * 60;
/// The profile modes of a browser the user already runs, as a filed intent spells them.
pub(crate) const OWN_PROFILES: [&str; 2] = ["shared", "remote-debugging"];
/// The filed fact: whether the gate was open when the row was written.
pub(crate) const GATE_FIELD: &str = "own_browser_gate";
/// The filed fact: the setup carries a token that skips the browser's own permission prompt.
pub(crate) const SKIPS_PROMPT_FIELD: &str = "skips_browser_prompt";
const OPEN: &str = "open";
const CLOSED: &str = "closed";
/// The first-party tools that list the open pages and touch none of them.
const PAGE_LISTS: [&str; 2] = ["list_pages", "browser_list_pages"];
/// How the part after the driver identity starts in a gate selector.
const GATE_PART: &str = "own:";

fn text<'a>(intent: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    let value = python_strip(intent.get(key)?.as_str()?);
    (!value.is_empty()).then_some(value)
}

/// Whether a filed intent runs in the user's own browser. An unknown profile is not one: its card
/// offers this session's site only.
pub(crate) fn in_own_browser(intent: &Map<String, Value>) -> bool {
    text(intent, "profile_mode").is_some_and(|mode| OWN_PROFILES.contains(&mode))
}

/// The selector of a gate `target` for the driver and session a filed intent names.
pub(crate) fn gate_selector(intent: &Map<String, Value>, target: &str) -> Option<String> {
    if !in_own_browser(intent) {
        return None;
    }
    let driver = text(intent, "driver_identity_hash").filter(|digest| is_digest(digest))?;
    let part = match target {
        GATE_ALWAYS_TARGET => "always".to_owned(),
        GATE_SESSION_TARGET => {
            let session = text(intent, "session_ref_digest").filter(|digest| is_digest(digest))?;
            format!("session:{session}")
        }
        _ => return None,
    };
    Some(format!("{SITE_GRANT_PREFIX}{driver}:{GATE_PART}{part}"))
}

/// Every gate selector a filed intent may be opened by, this session's first.
fn gate_selectors(intent: &Map<String, Value>) -> Vec<String> {
    GATE_TARGETS
        .into_iter()
        .filter_map(|target| gate_selector(intent, target))
        .collect()
}

/// The gate targets a card offers: none outside the user's own browser, once the gate is open, or
/// for a call the open gate would not help: one that neither lists the pages nor names a site.
pub(crate) fn gate_targets(intent: &Map<String, Value>, names_site: bool) -> Vec<&'static str> {
    if gate_open(intent) || !(lists_pages(intent) || names_site) {
        return Vec::new();
    }
    GATE_TARGETS
        .into_iter()
        .filter(|target| gate_selector(intent, target).is_some())
        .collect()
}

/// Whether the filed intent says the gate was open when it was written.
pub(crate) fn gate_open(intent: &Map<String, Value>) -> bool {
    text(intent, GATE_FIELD) == Some(OPEN)
}

/// Whether a filed intent only lists the open pages.
fn lists_pages(intent: &Map<String, Value>) -> bool {
    text(intent, "mcp_tool_name").is_some_and(|tool| PAGE_LISTS.contains(&tool))
}

/// `sites`, the site selectors of a filed intent, with the gate that must be open before a
/// durable one counts. The gate comes first. A call that lists the open pages is answered by the
/// gate itself, so it keeps no durable site selector. A durable grant saved for a browser of the
/// agent's own never covers a call that carries the shared-profile risk.
pub(crate) fn gated(
    intent: &Map<String, Value>,
    tier: GrantTier,
    surface_clean: bool,
    mut sites: Vec<String>,
) -> Vec<String> {
    if tier != GrantTier::SharedSession || !surface_clean {
        return sites;
    }
    sites.retain(|selector| !selector.contains(":profile:") || needs_gate(selector));
    let lists = lists_pages(intent);
    if !lists && !sites.iter().any(|selector| needs_gate(selector)) {
        return sites;
    }
    let mut selectors = gate_selectors(intent);
    selectors.extend(
        sites
            .into_iter()
            .filter(|selector| !lists || !needs_gate(selector)),
    );
    selectors
}

fn part(selector: &str) -> Option<&str> {
    selector
        .strip_prefix(SITE_GRANT_PREFIX)?
        .split_once(':')
        .map(|(_, part)| part)
}

pub(crate) fn is_gate(selector: &str) -> bool {
    part(selector).is_some_and(|part| part.starts_with(GATE_PART))
}

/// Whether `selector` is a durable site grant for the user's own browser.
pub(crate) fn needs_gate(selector: &str) -> bool {
    part(selector)
        .and_then(|part| part.rsplit_once(":profile:"))
        .is_some_and(|(_, mode)| OWN_PROFILES.contains(&mode))
}

/// Puts the gate selectors first, so the gate is read before any grant that depends on it.
pub(crate) fn gates_first(selectors: &mut [String]) {
    selectors.sort_by_key(|selector| !is_gate(selector));
}

/// Which saved grants answer a call as its selectors are read in order.
pub(crate) struct Gate {
    open: bool,
    /// No selector depends on the gate, so the gate itself is what the call needs.
    answers: bool,
}

impl Gate {
    pub(crate) fn before(selectors: &[String]) -> Self {
        Self {
            open: false,
            answers: !selectors.iter().any(|selector| needs_gate(selector)),
        }
    }

    /// Whether a grant saved under `selector` could change the answer now.
    pub(crate) fn reads(&self, selector: &str) -> bool {
        if is_gate(selector) {
            return !self.open;
        }
        self.open || !needs_gate(selector)
    }

    /// Whether the grant found under `selector` answers the call. A gate that a site grant
    /// depends on only opens.
    pub(crate) fn answered_by(&mut self, selector: &str) -> bool {
        if is_gate(selector) {
            self.open = true;
            return self.answers;
        }
        true
    }
}

/// File on `intent` whether the gate is open, so the card offers the gate or the durable site
/// choice, never one the user would be asked about again at once. This decides only what a card
/// offers; the grants themselves are checked when a call is decided.
pub(crate) fn file_gate(guard_home: &Path, harness: &str, intent: &mut Value) {
    let Some(fields) = intent.as_object_mut() else {
        return;
    };
    if !in_own_browser(fields) {
        fields.remove(GATE_FIELD);
        return;
    }
    let open =
        crate::browser_agent_site_grants::any_saved(guard_home, harness, &gate_selectors(fields));
    fields.insert(
        GATE_FIELD.to_owned(),
        json!(if open { OPEN } else { CLOSED }),
    );
}

/// Whether an environment variable named `name` carries a token that skips the browser
/// extension's own permission prompt. Only names are read, never a value.
pub(crate) fn skips_prompt(name: &str) -> bool {
    let name = name.trim().to_ascii_uppercase();
    name == "EXTENSION_TOKEN" || name.ends_with("_EXTENSION_TOKEN")
}

/// File on `intent` that its setup skips the browser's own permission prompt.
pub(crate) fn file_skips_prompt<'a>(intent: &mut Value, names: impl IntoIterator<Item = &'a str>) {
    if let Some(fields) = intent.as_object_mut() {
        if in_own_browser(fields) && names.into_iter().any(skips_prompt) {
            fields.insert(SKIPS_PROMPT_FIELD.to_owned(), json!(true));
        }
    }
}

#[cfg(test)]
#[path = "browser_own_gate_tests.rs"]
mod tests;
