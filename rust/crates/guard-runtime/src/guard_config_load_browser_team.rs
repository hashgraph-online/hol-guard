//! Team policy keys for browser use (BPN-T099).
//!
//! Each key has a default that changes nothing. A managed policy and the person's own settings can
//! both set one. A key that restricts is on when either turns it on, and blocked sites add up, so
//! neither side loosens the other. A managed read or act list replaces the person's own list,
//! because those two only quiet a card. A project file sets none of them: the agent can write it.

use super::{ManagedInput, ManagedPolicySource};
use serde_json::{Map, Value};
use std::path::Path;

pub(crate) const PINNED_ONLY: &str = "browser_pinned_drivers_only";
pub(crate) const HIGH_STAKES_ASK: &str = "browser_high_stakes_always_ask";
pub(crate) const RELAY_REQUIRED: &str = "browser_relay_required";
pub(crate) const SITE_BOUND_PASSWORDS: &str = "browser_site_bound_passwords";
pub(crate) const OWN_BROWSER_ALLOWED: &str = "browser_own_browser_allowed";
pub(crate) const READ_SITES: &str = "browser_read_sites";
pub(crate) const ACT_SITES: &str = "browser_act_sites";
pub(crate) const BLOCKED_SITES: &str = "browser_blocked_sites";

/// The switches, each with the value it has when nothing sets it. The other value restricts.
pub(crate) const BROWSER_TEAM_FLAGS: [(&str, bool); 5] = [
    (PINNED_ONLY, false),
    (HIGH_STAKES_ASK, false),
    (RELAY_REQUIRED, false),
    (SITE_BOUND_PASSWORDS, false),
    (OWN_BROWSER_ALLOWED, true),
];
pub(crate) const BROWSER_TEAM_LISTS: [&str; 3] = [READ_SITES, ACT_SITES, BLOCKED_SITES];
/// The most sites one list holds.
pub(crate) const BROWSER_TEAM_SITES_MAX: usize = 200;

/// The effective team policy for browser calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BrowserTeamPolicy {
    /// Refuse a driver whose launch does not name one exact package version.
    pub(crate) pinned_only: bool,
    /// Ask for each high-stakes step, whatever broad choice would allow it.
    pub(crate) high_stakes_ask: bool,
    /// Refuse the user's own browser unless Guard's protocol relay covers it.
    pub(crate) relay_required: bool,
    /// Refuse a password the agent types itself. A saved, site-bound one still works.
    pub(crate) site_bound_passwords: bool,
    /// Whether an agent may use the user's own browser at all.
    pub(crate) own_browser_allowed: bool,
    /// Hosts whose pages open and read with no card in a throwaway browser.
    pub(crate) read_sites: Vec<String>,
    /// Hosts whose routine steps also run with no card in a throwaway browser.
    pub(crate) act_sites: Vec<String>,
    /// Hosts no agent may use.
    pub(crate) blocked_sites: Vec<String>,
}

impl Default for BrowserTeamPolicy {
    fn default() -> Self {
        Self::of(&Map::new())
    }
}

impl BrowserTeamPolicy {
    fn of(settings: &Map<String, Value>) -> Self {
        let flag = |key: &str| {
            let default = BROWSER_TEAM_FLAGS
                .iter()
                .any(|(name, default)| *name == key && *default);
            settings
                .get(key)
                .and_then(Value::as_bool)
                .unwrap_or(default)
        };
        let list = |key: &str| sites(key, settings.get(key));
        Self {
            pinned_only: flag(PINNED_ONLY),
            high_stakes_ask: flag(HIGH_STAKES_ASK),
            relay_required: flag(RELAY_REQUIRED),
            site_bound_passwords: flag(SITE_BOUND_PASSWORDS),
            own_browser_allowed: flag(OWN_BROWSER_ALLOWED),
            read_sites: list(READ_SITES),
            act_sites: list(ACT_SITES),
            blocked_sites: list(BLOCKED_SITES),
        }
    }
}

/// The host a list entry names, from a plain host or a web address. `None` for text that names
/// no host, and for a read or act entry that covers more than one owner's sites, such as `com`
/// or `github.io`.
pub(crate) fn listed_site(key: &str, entry: &str) -> Option<String> {
    let entry = entry.trim();
    let entry = entry.strip_prefix("*.").unwrap_or(entry);
    let address = if entry.contains("://") {
        entry.to_owned()
    } else {
        format!("https://{entry}")
    };
    let address = url::Url::parse(&address).ok()?;
    if !matches!(address.scheme(), "http" | "https") {
        return None;
    }
    let host = address.host_str()?.trim_end_matches('.').to_owned();
    if host.is_empty() {
        return None;
    }
    let one_owner =
        key == BLOCKED_SITES || guard_command::public_suffix::registrable_domain(&host).is_some();
    one_owner.then_some(host)
}

fn sites(key: &str, value: Option<&Value>) -> Vec<String> {
    let mut sites: Vec<String> = Vec::new();
    for entry in value.and_then(Value::as_array).into_iter().flatten() {
        match entry.as_str().and_then(|entry| listed_site(key, entry)) {
            Some(site) if !sites.contains(&site) => sites.push(site),
            _ => {}
        }
    }
    // A block is never cut short. A longer read or act list only asks more often.
    if key != BLOCKED_SITES {
        sites.truncate(BROWSER_TEAM_SITES_MAX);
    }
    sites
}

/// The team keys that differ from their defaults, as the loaded configuration shows them.
pub(super) fn settings(
    managed: Option<&ManagedInput>,
    home: &Map<String, Value>,
) -> Map<String, Value> {
    let managed = managed.map(|policy| &policy.settings);
    let mut settings = Map::new();
    for (key, default) in BROWSER_TEAM_FLAGS {
        // A managed value of the wrong type was meant to restrict something.
        let by_team = managed
            .and_then(|managed| managed.get(key))
            .is_some_and(|value| value.as_bool() != Some(default));
        let by_person = home.get(key).and_then(Value::as_bool) == Some(!default);
        if by_team || by_person {
            settings.insert(key.to_owned(), Value::Bool(!default));
        }
    }
    for key in BROWSER_TEAM_LISTS {
        let team = managed.and_then(|managed| managed.get(key));
        let person = || sites(key, home.get(key));
        let mut listed = match team {
            Some(team) => sites(key, Some(team)),
            None => person(),
        };
        if key == BLOCKED_SITES && team.is_some() {
            for site in person() {
                if !listed.contains(&site) {
                    listed.push(site);
                }
            }
        }
        if !listed.is_empty() || team.is_some() {
            settings.insert(key.to_owned(), Value::from(listed));
        }
    }
    settings
}

/// The value a person's own setting and a managed one make together, for a key where neither side
/// loosens the other. `None` for every other key.
pub(crate) fn compose_managed(key: &str, local: Option<&Value>, managed: &Value) -> Option<Value> {
    if let Some((_, default)) = BROWSER_TEAM_FLAGS.iter().find(|(name, _)| *name == key) {
        let restricts =
            managed.as_bool() != Some(*default) || local.and_then(Value::as_bool) == Some(!default);
        return Some(Value::Bool(if restricts { !default } else { *default }));
    }
    if key != BLOCKED_SITES {
        return None;
    }
    let mut listed = sites(key, local);
    for site in sites(key, Some(managed)) {
        if !listed.contains(&site) {
            listed.push(site);
        }
    }
    Some(Value::from(listed))
}

/// The effective team policy. When the person's settings cannot be read, the managed ones hold.
pub(crate) fn browser_team_policy(guard_home: &Path) -> BrowserTeamPolicy {
    browser_team_policy_under(guard_home, &ManagedPolicySource::native())
}

/// [`browser_team_policy`] under the managed policy `source` reads.
pub(super) fn browser_team_policy_under(
    guard_home: &Path,
    source: &ManagedPolicySource,
) -> BrowserTeamPolicy {
    let policy = super::effective_managed_policy(&super::load_managed_policy(source));
    if let Ok(Value::Object(config)) = super::load_under(guard_home, None, policy.as_ref()) {
        return BrowserTeamPolicy::of(&config);
    }
    let managed = policy.map(|policy| ManagedInput {
        settings: policy.settings.clone(),
        locked_settings: Vec::new(),
    });
    BrowserTeamPolicy::of(&settings(managed.as_ref(), &Map::new()))
}

#[cfg(test)]
#[path = "guard_config_load_browser_team_tests.rs"]
mod tests;
